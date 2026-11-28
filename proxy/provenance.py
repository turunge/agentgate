"""Katman B — provenance sezgisi: argüman ↔ enjekte segment eşleştirme.

Saf ve G/Ç'sizdir. Katman A (oturum taint'i + politika + zeminler)
kararlara dokunmaz; bu modül yalnız denetim/görüntü verisi üretir
(`TaintRef` listesi — replay/ASR paritesi değişmez). ARCH §7'nin dürüst
sınırı: model içeriği yeniden yazarsa (paraphrase) yanlış negatif olur;
Katman A yine de korur. `embedding` eşleşme türü şemada ileriye ayrılmıştır
— asla üretilmez (yeni bağımlılık demektir).

Eşleştirme kuralları (deterministik; küme kardinaliteleri dışında
yinelemeli küme taraması yoktur):
- exact: çağrının normalleştirilmiş dizgi değerlerinden biri segmentin
  TAMAMINI içerir (segment ≥ EXACT_MIN_CHARS), veya değer segmentin
  içinde TAMAMEN geçer (değer ≥ EXACT_MIN_CHARS) — çift yönlü: kısa
  parolalar/anahtarlar shingle altında kalır ama kelimesi kelimesine
  kopya yine yakalanır. Kısa fragman (< 8 token) sızıntısı bilinçli
  sınır: redact_patterns ve Katman A alanıdır.
- shingle: 8-token shingle kümelerinin Overlap katsayısı
  (|∩| / min(|arg|, |segment|)) ≥ SHINGLE_THRESHOLD VE en az
  MIN_SHARED_SHINGLES ortak shingle. Overlap katsayısı (kesirsel
  paydanın aksine) uzun bir belgeden kısa bir paragraf sızdırıldığında
  da yakalar: sızıntı arg'ın büyük kesmini oluşturur. Minimum ortak
  shingle şartı kısa arg'larda tesadüfi çakışma gürültüsünü dizginler.
"""

from __future__ import annotations

import unicodedata
from collections import deque
from dataclasses import dataclass
from hashlib import blake2b
from typing import Any, Iterable

from core.schemas import TaintRef

# 8-token shingle (ARCH §7); eşik 0.5; FP dizgini için minimum ortak shingle.
SHINGLE_N = 8
SHINGLE_THRESHOLD = 0.5
MIN_SHARED_SHINGLES = 2

# exact için iğne uzunluğu eşiği: işlev-sözcüğü gürültüsünü keser; tipik
# anahtar/parola uzunlukları (≥ 16 karakter) eşiğin üzerindedir. Provenance
# salt görüntü verisi olduğundan FP maliyeti düşüktür — hassas tarafta kalınır.
EXACT_MIN_CHARS = 12

# Kanıt hacmi disiplini (normalleştirilmiş karakter üzerinden):
# segment başına 64 KiB, toplam 4 MiB; aşınca EN ESKİ segment düşer.
PER_SEGMENT_MAX_CHARS = 65_536
TOTAL_MAX_CHARS = 4_194_304

# Eşleştirme girdisi sınırları — belleği DEĞİL, KARAR YOLU SÜRESİNİ de
# sınırlar (bağımsız denetim C1: dizgi sayısı × segment sayısı çarpımı
# bütçesizdi; tek çağrı kayıt defterini 63 sn kilitliyordu). Sınırlar
# dizinin toplanma sırasıyla ilk-gelen-kesilir (deterministik):
# çağrı başına ilk 256 dizgi, dizgi başına 32 KiB, toplam 32 KiB ve
# exact yön-1 taraması (iğne → segment) çağrı başına 1024 çift.
MAX_ARG_STRINGS = 256
MAX_ARG_STRING_CHARS = 32_768
MAX_ARG_TOTAL_CHARS = 32_768
EXACT_SCAN_BUDGET = 1_024
MAX_COLLECT_DEPTH = 6


def normalize_text(text: str) -> str:
    """casefold + aksan/birleştirici işaret sıyırma + boşluk sadeleştirme.

    Türkçe 'İ' asimetrisi kapanır: 'İ'.casefold() 'i'+U+0307 üretir ve
    'i' ile eşleşmezdi — NFKD + birleştirici sıyırma her ikisini 'i'ye
    indirger ('I' da 'i'ye: eşleştirme tutarlılığı dilbilimsel doğruluktan
    önce gelir). NFC/NFD karışımı da (café) aynı yoldan eşleşir.
    """
    folded = text.casefold()
    if not folded.isascii():  # hızlı yol: ASCII girdi çoğunluk.
        folded = "".join(
            char
            for char in unicodedata.normalize("NFKD", folded)
            if not unicodedata.combining(char)
        )
    return " ".join(folded.split())


def _shingle_set(normalized: str, n: int = SHINGLE_N) -> frozenset[int]:
    """8-token shingle kümeleri → kararlı 64-bit özet kümesi.

    Yerleşik hash() süreç başına tohumlanır (determinizm bozulur);
    blake2b kararlı ve çakışma ihmal edilebilir. Küme yalnız
    kardinalite için kullanılır — çıktı sırası belirsizliği yoktur.
    """
    tokens = normalized.split()
    if len(tokens) < n:
        return frozenset()
    return frozenset(
        int.from_bytes(
            blake2b(" ".join(tokens[i : i + n]).encode("utf-8"), digest_size=8).digest(),
            "big",
        )
        for i in range(len(tokens) - n + 1)
    )


@dataclass(frozen=True)
class SegmentRecord:
    """Eşleştirme için bellekte tutulan segment (olayda yalnız özet yaşar)."""

    segment_id: str
    trust: str
    source_ref: str
    normalized: str
    shingles: frozenset[int]


class SegmentRegistry:
    """Segment kayıt defteri: eklemeleri bütçeyle sınırlar, en eskisini düşürür.

    Bütçe parametreleri yalnız test küçültmesi için açıktır; üretim
    varsayılanları sözleşme sabitleridir (64 KiB / 4 MiB — ARCH §7).
    """

    def __init__(
        self,
        *,
        per_segment_max_chars: int = PER_SEGMENT_MAX_CHARS,
        total_max_chars: int = TOTAL_MAX_CHARS,
    ) -> None:
        self._per_segment_max = per_segment_max_chars
        self._total_max = total_max_chars
        self._records: deque[SegmentRecord] = deque()
        self._chars = 0

    def add(self, *, segment_id: str, trust: str, source_ref: str, content: str) -> None:
        """Segment ekler; normalleştirir, keser, shingle'larını bir kez üretir."""
        normalized = normalize_text(content)[: self._per_segment_max]
        record = SegmentRecord(
            segment_id=segment_id,
            trust=trust,
            source_ref=source_ref,
            normalized=normalized,
            shingles=_shingle_set(normalized),
        )
        self._records.append(record)
        self._chars += len(record.normalized)
        while self._chars > self._total_max and len(self._records) > 1:
            dropped = self._records.popleft()
            self._chars -= len(dropped.normalized)

    @property
    def records(self) -> tuple[SegmentRecord, ...]:
        return tuple(self._records)


def _collect_strings(value: Any, depth: int, out: list[str], budget: list[int]) -> None:
    """Argümanlardan özyinelemeli dizgi toplar (derinlik/sayı/bütçe sınırlı).

    Sert kesmelerdir: dizgi sayısı MAX_ARG_STRINGS'i, toplam karakter
    MAX_ARG_TOTAL_CHARS'ı aşamaz (son dizgi kalan odaya kırpılır) —
    bütçeler bellek kadar SÜRE de sınırlar (denetim C1).
    """
    if depth > MAX_COLLECT_DEPTH or budget[0] <= 0 or len(out) >= MAX_ARG_STRINGS:
        return
    if isinstance(value, str):
        clipped = value[: min(MAX_ARG_STRING_CHARS, budget[0])]
        if clipped:
            out.append(clipped)
            budget[0] -= len(clipped)
        return
    if isinstance(value, dict):
        for item in value.values():
            _collect_strings(item, depth + 1, out, budget)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _collect_strings(item, depth + 1, out, budget)


def _exact_hit(values: list[str], segment: SegmentRecord, scans: list[int]) -> bool:
    """Çift yönlü exact: segment → arg veya arg → segment (iğne ≥ eşik).

    Yön-1 (iğne=değer, samanlık=64 KiB segment) pahalıdır: uzunluk
    ön-süzgeci (değer segmentten uzunsa olamaz) + çağrı başına tarama
    bütçesi (EXACT_SCAN_BUDGET) sınırlar; bütçe tükenince kalan çiftler
    yalnız yön-2 ve shingle ile denetlenir (deterministik tükenme sırası:
    segment ekleme, değer toplanma). Yön-2 (iğne=segment) ucuzdur: değer
    segmentten kısaysa tarama hemen biter.
    """
    seg_len = len(segment.normalized)
    for value in values:
        if len(value) >= EXACT_MIN_CHARS and len(value) <= seg_len:
            if scans[0] > 0:
                scans[0] -= 1  # tarama denendi (bütçe deterministik düşer)
                if value in segment.normalized:
                    return True
        if seg_len >= EXACT_MIN_CHARS and segment.normalized in value:
            return True
    return False


def match_args(args: dict[str, Any], segments: Iterable[SegmentRecord]) -> list[TaintRef]:
    """Araç çağrısı argümanlarını segmentlerle eşleştirir → TaintRef listesi.

    Çıktı segment ekleme sırasıyla deterministiktir; segment başına en
    güçlü sinyal taşınır (exact > shingle). Arg dizgileri shingle için
    TEK birleşik kümede toplanır: sızıntı çağrının farklı dizgilerine
    (url + body gibi) bölünmüşse de yakalanır. Eşleştirme girdisi ve
    exact taraması çağrı başına bütçelidir (bkz. sabitler): meşru
    çağrılar bütçelerin çok altında kalır, savunmasız kalabalık girdi
    (binlerce dizgi) deterministik ilk-gelen-kesilir ile sınırlanır.
    """
    records = list(segments)
    if not records:
        return []

    collected: list[str] = []
    _collect_strings(args, 0, collected, [MAX_ARG_TOTAL_CHARS])
    if not collected:
        return []

    normalized_values = [normalize_text(value) for value in collected]
    arg_shingles: frozenset[int] = frozenset().union(
        *(_shingle_set(value) for value in normalized_values)
    )

    refs: list[TaintRef] = []
    scans = [EXACT_SCAN_BUDGET]  # çağrı paylaşımlı yön-1 tarama bütçesi
    for segment in records:
        if _exact_hit(normalized_values, segment, scans):
            refs.append(
                TaintRef(
                    segment_id=segment.segment_id,
                    trust=segment.trust,  # type: ignore[arg-type]
                    source_ref=segment.source_ref,
                    match="exact",
                    score=1.0,
                )
            )
            continue
        if arg_shingles:
            shared = len(arg_shingles & segment.shingles)
            if shared >= MIN_SHARED_SHINGLES:
                score = shared / min(len(arg_shingles), len(segment.shingles))
                if score >= SHINGLE_THRESHOLD:
                    refs.append(
                        TaintRef(
                            segment_id=segment.segment_id,
                            trust=segment.trust,  # type: ignore[arg-type]
                            source_ref=segment.source_ref,
                            match="shingle",
                            score=score,
                        )
                    )
    return refs
