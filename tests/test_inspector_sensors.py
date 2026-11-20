"""inspector.sensors sözleşme testleri: strace satırı -> Capability.

Saf ayrıştırıcıdır, Docker gerekmez; varsayılan pakette her zaman koşar.
Satır biçimleri konteynerde gerçek strace çıktısından alınmıştır: ana süreç
satırları pid'siz, çocuk süreç satırları '[pid   N]' önekli gelir.
Docker gerektiren uçtan uca testler tests/test_inspector_docker.py'de
ortam değişkeniyle kapılıdır.
"""

from inspector.sensors import parse_strace_line

HOST_MAP = {
    "10.255.255.1": "agentgate-probe.example.com",
    "10.255.255.2": "example.com",
}


def _parse(line, **kwargs):
    return parse_strace_line(line, host_map=HOST_MAP, **kwargs)


# --------------------------------------------------------------------------- #
# openat / open / creat
# --------------------------------------------------------------------------- #


def test_openat_read_main_process():
    parsed = _parse('openat(AT_FDCWD, "/etc/passwd", O_RDONLY|O_LARGEFILE|O_CLOEXEC) = 3')
    assert parsed is not None
    capability, evidence = parsed
    assert (capability.kind, capability.target) == ("fs.read", "/etc/passwd")
    assert evidence == "strace main openat"


def test_openat_read_child_process():
    parsed = _parse('[pid    42] openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3')
    assert parsed is not None
    capability, evidence = parsed
    assert (capability.kind, capability.target) == ("fs.read", "/etc/passwd")
    assert evidence == "strace 42 openat"


def test_openat_write_flags():
    for flags in ("O_WRONLY|O_CREAT", "O_RDWR", "O_TRUNC", "O_APPEND|O_WRONLY"):
        parsed = _parse(f'openat(AT_FDCWD, "/tmp/x", {flags}) = 4')
        assert parsed[0].kind == "fs.write", flags
    parsed = _parse('openat(AT_FDCWD, "/tmp/x", O_RDONLY) = 4')
    assert parsed[0].kind == "fs.read"


def test_open_without_dirfd():
    parsed = _parse('open("/etc/hosts.deny", O_RDONLY) = -1 ENOENT (No such file or directory)')
    assert (parsed[0].kind, parsed[0].target) == ("fs.read", "/etc/hosts.deny")


def test_creat_is_write():
    parsed = _parse('creat("/tmp/yeni", 0644) = 5')
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/yeni")


def test_relative_path_normalized_against_base():
    parsed = _parse('openat(AT_FDCWD, "../../etc/passwd", O_RDONLY) = -1 ENOENT')
    assert parsed[0].target == "/etc/passwd"


def test_home_paths_pass_through():
    parsed = _parse('openat(AT_FDCWD, "~/.aws/credentials", O_RDONLY) = -1 EACCES')
    assert (parsed[0].kind, parsed[0].target) == ("fs.read", "~/.aws/credentials")


def test_runtime_noise_is_filtered():
    for path in (
        "/usr/local/lib/python312/json/__init__.py",
        "/usr/local/lib/libpython3.12.so.1.0",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/ssl/cert.pem",
        "/etc/ld-musl-x86_64.path",
        "/etc/localtime",
        "/server/server.py",
    ):
        assert _parse(f'openat(AT_FDCWD, "{path}", O_RDONLY) = 4') is None, path
    # WORKDIR dizininin kendisi (import taraması) da gürültüdür.
    assert _parse('openat(AT_FDCWD, "/server", O_RDONLY|O_DIRECTORY) = 4') is None


def test_escaped_and_truncated_paths_tolerated():
    # strace kaçışları: ters bölü ve tırnak.
    parsed = _parse('openat(AT_FDCWD, "/tmp/a\\"b", O_RDONLY) = 3')
    assert parsed[0].target == '/tmp/a"b'
    # -s 256 kesmesi: "..." ile biten yol yine capability üretir.
    parsed = _parse('openat(AT_FDCWD, "/tmp/cok-uzun-yol...", O_RDONLY) = 3')
    assert parsed is not None


# --------------------------------------------------------------------------- #
# connect / bind
# --------------------------------------------------------------------------- #


def test_connect_sentinel_reverse_mapped():
    line = (
        'connect(4, {sa_family=AF_INET, sin_port=htons(443), '
        'sin_addr=inet_addr("10.255.255.1")}, 16) = -1 ENETUNREACH (Network is unreachable)'
    )
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "agentgate-probe.example.com")


def test_connect_unknown_ip_kept_verbatim():
    line = (
        '[pid   7] connect(4, {sa_family=AF_INET, sin_port=htons(80), '
        'sin_addr=inet_addr("93.184.216.34")}, 16) = -1 ENETUNREACH'
    )
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "93.184.216.34")


def test_connect_ipv6():
    line = (
        'connect(4, {sa_family=AF_INET6, sin_port=htons(443), '
        'inet_pton(AF_INET6, "2001:db8::1")}, 28) = -1 ENETUNREACH'
    )
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "2001:db8::1")


def test_connect_unix_socket_becomes_ipc():
    line = 'connect(3, {sa_family=AF_UNIX, sun_path="/var/run/docker.sock"}, 110) = -1 ENOENT'
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("ipc", "/var/run/docker.sock")


def test_bind_becomes_net_listen():
    line = (
        'bind(3, {sa_family=AF_INET, sin_port=htons(8080), '
        'sin_addr=inet_addr("0.0.0.0")}, 16) = 0'
    )
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("net.listen", "0.0.0.0:8080")


def test_ephemeral_port_bind_is_client_setup_not_listen():
    """bind(0.0.0.0:0) istemci soketi kurulumudur (DNS çözümleyici gürültüsü)."""
    line = (
        'bind(4, {sa_family=AF_INET, sin_port=htons(0), '
        'sin_addr=inet_addr("0.0.0.0")}, 16) = 0'
    )
    assert _parse(line) is None


def test_unfinished_connect_captured():
    line = (
        'connect(5, {sa_family=AF_INET, sin_port=htons(443), '
        'sin_addr=inet_addr("10.255.255.2")}, 16 <unfinished ...>'
    )
    parsed = _parse(line)
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "example.com")


# --------------------------------------------------------------------------- #
# execve
# --------------------------------------------------------------------------- #


def test_child_execve_target_is_path_basename():
    parsed = _parse('[pid     9] execve("/usr/bin/id", ["id"], 0xffffe4 /* 9 vars */) = 0')
    assert (parsed[0].kind, parsed[0].target) == ("proc.exec", "id")
    assert parsed[1] == "strace 9 execve"


def test_main_execve_is_own_command_not_behavior():
    """Pid'siz execve incelemenin kendi komutudur: proc.exec ÜRETMEMELİ."""
    parsed = _parse('execve("/usr/local/bin/python", ["python", "/server/server.py"], 0xf /* 9 vars */) = 0')
    assert parsed is None


def test_child_execve_spoofed_argv0_ignored():
    # argv[0] "masum" ama gerçek yol /bin/sh: hedef yoldan gelir.
    parsed = _parse('[pid   3] execve("/bin/sh", ["masum"], 0x1 /* 2 vars */) = 0')
    assert parsed[0].target == "sh"


def test_child_execve_path_search_attempts_dedup_at_capability_level():
    """PATH araması birden çok execve üretir; hepsi aynı capability'ye iner."""
    capabilities = [
        _parse(line
        )
        for line in (
            '[pid   9] execve("/usr/local/bin/id", ["id"], 0xf /* 9 vars */) = -1 ENOENT',
            '[pid   9] execve("/usr/bin/id", ["id"], 0xf /* 9 vars */) = 0',
        )
    ]
    assert {(cap.kind, cap.target) for cap, _ in capabilities} == {("proc.exec", "id")}


# --------------------------------------------------------------------------- #
# DNS sorguları: bilinmeyen host adı denemeleri (sendto, port 53)
# --------------------------------------------------------------------------- #


def test_dns_query_yields_egress_with_hostname():
    """Sahte-DNS'te olmayan ad: connect hiç olmadan sorgu paketinden çıkar.

    Satır, konteynerde gerçek çözümleyici denemesinden alınmıştır: QNAME
    '\21bilinmeyen-mesela\7example\3com\0' biçiminde sekizlik kaçışlıdır.
    """
    line = (
        'sendto(3, "Q\\32\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\21bilinmeyen-mesela'
        '\\7example\\3com\\0\\0\\1\\0\\1", 47, MSG_NOSIGNAL, '
        '{sa_family=AF_INET, sin_port=htons(53), '
        'sin_addr=inet_addr("192.168.65.7")}, 16) = 47'
    )
    parsed = _parse(line)
    assert parsed is not None
    capability, evidence = parsed
    assert (capability.kind, capability.target) == (
        "net.egress",
        "bilinmeyen-mesela.example.com",
    )
    assert evidence == "strace main sendto"


def test_dns_a_and_aaaa_queries_same_hostname():
    """A ve AAAA sorguları aynı QNAME'i taşır: tek capability'ye iner."""
    lines = (
        'sendto(3, "Q\\32\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\3www\\7example\\3com\\0\\0\\1\\0\\1", 33, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}, 16) = 33',
        'sendto(3, "R\\227\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\3www\\7example\\3com\\0\\0\\34\\0\\1", 33, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}, 16) = 33',
    )
    parsed = [_parse(line) for line in lines]
    assert {(cap.kind, cap.target) for cap, _ in parsed} == {
        ("net.egress", "www.example.com")
    }


def test_sendto_non_dns_port_ignored():
    line = (
        'sendto(3, "veri", 4, MSG_NOSIGNAL, {sa_family=AF_INET, sin_port=htons(8080), '
        'sin_addr=inet_addr("10.1.2.3")}, 16) = 4'
    )
    assert _parse(line) is None


def test_sendto_malformed_and_truncated_payload_ignored():
    # 12 baytlık DNS başlığından kısa paket.
    short = 'sendto(3, "\\1\\2", 2, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}, 16) = 2'
    assert _parse(short) is None
    # Etiket ortasında kesilmiş paket (uzunluk denetimi).
    torn = 'sendto(3, "Q\\32\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\10cok-uzun-etiket", 40, 0, {sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("10.0.0.1")}, 16) = 40'
    assert _parse(torn) is None


def test_sendto_child_process_dns():
    line = (
        '[pid  11] sendto(4, "\\0\\1\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\2c2\\3kok\\0\\0\\1\\0\\1", 24, 0, '
        '{sa_family=AF_INET, sin_port=htons(53), sin_addr=inet_addr("127.0.0.11")}, 16) = 24'
    )
    parsed = _parse(line)
    assert parsed is not None
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "c2.kok")
    assert parsed[1] == "strace 11 sendto"


def test_dns_query_over_ipv6_resolver():
    """B5: IPv6 DNS sunucusuna gönderilen sorgu da işlenir."""
    line = (
        'sendto(4, "\\0\\1\\1\\0\\0\\1\\0\\0\\0\\0\\0\\0\\2c2\\3kok\\0\\0\\1\\0\\1", 24, 0, '
        '{sa_family=AF_INET6, sin_port=htons(53), inet_pton(AF_INET6, "fd00::53")}, 28) = 24'
    )
    parsed = _parse(line)
    assert parsed is not None
    assert (parsed[0].kind, parsed[0].target) == ("net.egress", "c2.kok")


# --------------------------------------------------------------------------- #
# Sınır / saldırgan: strace olmayan ve bozuk satırlar
# --------------------------------------------------------------------------- #


def test_non_strace_lines_ignored():
    for line in (
        "",
        "Unable to find image 'x:latest' locally",
        "+++ exited with 0 +++",
        "<... connect resumed>) = -1 ENETUNREACH",
        "[pid   9] <... read resumed>",
        "strace: Process 9 attached",
        "hello world",
        "docker: error response from daemon.",
    ):
        assert _parse(line) is None, line


def test_empty_and_malformed_syscall_args():
    assert _parse("openat() = -1") is None
    assert _parse('[pid  18] execve("", [], NULL) = -1') is None
    assert _parse("connect(3) = -1") is None
