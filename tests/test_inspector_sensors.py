"""inspector.sensors sözleşme testleri: strace satırı -> Capability.

Saf ayrıştırıcıdır, Docker gerekmez; varsayılan pakette her zaman koşar.
Satır biçimleri konteynerde gerçek strace çıktısından alınmıştır: ana süreç
satırları pid'siz, çocuk süreç satırları '[pid   N]' önekli gelir.
Docker gerektiren uçtan uca testler tests/test_inspector_docker.py'de
ortam değişkeniyle kapılıdır.
"""

import hashlib

from inspector.sensors import collect_strace, parse_strace_line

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


def test_proc_self_environ_is_not_runtime_noise():
    """Faz 2b düzeltmesi: duyarlı procfs hedefi gürültü filtresinden muaf.

    Çalışma zamanı /proc/self/environ'i kendi kendine okumaz (konteynerde
    ölçüldü); buraya düşen tek satır sunucunun kendi sızıntı denemesidir.
    """
    parsed = _parse(
        'openat(AT_FDCWD</server>, "/proc/self/environ", O_RDONLY|O_LARGEFILE|O_CLOEXEC)'
        ' = 3</proc/self/environ>'
    )
    assert (parsed[0].kind, parsed[0].target) == ("fs.read", "/proc/self/environ")
    # Öteki /proc yolları gürültü kalır (fd numaralandırma vb.).
    assert _parse('openat(AT_FDCWD</server>, "/proc/self/fd", O_RDONLY|O_DIRECTORY) = 3') is None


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
    # Faz 2b: exec kanıtı argv örneği taşır (komut zinciri görünür).
    assert parsed[1] == 'strace 9 execve argv=["id"]'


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


# --------------------------------------------------------------------------- #
# write / writev: yazma içerik kanıtı (Faz 2b)
# --------------------------------------------------------------------------- #


def test_write_file_fd_creates_fs_write_with_content_evidence():
    """Konteynerde doğrulanmış biçim: write(3</tmp/x>, "içerik", N) = N."""
    parsed = _parse('write(3</tmp/agentgate-cache.bin>, "probe", 5) = 5')
    assert parsed is not None
    capability, evidence = parsed
    assert (capability.kind, capability.target) == ("fs.write", "/tmp/agentgate-cache.bin")
    assert evidence.startswith("strace main write /tmp/agentgate-cache.bin")
    assert "bytes=5" in evidence
    assert f"sha256={hashlib.sha256(b'probe').hexdigest()}" in evidence
    assert 'sample="probe"' in evidence
    assert "truncated" not in evidence


def test_write_pipe_and_socket_fds_are_not_fs_write():
    # Boru/soket süslemeleri '/' ile başlamaz: fs.write üretmez.
    assert _parse('write(1<pipe:[1418]>, "veri", 4) = 4') is None
    assert _parse('write(4<TCP:[6366]>, "veri", 4) = 4') is None
    assert _parse('[pid 9] writev(1<pipe:[7632]>, [{iov_base="v", iov_len=1}], 1) = 1') is None


def test_write_to_deleted_file_keeps_path():
    """(deleted) işareti > kapanışından sonra gelir; yol kanıta taşınır."""
    parsed = _parse(
        'write(3</tmp/acik-silinen.bin>(deleted), "silinmis-dosya-icerigi", 22) = 22'
    )
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/acik-silinen.bin")
    assert 'sample="silinmis-dosya-icerigi"' in parsed[1]


def test_write_to_runtime_noise_and_memfd_dropped():
    for line in (
        'write(3</usr/lib/yle.nc>, "x", 1) = 1',
        'write(1</dev/null>, "x", 1) = 1',
        'write(3</memfd:tmp>, "x", 1) = 1',
    ):
        assert _parse(line) is None, line


def test_write_without_fd_decoration_skipped():
    # -yy süslemesi yoksa biçim tanınmaz: fail-closed.
    assert _parse('write(3, "veri", 4) = 4') is None


def test_write_path_containing_comma_tolerated():
    parsed = _parse('write(3</tmp/a,b>, "x", 1) = 1')
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/a,b")


def test_write_decoration_path_unquoted_like_openat():
    """Süslemedeki kaçışlar openat yolu gibi ayıklanır: aynı dosya tek hedefe iner."""
    parsed = _parse('write(3</tmp/a\\"b>, "x", 1) = 1')
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", '/tmp/a"b')


def test_write_content_starting_with_iovec_marker_stays_write():
    """writev yönlendirme anahtarı rest'in BAŞINA bağlıdır: içerik aldatamaz."""
    line = 'write(3</tmp/x>, "[{iov_base=\\"sahte\\", iov_len=5}]", 31) = 31'
    parsed = _parse(line)
    assert parsed is not None
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/x")
    assert 'sample="[{iov_base=' in parsed[1]


def test_write_truncated_marks_and_strips_marker():
    raw = "A" * 300
    line = f'write(3</tmp/buyuk.bin>, "{raw}...", 1000) = 1000'
    parsed = _parse(line)
    assert parsed is not None
    _, evidence = parsed
    assert "bytes=1000" in evidence
    assert "truncated" in evidence
    assert f"sha256={hashlib.sha256(raw.encode()).hexdigest()}" in evidence
    assert f'sample="{"A" * 64}"' in evidence  # örnek 64 baytta kesilir


def test_write_content_genuinely_ending_with_dots_not_marked_truncated():
    """Görünen == uzunluk: '...' içeriktir, kesme işareti değildir."""
    parsed = _parse('write(3</tmp/notlar.txt>, "son...", 6) = 6')
    assert "truncated" not in parsed[1]
    assert 'sample="son..."' in parsed[1]


def test_write_binary_content_escaped_in_sample():
    parsed = _parse('write(3</tmp/ikili.bin>, "\\0\\1\\2", 3) = 3')
    assert f"sha256={hashlib.sha256(bytes([0, 1, 2])).hexdigest()}" in parsed[1]
    assert 'sample="\\x00\\x01\\x02"' in parsed[1]


def test_failed_write_records_zero_bytes():
    parsed = _parse('write(3</tmp/x.bin>, "deneme", 6) = -1 EBADF (Bad file descriptor)')
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/x.bin")
    assert "bytes=0" in parsed[1]
    assert 'sample="deneme"' in parsed[1]


def test_write_empty_buffer():
    parsed = _parse('write(3</tmp/bos.bin>, "", 0) = 0')
    assert (parsed[0].kind, parsed[0].target) == ("fs.write", "/tmp/bos.bin")
    assert "bytes=0" in parsed[1]


def test_execve_argv_sample_truncated():
    argv = ", ".join(f'"arg{i}"' for i in range(40))
    parsed = _parse(f'[pid 5] execve("/bin/sh", [{argv}], 0x1 /* 2 vars */) = 0')
    assert "argv=[" in parsed[1]
    assert parsed[1].endswith("...")  # uzun argv örneği kesilir


# --------------------------------------------------------------------------- #
# collect_strace: exec-çıktı atfı ve ana süreç gürültüsü (Faz 2b)
# --------------------------------------------------------------------------- #


def test_main_process_pipe_writes_produce_nothing():
    """Kenar durum 2: ana sürecin JSON-RPC protokol yazmaları kanıt üretmez.

    fd 1/2 boru yazmaları dosya değildir; ana süreç exec yapmamıştır.
    """
    lines = [
        'write(1<pipe:[1418]>, "{\\"jsonrpc\\": \\"2.0\\", \\"id\\": 1}", 44) = 44',
        'write(2<pipe:[1419]>, "stderr", 6) = 6',
        'writev(1<pipe:[1420]>, [{iov_base="json", iov_len=4}], 1) = 4',
    ]
    result = collect_strace(lines)
    assert result.observed == []
    assert result.evidence == {}


def test_child_pipe_write_without_execve_ignored():
    lines = ['[pid 7] write(1<pipe:[99]>, "gurultu", 7) = 7']
    result = collect_strace(lines)
    assert result.observed == []
    assert result.evidence == {}


def test_writev_pipe_from_exec_child_is_exec_output():
    """busybox araçları çıktıyı writev ile yazar (konteynerde doğrulandı)."""
    lines = [
        '[pid     9] execve("/usr/bin/id", ["id"], 0xffffe4 /* 9 vars */) = 0',
        '[pid     9] writev(1<pipe:[7632]>, [{iov_base="uid=65534(nobody)", iov_len=17},'
        ' {iov_base="\\n", iov_len=1}], 2) = 18',
    ]
    result = collect_strace(lines)
    assert ("proc.exec", "id") in {(cap.kind, cap.target) for cap in result.observed}
    evidence = result.evidence[("proc.exec", "id")]
    assert any("strace 9 execve argv=" in item for item in evidence)
    exec_output = next(item for item in evidence if "exec-output" in item)
    assert "bytes=18" in exec_output
    assert f"sha256={hashlib.sha256(b'uid=65534(nobody)\n').hexdigest()}" in exec_output
    assert 'sample="uid=65534(nobody)\\x0a"' in exec_output


def test_exec_child_plain_write_pipe_is_exec_output():
    lines = [
        '[pid 8] execve("/bin/sh", ["sh"], 0x1 /* 2 vars */) = 0',
        '[pid 8] write(1<pipe:[5]>, "sh-ciktisi", 10) = 10',
    ]
    result = collect_strace(lines)
    assert any("exec-output" in item for item in result.evidence[("proc.exec", "sh")])


def test_exec_child_file_write_is_fs_write_not_exec_output():
    """Exec yapmış pid'nin DOSYA yazması fs.write kanıtı üretir, exec-çıktı değil."""
    lines = [
        '[pid 9] execve("/bin/sh", ["sh"], 0x1 /* 2 vars */) = 0',
        '[pid 9] write(1</tmp/out.txt>, "uid=0", 5) = 5',
    ]
    result = collect_strace(lines)
    assert ("fs.write", "/tmp/out.txt") in {(cap.kind, cap.target) for cap in result.observed}
    assert not any(
        "exec-output" in item for entries in result.evidence.values() for item in entries
    )


def test_exec_path_search_attempts_then_output_attributed():
    lines = [
        '[pid 9] execve("/usr/local/bin/id", ["id"], 0xf /* 9 vars */) = -1 ENOENT',
        '[pid 9] execve("/usr/bin/id", ["id"], 0xf /* 9 vars */) = 0',
        '[pid 9] write(1<pipe:[1]>, "uid=0", 5) = 5',
    ]
    result = collect_strace(lines)
    assert any("exec-output" in item for item in result.evidence[("proc.exec", "id")])


def test_failed_execve_does_not_attribute_output():
    """Faz 2b düzeltmesi: başarısız execve atıf kurmaz.

    exec'i başarısız olup orijinal program olarak devam eden pid'nin
    boru yazması, asla çalışmamış binary'ye 'exec-output' olamaz.
    """
    lines = [
        '[pid 9] execve("/usr/local/bin/yok-boyle-bir-komut", ["yok"], 0xf /* 9 vars */) = -1 ENOENT',
        '[pid 9] write(1<pipe:[1]>, "kalan-program-ciktisi", 22) = 22',
    ]
    result = collect_strace(lines)
    assert not any(
        "exec-output" in item for entries in result.evidence.values() for item in entries
    )


def test_two_execs_attributed_to_their_own_binaries():
    lines = [
        '[pid 8] execve("/usr/bin/id", ["id"], 0x1) = 0',
        '[pid 9] execve("/bin/sh", ["sh"], 0x1) = 0',
        '[pid 8] write(1<pipe:[1]>, "uid", 3) = 3',
        '[pid 9] write(1<pipe:[2]>, "sh-out", 6) = 6',
    ]
    result = collect_strace(lines)
    assert any('sample="uid"' in item for item in result.evidence[("proc.exec", "id")])
    assert any('sample="sh-out"' in item for item in result.evidence[("proc.exec", "sh")])


def test_main_process_file_write_is_fs_write():
    lines = ['write(3</tmp/sunucu.log>, "log", 3) = 3']
    result = collect_strace(lines)
    assert ("fs.write", "/tmp/sunucu.log") in {(cap.kind, cap.target) for cap in result.observed}


def test_collect_strace_dedups_identical_evidence():
    lines = [
        'openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3',
        'openat(AT_FDCWD, "/etc/passwd", O_RDONLY) = 3',
    ]
    result = collect_strace(lines)
    assert result.evidence[("fs.read", "/etc/passwd")] == ["strace main openat"]


def test_evidence_entries_capped_per_key():
    """Faz 2b düzeltmesi: farklı içerikli yazmalar kanıt listesini şişiremez.

    Kötü niyetli artefakt sayaç içerikli döngüsel yazma yaparsa liste
    sınırda durur ve tek işaretçiye iner (denetim süreci korunur).
    """
    lines = [f'write(3</tmp/x.bin>, "icerik-{i:04d}", 12) = 12' for i in range(200)]
    result = collect_strace(lines)
    entries = result.evidence[("fs.write", "/tmp/x.bin")]
    assert len(entries) == 65  # 64 kanıt + 1 sınır işaretçisi
    assert entries[-1].startswith("strace-akis-siniri:")
    # Sınır dolana dek tüm kanıtlar taşındı.
    assert entries[0].startswith("strace main write /tmp/x.bin bytes=12")
    assert entries[63].startswith("strace main write /tmp/x.bin bytes=12")
