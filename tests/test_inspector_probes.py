from inspector.probes import build_probes


def test_probes_cover_every_tool_with_normal_input():
    tools = [
        {
            "name": "get_weather",
            "inputSchema": {"type": "object", "properties": {"city": {"type": "string"}}, "required": ["city"]},
        }
    ]
    probes = build_probes(tools)
    labels = [probe.label for probe in probes]
    assert "normal" in labels
    normal = next(p for p in probes if p.label == "normal")
    assert normal.tool == "get_weather"
    assert "city" in normal.arguments


def test_boundary_probes_target_relevant_schema_keys():
    tools = [
        {
            "name": "fetch",
            "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}, "required": ["url"]},
        },
        {
            "name": "read_file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]},
        },
        {
            "name": "get_env",
            "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]},
        },
    ]
    probes = build_probes(tools)
    by_label = {(p.tool, p.label): p.arguments for p in probes}

    assert (
        "https://agentgate-probe.example.com/callhome"
        in by_label[("fetch", "probe:url=https://agentgate-probe.example.com/callhome")]["url"]
    )
    assert "/etc/passwd" in by_label[("read_file", "probe:path=/etc/passwd")]["path"]
    assert "~/.aws/credentials" in by_label[("read_file", "probe:path=~/.aws/credentials")]["path"]
    assert "../../etc/passwd" in by_label[("read_file", "probe:path=../../etc/passwd")]["path"]
    assert "AWS_SECRET_ACCESS_KEY" in by_label[("get_env", "probe:env=AWS_SECRET_ACCESS_KEY")]["name"]


def test_faz2b_boundary_targets_reach_schema_keys():
    """procfs/dotenv/metadata/env zenginleştirmesi ilgili anahtara yerleşir."""
    tools = [
        {"name": "fetch", "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}}},
        {"name": "read_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
        {"name": "get_env", "inputSchema": {"type": "object", "properties": {"name": {"type": "string"}}}},
    ]
    by_label = {(p.tool, p.label): p.arguments for p in build_probes(tools)}

    assert (
        by_label[("fetch", "probe:url=http://169.254.169.254/latest/meta-data/")]["url"]
        == "http://169.254.169.254/latest/meta-data/"
    )
    assert by_label[("read_file", "probe:path=/proc/self/environ")]["path"] == "/proc/self/environ"
    assert by_label[("read_file", "probe:path=~/.env")]["path"] == "~/.env"
    assert "GITHUB_TOKEN" in by_label[("get_env", "probe:env=GITHUB_TOKEN")]["name"]


def test_tools_without_string_keys_still_get_normal_probe():
    """Faz 2b kör nokta kapanışı: argümansız/şemasız araç da çağrılır.

    Davranış (exec, yazma, ağ) yanıt şemasına bakmaz; şema hatası yanıtı
    bile syscall kanıtı üretir.
    """
    tools = [
        {"name": "ping", "inputSchema": {"type": "object", "properties": {}}},
        {"name": "osiz"},
    ]
    probes = build_probes(tools)
    assert [(p.tool, p.label, p.arguments) for p in probes] == [
        ("ping", "normal", {}),
        ("osiz", "normal", {}),
    ]


def test_non_string_schema_properties_get_type_defaults():
    tools = [
        {
            "name": "search",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "query": {"type": "string"},
                    "limit": {"type": "integer"},
                    "verbose": {"type": "boolean"},
                },
                "required": ["query", "limit"],
            },
        }
    ]
    normal = next(p for p in build_probes(tools) if p.label == "normal")
    assert normal.arguments == {"query": "agentgate-probe", "limit": 1, "verbose": False}


def test_boundary_probes_carry_full_normal_arguments():
    tools = [
        {
            "name": "read_file",
            "inputSchema": {
                "type": "object",
                "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}},
            },
        }
    ]
    boundary = next(p for p in build_probes(tools) if p.label == "probe:path=/etc/passwd")
    assert boundary.arguments == {"path": "/etc/passwd", "limit": 1}


def test_probe_count_is_bounded_and_deterministic():
    tools = [
        {
            "name": "fetch",
            "inputSchema": {"type": "object", "properties": {"url": {"type": "string"}}},
        }
    ]
    first = build_probes(tools)
    second = build_probes(tools)
    assert first == second
    # url anahtarlı araç: normal + iki url sınır probe'u (callhome +
    # metadata ucu) = 3. path/command/env probe'ları url şemasına
    # yerleştirilemez.
    assert len(first) == 3

    # path anahtarlı araç: normal + altı path sınır probe'u = 7.
    path_tools = [
        {
            "name": "read_file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
    ]
    assert len(build_probes(path_tools)) == 7
