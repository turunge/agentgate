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


def test_tools_without_string_schema_produce_nothing():
    tools = [{"name": "ping", "inputSchema": {"type": "object", "properties": {}}}]
    assert build_probes(tools) == []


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
    # url anahtarlı araç: normal + yalnızca url sınır probe'u = 2.
    # path/command/env probe'ları url şemasına yerleştirilemez.
    assert len(first) == 2

    # path anahtarlı araç: normal + dört path sınır probe'u = 5.
    path_tools = [
        {
            "name": "read_file",
            "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}},
        }
    ]
    assert len(build_probes(path_tools)) == 5
