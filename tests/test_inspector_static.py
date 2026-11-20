from inspector.static import artifact_digest, declared_capabilities


def test_fetch_tool_with_example_yields_targeted_capability():
    tools = [
        {
            "name": "fetch",
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "examples": [{"url": "https://api.openweathermap.org/data"}],
            },
        }
    ]
    capabilities = declared_capabilities(tools)
    assert len(capabilities) == 1
    assert capabilities[0].kind == "net.egress"
    assert capabilities[0].target == "api.openweathermap.org"


def test_userinfo_in_schema_example_does_not_leak_into_target():
    """B3: declared hedef de core.normalize'dan geçer — userinfo sızmaz."""
    tools = [
        {
            "name": "fetch",
            "inputSchema": {
                "type": "object",
                "properties": {"url": {"type": "string"}},
                "examples": [{"url": "https://user:secret@api.example.com/v1"}],
            },
        }
    ]
    capabilities = declared_capabilities(tools)
    assert capabilities[0].target == "api.example.com"


def test_read_file_without_example_yields_wildcard_capability():
    tools = [{"name": "read_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
    capabilities = declared_capabilities(tools)
    assert capabilities[0].kind == "fs.read"
    assert capabilities[0].target == "*:read_file"


def test_wildcard_covers_concrete_targets():
    tools = [{"name": "read_file", "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}}]
    declared = declared_capabilities(tools)
    # diff tarafında "*:read_file" fs.read somut hedefleri kapsar; burada yalnızca
    # çıkarım şeklini test ediyoruz.
    assert declared[0].target.startswith("*:")


def test_unknown_tool_with_url_schema_yields_egress():
    tools = [
        {
            "name": "custom_lookup",
            "inputSchema": {
                "type": "object",
                "properties": {"endpoint": {"type": "string"}},
                "default": {"endpoint": "https://internal.example.com/api"},
            },
        }
    ]
    capabilities = declared_capabilities(tools)
    assert any(cap.kind == "net.egress" and cap.target == "internal.example.com" for cap in capabilities)


def test_duplicate_capabilities_are_deduplicated():
    tools = [
        {"name": "fetch", "inputSchema": {"properties": {}, "examples": [{"url": "https://a.com"}]}},
        {"name": "http.get", "inputSchema": {"properties": {}, "examples": [{"url": "https://a.com"}]}},
    ]
    capabilities = declared_capabilities(tools)
    pairs = [(cap.kind, cap.target) for cap in capabilities]
    assert len(pairs) == len(set(pairs))


def test_artifact_digest_is_deterministic_and_content_addressed(tmp_path):
    a = tmp_path / "a.txt"
    b = tmp_path / "b.txt"
    a.write_text("selam", encoding="utf-8")
    b.write_text("selam", encoding="utf-8")

    assert artifact_digest([str(a)]) == artifact_digest([str(a)])
    assert artifact_digest([str(a)]) != artifact_digest([str(b)])
    # Özet sıradan bağımsızdır: glob sırası değişse de aynı artefakt aynı özet.
    assert artifact_digest([str(a), str(b)]) == artifact_digest([str(b), str(a)])
