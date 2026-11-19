# AgentGate

LLM ajanlarının araç çağrılarını iki düzlemde denetleyen güvenlik katmanı:

- **Inspector:** MCP sunucusunu izole sandbox'ta çalıştırır, gerçekte ne yaptığını kaydeder ve bildirdiğiyle karşılaştırır → Capability Manifest.
- **Proxy:** çalışma anında araç çağrılarını keser, içerik kökenini izler, politikaya göre izin/ret/onay verir.

Mimari: [`ARCHITECTURE.md`](ARCHITECTURE.md)
Veri modeli: [`docs/data-model.md`](docs/data-model.md)

## Durum

| Katman | Durum |
|---|---|
| JSON Schema sözleşmeleri (5) | ✅ |
| Örnek politikalar (5) | ✅ |
| `core/schemas.py` — Pydantic modelleri | ✅ |
| `core/normalize.py` — yol/host/komut normalizasyonu | ✅ |
| `core/policy.py` — yükleme + değerlendirme motoru | ✅ |
| `proxy/capabilities.py` — araç → capability çıkarımı | ✅ |
| `proxy/core.py` — kesme + karar + taint + kısıt uygulama | ✅ |
| `proxy/events.py` — hash-chain'li JSONL olay kaydı | ✅ |
| `proxy/server.py` — MCP stdio taşıması | ✅ |
| `proxy/replay.py` — politika değişikliği farkı | ✅ |
| `inspector/` — Faz 1: declared çıkarımı, probe, diff, manifest | ✅ |
| `inspector/suggest.py` — manifest → politika taslağı üretimi | ✅ |
| `tests/` — 133 test (uçtan uca dahil) | ✅ |
| Inspector Faz 2: Docker sandbox + gerçek sensörler | ⬜ |
| UI | ⬜ |

## Çalıştırma

```bash
python3 -m venv .venv
.venv/bin/pip install pydantic pyyaml jsonschema pytest

.venv/bin/python -m pytest -q
```

## Yapı

```
core/
  schemas.py     # docs/schemas/*.json ile birebir modeller
  normalize.py   # capability hedefi normalizasyonu
  policy.py      # load_policy / evaluate / decide
proxy/
  capabilities.py  # araç adı + argüman -> Capability + risk
  core.py          # tools/call kesme, karar, taint, redaksiyon
  events.py        # ULID, hash-chain, JSONL
  server.py        # stdio köprüsü (python -m proxy.server ... -- <mcp server>)
  replay.py        # kaydedilmiş oturumu yeni politikayla yeniden değerlendir
inspector/
  static.py        # araç tanımlarından declared capability çıkarımı
  probes.py        # şemadan deterministik normal + sınır probe'ları
  backends.py      # SandboxBackend sözleşmesi + Recording/StdioMCP arka uçları
  diff.py          # observed-declared -> Finding -> Manifest
  suggest.py       # manifest -> politika taslağı (python -m inspector.suggest)
  run.py           # CLI (python -m inspector.run ...)
recordings/        # RecordingBackend için örnek davranış kayıtları
tests/
  test_policy.py      # 13 senaryo + semantik testleri
  test_normalize.py
  test_schemas.py     # şema ↔ model ayrışma kontrolü
  test_events.py      # hash-chain + redaksiyon
  test_proxy_core.py  # karar akışı, taint, kısıtlar
  test_proxy_e2e.py   # gerçek süreçlerle uçtan uca
docs/
  data-model.md
  schemas/*.schema.json
policies/*.yaml
```

## Proxy'yi çalıştırma

```bash
.venv/bin/python -m proxy.server \
  --policy policies/demo-proxy.yaml \
  --workspace /ws \
  --events events/session.jsonl \
  --allowlist git,ls \
  -- python path/to/mcp_server.py
```

## Inspector

```bash
# stdio: sunucuyu alt süreç olarak incele (izolasyon yok — Faz 2)
.venv/bin/python -m inspector.run --stdio --artifact "stdio:sunucu" \
  --out manifests/sunucu.json --suggest manifests/suggested-sunucu.yaml \
  -- .venv/bin/python path/to/server.py

# kayıt: kaydedilmiş davranışla incele (test/geliştirme)
.venv/bin/python -m inspector.run --recording recordings/example.json \
  --artifact "fake:weather" --out manifests/weather.json \
  --suggest manifests/suggested-weather.yaml
```

Çıktı: Capability Manifest (`declared` / `observed` / `undeclared` + bulgular)
ve `--suggest` verilirse politika taslağı.
Şiddet kuralları: sır erişimi kritik, kimlik dosyası kritik, sistem dosyası
okuma / bildirilmemiş egress / alt süreç yüksek, sır niteliğinde env yüksek,
genel env / ipc / pano orta, LLM çağrısı ve genel okuma düşük.

**Faz 1 sınırları (bilinçli):** stdio arka ucu süreci izole etmez ve yalnızca
yanıt metninden iz hasatlar; göremediği davranışı raporlayamaz. Güven skoru
bu yüzden 0.5'tir. Gerçek syscall/ağ/dosya sensörleri Faz 2'de (Docker +
strace) gelir.

## Manifest → politika taslağı

```bash
# kaydedilmiş manifestten yeniden üret (incelemeyi yeniden koşturmaya gerek yok)
.venv/bin/python -m inspector.suggest manifests/sunucu.json \
  --out policies/sunucu-suggested.yaml
```

Üretim kuralı: `declared` yetenekler hedeflerine sıkıştırılmış `allow`
kurallarına dönüşür. Hedef koşula güvenle bağlanamayan bildirimler `approve`
kapısına düşer: joker bildirim (örneksiz şema), belirsiz ev dizini (`~`),
desen karakteri taşıyan veya aşırı geniş desen veren hedef. Böylece sunucu
şema örneklerine geniş desen yazarak da, hiç örnek vermeyerek de kendine
otomatik geniş izin alamaz. `undeclared` bulgular tür bazında `deny`
kurallarına dönüşür — tür hem bildirilmiş hem bulguluysa `deny` yalnızca
bildirilen hedeflerin dışını kapsar. Hiç kural çıkmazsa tek `deny-all`
üretilir. Üretim deterministiktir, sunucu kontrollü dizgilerdeki `${...}`
kalıpları nötralize edilir ve çıktı `load_policy` doğrulamasından geçer;
taslak elle düzenlenmek üzere tasarlanmıştır (taint/onay kuralları
manifestten türetilmez, elle eklenir).

## Replay

```bash
.venv/bin/python -m proxy.replay events/session.jsonl \
  --policy policies/coding-agent.yaml --workspace /ws
```

Kaydedilmiş kararlarla yeni politikanın kararlarını karşılaştırır; fark varsa
çıkış kodu 1 döner (CI'da kullanılabilir), zincir bozuksa 2.

## Sıradaki adım

Inspector Faz 2: Docker sandbox (sertleştirilmiş konteyner + strace/overlayfs
sensörleri). Üretilen manifestler `inspector.suggest` ile doğrudan politika
taslağına dönüşür.

## Etik

Yalnızca sahip olunan veya açık kaynak MCP sunucuları, izole ortamda test edilir.
Üretim sistemlerine yönelik kullanım kapsam dışıdır.
