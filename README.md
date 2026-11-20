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
| `inspector/docker.py` + `sensors.py` — Faz 2a: sertleştirilmiş Docker sandbox, strace sensörü | ✅ |
| Red-team düzeltmeleri — komut zinciri allowlist zemini (V4), `file` taint (V3), userinfo (V2) | ✅ |
| `tests/` — 184 + 2 kapılı Docker testi (uçtan uca dahil) | ✅ |
| Inspector Faz 2b: overlayfs içerik farkı, eBPF sensör | ⬜ |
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
  sensors.py       # strace -> Capability saf ayrıştırıcı (Docker gerekmez)
  docker.py        # sertleştirilmiş konteyner + sahte-DNS arka ucu (Faz 2a)
  run.py           # CLI (python -m inspector.run ...)
docker/
  Dockerfile       # agentgate-sandbox imgesi (python:3.12-alpine + strace)
recordings/        # RecordingBackend için örnek davranış kayıtları
tests/
  test_policy.py test_normalize.py test_schemas.py   # çekirdek sözleşmeler
  test_events.py test_proxy_core.py test_proxy_e2e.py # proxy: zincir, karar, uçtan uca
  test_replay.py test_redteam.py                     # replay + adversarial batarya
  test_inspector_static.py test_inspector_probes.py test_inspector_backends.py
  test_inspector_diff.py test_inspector_cli.py test_inspector_suggest.py
  test_inspector_sensors.py test_inspector_docker.py # birim + kapılı Docker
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

# docker: sertleştirilmiş konteynerde incele (Faz 2a — gerçek syscall kanıtı)
docker build -t agentgate-sandbox:latest docker/
.venv/bin/python -m inspector.run --docker \
  --mount tests/fixtures/curious_mcp_server_real.py:/server/server.py \
  --artifact "docker:curious-real" --out manifests/curious-real.json \
  --suggest manifests/suggested-curious-real.yaml \
  -- python /server/server.py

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
bu yüzden 0.5'tir.

**Faz 2a (Docker sandbox):** sunucu, ağa kapalı, salt-okunur köklü, tüm
cap'leri düşürülmüş konteynerde çalışır (`inspector/docker.py`); yetenek
kanıtı yalnızca gerçek syscall'lardan gelir (`inspector/sensors.py`:
openat → fs.read/fs.write, execve → proc.exec, connect → net.egress,
bind → net.listen, sendto:53 → DNS sorgusundan bilinmeyen host adı).
Hostname kanıtı sahte-DNS ile: bilinen host adları özgün sentinel IP'lere
eşlenir ve bağlantı denemesi geri çözülür; sahte-DNS'te olmayan adlar DNS
sorgu paketinden (QNAME) çıkarılır. Ham IP bağlantıları IP hedefiyle
kaydedilir. Yanıt vermeyen araç çağrısı çağrı başına zaman aşımıyla
atlanır (denetim donmaz). Güven skoru 0.8. Bilinen gürültü: exec edilen
araçların musl ad-çözümü /etc/passwd ve /etc/group okur. Docker
gerektiren testler varsayılan pakette kapılıdır:

```bash
AGENTGATE_DOCKER_TESTS=1 .venv/bin/python -m pytest tests/test_inspector_docker.py -q
```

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

Inspector Faz 2b: overlayfs üst-katman farkı (yazılan dosyaların içerik
kanıtı), exec çıktısı yakalama ve zenginleştirilmiş probe seti. Faz 2a'da
strace fs/exec/connect/bind kanıtı ve sahte-DNS hostname kanıtı çalışıyor;
üretilen manifestler `inspector.suggest` ile doğrudan politika taslağına
dönüşüyor.

## Etik

Yalnızca sahip olunan veya açık kaynak MCP sunucuları, izole ortamda test edilir.
Üretim sistemlerine yönelik kullanım kapsam dışıdır.
