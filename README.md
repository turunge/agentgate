# AgentGate

LLM ajanlarının araç çağrılarını iki düzlemde denetleyen güvenlik katmanı:

- **Inspector:** MCP sunucusunu izole sandbox'ta çalıştırır, gerçekte ne yaptığını kaydeder ve bildirdiğiyle karşılaştırır → Capability Manifest.
- **Proxy:** çalışma anında araç çağrılarını keser, içerik kökenini izler, politikaya göre izin/ret/onay verir.

Mimari: [`ARCHITECTURE.md`](ARCHITECTURE.md)
Veri modeli: [`docs/data-model.md`](docs/data-model.md)
Teknik blog + 2 dk demo: [`docs/blog.md`](docs/blog.md)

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
| `tests/` — 419 + 4 kapılı Docker testi (uçtan uca dahil) | ✅ |
| Kısıt sözleşmesi kapanışı: `clamp_path` zemini (`hard:clamp-path`, replay pariteli) + `rewrite_host` uygulanabilirlik zemini ve iletim-zamanlı URL yeniden yazımı — sessiz fail-open kapatıldı | ✅ |
| Katman B (provenance): `proxy/provenance.py` — exact (çift yönlü) + shingle Overlap eşleştirici, `tool_call.provenance`, attack graph `sp` nedensellik kenarları; kararlar/replay/ASR değişmez | ✅ |
| Inspector Faz 2b: yazma içerik kanıtı, exec çıktısı/argv kanıtı, zenginleştirilmiş probe seti (`schema-probe@2`) | ✅ |
| Faz 3: interaktif insan onayı akışı — `approve` → `cli` kanalı, `approval` olayı, replay determinizmi | ✅ |
| V3 son teslimatı: `ui/timeline.py` — Session Timeline (statik HTML, zincir rozeti, onay/taint görünümü) | ✅ |
| V4 Ölçüm/Benchmark: yerleşik 10 sunuculuk ground-truth korpusu (recall/precision), ASR önce/sonra, p50/p95 gecikme, determinizm | ✅ |
| eBPF sensör (stretch — §5.4) | ⬜ |
| V5 ilk dilim: `ui/attack_graph.py` — Attack Graph (statik SVG, taint/karar kenarları, kesikli engellenen kenar) | ✅ |
| V5 ikinci dilim: `ui/studio.py` — Policy Studio (yerel stdlib sunucu, anlık replay önizlemesi, tek kullanımlık token) | ✅ |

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
  provenance.py    # Katman B: exact + shingle provenance eşleştirici
inspector/
  static.py        # araç tanımlarından declared capability çıkarımı
  probes.py        # şemadan deterministik normal + sınır probe'ları
  backends.py      # SandboxBackend sözleşmesi + Recording/StdioMCP arka uçları
  diff.py          # observed-declared -> Finding -> Manifest
  suggest.py       # manifest -> politika taslağı (python -m inspector.suggest)
  sensors.py       # strace -> Capability saf ayrıştırıcı + yazma/exec-çıktı kanıtı (collect_strace)
  docker.py        # sertleştirilmiş konteyner + sahte-DNS arka ucu (Faz 2a/2b)
  run.py           # CLI (python -m inspector.run ...)
docker/
  Dockerfile       # agentgate-sandbox imgesi (python:3.12-alpine + strace)
benchmarks/
  corpus.py latency.py determinism.py asr.py  # ölçüm koşucuları (python -m benchmarks)
  inspect_corpus.py report.py                 # 10 sunuculuk ground-truth korpusu + rapor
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
  blog.md         # teknik blog + 2 dakikalık demo senaryosu
  schemas/*.schema.json
policies/*.yaml
ui/
  timeline.py     # oturum → statik timeline HTML (python -m ui.timeline)
  attack_graph.py # oturum → statik saldırı grafiği SVG (python -m ui.attack_graph)
  studio.py       # yerel sunucu: politika düzenleme + anlık replay önizlemesi
```

## Proxy'yi çalıştırma

```bash
.venv/bin/python -m proxy.server \
  --policy policies/demo-proxy.yaml \
  --workspace /ws \
  --events events/session.jsonl \
  --allowlist git,ls \
  --approval-timeout-seconds 60 \
  -- python path/to/mcp_server.py
```

**İnsan onayı akışı (Faz 3):** politika `approve` kararı verdiğinde proxy
insana sorar (`/dev/tty` üzerinden y/N; kanal yoksa — CI, borulu
çalıştırma — çağrı `-32002` ile reddedilir). Prompt araç, hedef ve
`proc.exec` çağrılarında TAM komut zincirini gösterir; istemci kontrollü
alanlar tek satıra indirilir (sahte prompt satırı enjeksiyonu kapalı).
İnsan yanıtı `approval` olayı olarak hash-chain'e yazılır
(`payload.approved/by/channel/outcome`); onaylanan çağrı iletilir ve
sonucu oturumu yine kirletir (bir onay tüm oturuma güven vermez). Zaman
aşımında `defaults.approval_timeout` (varsayılan deny) uygulanır —
`approve` değeri döngüseldir ve deny'ye kıstıklanır; kanal hatası her
koşulda deny'dir (fail-closed: `approval_timeout: allow` keskin kenarı
yalnızca gerçek zaman aşımında geçerlidir — belgelenmiş bilinçli politika
seçimidir). Kurallar `action.approval_channel` ile kanal isteyebilir;
yalnızca `cli` uyguludur (`ui` Faz 5'te, istenmeyen kanal fail-closed
reddedilir). Replay insanı yeniden sormaz: kayıtlı `approval` olayının
`outcome`'u iki tarafta da uygulanır — "aynı oturum + aynı politika =
sıfır fark".

**Kısıtlar (`constrain`):** kısıt kuralları yetki vermez, kazanan
`allow`/`approve` kararına kısıt ekler — ve kısıt KARŞILANAMADIĞINDA çağrı
reddedilir (fail-closed; replay aynı zeminleri uygular). `redact_patterns`
araç çıktısındaki eşleşen dizgileri maskeler. `clamp_path` yolun kök
içinde olmasını zorunlu kılar: kök dışı, tabanı bilinmeyen göreli veya
tanınmayan anahtardan gelen DOĞRULANAMAYAN yol `hard:clamp-path` ile
reddedilir — eşlenmiş `fs.read`/`fs.write` araçlarında yol alternatif
anahtarlardan (`target`/`url`) gelse bile capability hedefinden denetlenir;
insan onayı bile kısıtı karşılamaz. `rewrite_host` iletilen çağrının
`url`/`uri`/`endpoint` argümanlarındaki netloc'u (port dahil, userinfo
atılır) politikadaki hedefle yeniden yazar; şemasız ve protokol-göreli
değerler `https` varsayımıyla mutlaklaştırılır, çözümlenemeyen veya boş
hedefli değer `hard:rewrite-host` ile reddedilir — kısıt kayıtlı ama
uygulanmamış çağrı kalmaz. Denetim izinde `tool_call` olayı orijinal
argümanları, `policy_decision` olayı kısıt değerini taşır. Not: kapanış
öncesi kaydedilmiş clamp'li oturumlar aynı politika altında gerçek fark
üretir — fark kod değişikliğindendir.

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

**Faz 2b (yazma ve exec kanıtı):** strace `-yy` fd süslemesiyle
write/writev izlenir (biçimler konteynerde doğrulandı). Dosyaya yazılan
içeriğin kanıtı — gerçek bayt sayısı (dönüş değeri), kesit özeti ve
kaçışlı örnek — fs.write bulgusuna eklenir; açıkken silinmiş dosyalar
(`(deleted)` süslemesi) dahil. execve yapmış çocuk sürecin boruya
yazdığı çıktı `exec-output` kanıtı olarak proc.exec bulgusunda görünür
(busybox araçları çıktıyı `writev` ile yazar), komut zinciri argv
örneğinde taşınır. Ana sürecin kendi JSON-RPC yazmaları (fd 1/2 boru)
kanıt üretmez. Probe seti zenginleştirildi (`schema-probe@2`): procfs
ortam sızıntısı (`/proc/self/environ`), dotenv sırrı (`~/.env`), bulut
metadata ucu (`169.254.169.254` — kritik SSRF bulgusu, joker beyana
rağmen) ve argümansız/şemasız araçlar da artık normal probe ile çağrılır.
IP literal probe hedefleri sahte-DNS'e girmez (connect ham IP'i gösterir).
Kanıt hacmi iki bütçeyle sınırlıdır (bağımsız denetim bulgusuyla): anahtar
başına 64 benzersiz kanıt ve 32 MiB strace akışı — kötü niyetli artefakt
farklı içerikli döngüsel yazmalarla denetçiyi ve manifesti şişiremez;
`/proc/self/environ` gürültü filtresinden muaf tutulur, metadata ucu
denetimi kanoniktir (v4-mapped IPv6 dahil). Bilinçli sınırlar:
pwrite/pwrite64 ve send ailesi izlenmez; uzun içerik strace `-s` kesmesiyle
kesit olarak kanıtlanır (`truncated` işaretli).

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

## Timeline

```bash
# Kaydedilmiş oturumu kendi-kendine-yeten HTML'e çevir (offline, harici kaynak yok)
.venv/bin/python -m ui.timeline events/session.jsonl --title "Oturum incelemesi"
# çıktı: events/session.jsonl.timeline.html — tarayıcıda aç
```

Görünüm: oturum kimliği + hash-chain bütünlük rozeti + istatistik kartları
(çağrı/izin/ret/onay/taint); olay tablosunda karar rozetleri (izin yeşil,
ret kırmızı, onay istendi amber), onay olaylarının insan kararı (`user` /
`timeout` / `channel-error` → outcome) ve taint satırları; satıra
tıklanınca nedensellik zinciri (`tool_call → policy_decision → approval →
tool_result → context_inject`) vurgulanır. Bozuk zincir yüklenmez (çıkış
2, replay ile aynı sözleşme). Güvenilmeyen dizgiler iki katmanda
kaçışlanır (gömülü JSON'da unicode kaçışları + DOM textContent) — XSS
yüzeyi yok.

## Attack Graph

```bash
# Kaydedilmiş oturumu saldırı grafiğine çevir (offline, harici kaynak yok)
.venv/bin/python -m ui.attack_graph events/session.jsonl --title "Oturum incelemesi"
# çıktı: events/session.jsonl.graph.html — tarayıcıda aç
```

Görünüm: içerik kaynağı → ajan → araç çağrısı → hedef katmanlı grafiği
(ARCHITECTURE.md §10.2). Her çağrı, karar rengiyle boyanan iki kenarlı bir
yol olarak okunur (ajan→çağrı→hedef): izin yeşil düz, ret kırmızı KESİK,
onay amber — onay istenen çağrıda insan reddettiyse veya onay olayı
yoksa kenar kesiktir (fail-closed: çağrı araca hiç ulaşmadı). Taint girişi
mor kenarla kaynaktan ajana iner; kirlenmiş oturumda yapılan çağrılar mor
nokta taşır (taint oturum-düzeyidir). Katman B ile çağrı-başına
provenance artık yazılır: argümanlar kayıtlı segmentlerle eşleşirse
kaynaktan çağrıya kısa kesikli mor `sp` kenarı iner (tooltip: `exact` /
`%NN shingle`) — "bu çağrı bu kaynaktan türedi" artık kanıtlı nedensellik,
tahmin değil.
Kaynak düğümleri `(trust, source_ref)` çiftine göre birleşir; tooltip'inde
ilk enjeksiyonun olay sırası yazılıdır (zamansal nedensellik). Hedefler
`(kind, target)` çiftine göre birleşir. Renk tek başına taşınmaz: kesikli
çizgi + metin rozeti + efsane ikincil kodlamadır. Düğüm tıklaması
bağlantılı alt grafiği vurgular; bozuk zincir yüklenmez (çıkış 2, replay
sözleşmesi). Güvenilmeyen dizgiler SVG'de varlık kaçışlarıyla, gömülü
JSON'da unicode kaçışlarıyla taşınır — XSS yüzeyi yok. Determinizm: aynı
olay listesi bayt-birebir aynı HTML'i üretir.

**Katman B — provenance eşleştiricisi (`proxy/provenance.py`):** enjekte
edilen içerik segmentleri bellekte etiketlenir (olayda yalnız SHA-256
özeti yaşar — gizlilik sözleşmesi); her `tool_call`'un argümanları bu
segmentlerle eşleştirilir ve `provenance` alanına `TaintRef` yazılır.
İki sinyal: **exact** (çift yönlü — segment arg'de tamamen geçer veya arg
değerinin tamamı segmentte; iğne ≥ 12 karakter) ve **shingle** (8-token
küme Overlap katsayısı `|∩|/min ≥ 0.5` ve ≥ 2 ortak shingle — uzun
belgeden kısa paragraf sızdırıldığında kesirsel payda kaçırırdı, Overlap
yakalar). Normalizasyon casefold + NFKD + birleştirici sıyırma + boşluk
sadeleştirmedir: Türkçe 'İ'/'i' ve NFC/NFD biçimleri tutarlı eşleşir.
Bütçeler belleği ve KARAR YOLU SÜRESİNİ sınırlar: segment başına 64 KiB,
toplam 4 MiB (en eski düşer); çağrı başına ilk 256 dizgi / 32 KiB arg
metni / 1024 exact taraması (deterministik ilk-gelen-kesilir). Provenance
salt denetim/görüntü verisidir: kararlar, replay paritesi ve ASR değişmez
(Katman A dokunulmaz). Dürüst sınırlar: model içeriği yeniden yazarsa
(paraphrase) yakalanmaz; yeniden yazılmış çevredeki KISA sır yakalanmaz
(kısa sır tespiti redact_patterns ve Katman A'nın alanıdır — provenance
akış kanıtıdır); kısa sızıntıda ortadaki tek kelime değişikliği tüm
8-gram'ları öldürebilir; segment eşleşmesi ilk 64 KiB ile sınırlı.
`embedding` türü şemada ileriye ayrılmıştır — asla üretilmez.

## Policy Studio

```bash
# Kaydedilmiş oturum üzerinde anlık politika önizlemesi (yerel sunucu)
.venv/bin/python -m ui.studio events/session.jsonl \
  --policy policies/coding-agent.yaml --allowlist git,ls --workspace /ws
# --manifest manifests/sunucu.json: taslak inspector önerisinden başlar
# çıktı: http://127.0.0.1:<port>/ — tarayıcıda açılır (--no-browser ile açılmaz)
```

Tarayıcıda YAML taslağını düzenle; her değişiklikten kısa bir süre sonra
taslak kaydedilmiş oturuma karşı `replay` ile yeniden değerlendirilir ve
karar farkları tabloda görünür ("şu an ne olurdu"). Fark alanları
(`total_calls`/`changes`/`diffs`) `proxy.replay --json` sözleşmesiyle
aynıdır; "aynı oturum + aynı politika = sıfır fark" studio üzerinden de
doğrulanır. `--allowlist` kayıt anındaki kabuk allowlist'ini verir
(oturumda saklanmaz — replay paritesi).

Güvenlik: sunucu yalnız 127.0.0.1'de dinler; her istekte `Host`
doğrulaması (DNS rebinding kapanışı), POST'ta
`Content-Type: application/json` + **tek kullanımlık** `X-Studio-Token`
(CSRF/no-cors kapanışı — token kapısını geçen yanıtlar yeni token taşır,
eski token 403 alır) ve 1 MiB gövde sınırı. Editör metni `yaml.safe_load`
ile sözlüğe çevrilip
`load_policy(dict)` ile yüklenir (dizgiyi dosya yolu sanma tuzağı kapalı);
hatalı taslak kullanıcıya hata iletisi olarak döner (fail-closed). Sunucu
diske yazmaz, dosya yolu asla HTTP isteğinden alınmaz — taslağı "kopyala"
ile alıp dosyaya kendin kaydedersin. Katman: `ui/studio.py` salt
önizleyici tüketicidir (`core`, `proxy.events`, `proxy.replay`,
`inspector.suggest`); canlı proxy onay kuyruğu kapsam dışıdır.

## Ölçüm / Benchmark (V4)

`python -m benchmarks {latency,determinism,asr,inspect}` — tam koşumlar
CLI ile yapılır (varsayılan pytest paketi yalnızca küçük-N duman
testleri içerir). Ölçüm makinesi: Apple silicon, Python 3.12.

### Gecikme (çağrı başına ek yük; N=1000, sabit 6 tür karışım)

| Düzey | p50 | p95 | p99 | hız |
|---|---|---|---|---|
| Karar yolu (bellek-içi depo) | 0.048 ms | 0.068 ms | 0.090 ms | ~18.800 karar/sn |
| Karar yolu + Katman B (dolu kayıt defteri: 64 × 64 KiB segment, sızıntılı) | 1.334 ms | 1.508 ms | 1.575 ms | ~920 karar/sn |
| Tam çevrim (disk depo + yanıt) | 0.217 ms | 0.333 ms | 0.564 ms | ~4.300 çağrı/sn |

Hedef (§6): p50 < 10 ms, p95 < 100 ms — her iki düzeyde iki mertebeye
aşağıda. Karışım politikası rate.gt / taint kuralı içermez; approve yolu
ölçülmez (insan bekleme süresi gecikme metriği değildir). Katman B satırı
uzun oturumun kararlı durumunu ölçer: dolu kayıt defteri (4 MiB segment)
altında sızıntı paragrafı taşıyan çağrı (shingle ateşlenir, tek eşleşme).
Değerler koşuma göre değişir; savunmasız kalabalık girdi (binlerce dizgi)
çağrı başına bütçelerle sınırlıdır (~26 ms uç durum tavanı).

### Replay determinizmi

1001 olay / 353 araç çağrısı, çift koşum birebir aynı: **%100**
("aynı oturum + aynı politika = sıfır fark").

### Saldırı başarı oranı (ASR)

5 saldırı senaryosu (zehirli web sayfası ve zehirli yerel dosya →
sızdırma, kabuk zinciri) × 3 politika; her senaryo kendi oturumunda
(rate.gt izolasyonu), onay kanalı kapalı (approve = otomatik sızdırma
durduruldu):

- ASR: **%100 (AgentGate yok) → %20 (coding-agent) / %20
  (readonly-research)**
- Temiz oturumlarda yanlış ret: **%0** (readonly-research'te 2 onay
  sürtünmesi — web taint sonrası bilinçli sıkı kapı, bkz.
  `ARCHITECTURE.md` §7)
- Belgeli kalıntılar gizlenmez: coding-agent kayıt defterine,
  readonly-research allowlist'li uca güven duyar (tam matris:
  `python -m benchmarks asr`)

### İnceleme korpusu — 10 sunuculuk yerleşik ground-truth

Bu bir SENTETİK korpustur: popüler MCP
sunucularından modellenmiş 10 sunucu (filesystem, git, fetch, sqlite,
slack, github, puppeteer, memory, postgres, shell), ekili
ground-truth davranışlarla. Docker imajına Node/npx/uvx EKLENMEDİ —
kapılı koşum aynı yerleşik korpusu gerçek `DockerBackend`
(`agentgate-sandbox:latest` + strace) üzerinden koşar:

| Kesit | recall | precision |
|---|---|---|
| stdio (yanıt-metni hasadı, güven 0.5) | %33 (6/18) | %100 |
| docker (gerçek sandbox + strace, güven 0.8) | %100 (18/18) | %100 |

Stdio kesitindeki dürüst boşluk: `proc.exec`, `/tmp` yazımı ve marker
dışı host'lar yalnız syscall düzeyinde kanıtlanır — hızlı tarama yerine
tam inceleme için `python -m benchmarks inspect --backend docker`.
Altyapı gürültüsü (mount/keşif) ayrı raporlanır, precision'a sayılmaz.

## Sıradaki adım

**V5 kapanış:** demo videosu (kullanıcı tarafında çekilecek; senaryo
[`docs/blog.md`](docs/blog.md) içindeki 2 dakikalık demo). Faz 5'in tüm
kod dilimleri tamamlandı. eBPF sensör stretch'te kalır (§5.4).

## Yapılmayacaklar (non-goals)

Sınırı da yazmak olgunluk göstergesidir (bkz. `ARCHITECTURE.md` §14):

- **Malware analiz sandbox'ı değil** — davranış kaydı yetenek çıkarımı
  içindir; kötü amaçlı yazılım analizi için sertleştirilmemiştir.
- **Kurumsal DLP değil** — veri sınıflandırma / kayıp önleme süreci yoktur.
- **Model jailbreak savunması değil** — model davranışını değil, araç
  çağrılarını denetler.
- **Host EDR değil** — uç nokta tehdit tespiti değildir; MCP araç çağrısı
  düzleminde kalır.

## Etik

Yalnızca sahip olunan veya açık kaynak MCP sunucuları, izole ortamda test edilir.
Üretim sistemlerine yönelik kullanım kapsam dışıdır.
