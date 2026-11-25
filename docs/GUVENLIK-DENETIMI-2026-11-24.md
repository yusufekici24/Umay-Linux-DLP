# LinuxDLP 1.1.1 — Yapı, Eksik ve Güvenlik Denetimi + Yol Haritası

**Tarih:** 24 Kasım 2026 · **Kapsam:** `agent/`, `server/`, `web/`, `scripts/`, `packaging/`, `deployments/`
**Yöntem:** 5 Sonnet denetim ajanı paralel, salt okunur çalıştı (ajan, sunucu API/auth, altyapı/dağıtım, web, ürün eksikleri). Opus bulguları kodda tek tek doğruladı, build/test/zafiyet taramalarını kendisi çalıştırdı. Hiçbir dosya değiştirilmedi.

**Güven etiketleri:** ✅ **Opus doğruladı** (kod satırı okundu ya da araç çıktısı alındı) · 🔎 **Ajan bildirdi** (kod alıntısı var, Opus satır satır tekrar okumadı) · ❓ **Olası** (çalışma zamanı varsayımına dayanıyor)

---

## 1. Ölçümler (Opus çalıştırdı)

| Kontrol | Ajan | Sunucu | Web |
|---|---|---|---|
| `go build` / `go vet` | ✅ temiz | ✅ temiz | — |
| `go test -race ./...` | ✅ 7 paket geçti | ✅ 6 paket geçti | test yok |
| Test kapsamı (öne çıkanlar) | monitor %11,6 · control %19,3 · policy %27,6 · quarantine %50,6 · reporter/enroll/localnotify %0 | api %10,0 · worker %4,1 · search %9,5 · auth/ws/notify/ldap %0 | 0 test dosyası |
| `govulncheck` (koddan erişilen) | **38 açık** (Go stdlib + gorilla/websocket) | **44 açık** (stdlib + x/net + x/text) | — |
| `npm audit --omit=dev` | — | — | **3 yüksek, 1 orta** |
| ESLint | — | — | 28 hata (çoğu `any`) |

Derleme araç zinciri `go 1.25.0` ve hiç yama almamış. Bulunan açıkların çoğu `net/http`, `crypto/tls` ve `crypto/x509` içinde, en geç **Go 1.26.11** ile kapanıyor. npm tarafındaki açıklar: `axios` ≤1.19 (prototype pollution), `follow-redirects` 1.16.0–1.16.1 (kimlik bilgisi sızıntısı), `react-router` ≤7.18.1 (açık yönlendirme). Hepsinin düzeltmesi var.

---

## 2. Güçlü yönler (doğrulanmış)

- Repoda ve git geçmişinde sır yok. `.gitignore` kapsamlı. Release ve lisans özel anahtarları repo dışında duruyor.
- TLS 1.3 zorunlu. JWT RS256 ile sabit, `alg=none` ve HS karışıklığı kapalı.
- Ajan kimliği mTLS ile kuruluyor: sertifika seri numarası agent_id'ye çözülüyor. İptal her istekte uygulanıyor. Bir ajan başka bir ajan adına olay gönderemiyor.
- Panelde XSS yüzeyi yok: `dangerouslySetInnerHTML` kullanılmıyor, React kaçışı devrede. CSP, HSTS, XFO, COOP ve CORP sıkı ayarlı. CORS başlığı yok, CSRF yüzeyi yok (Bearer kullanılıyor).
- Dosya yüklemede 20 MB tavanı, parça başına 256 KB sınır ve beyaz liste var. XXE ve path traversal yok.
- SMTP, LDAP ve Kerberos sırları AES-256-GCM ile şifreleniyor. Panelde `********` olarak maskeleniyor.
- Önceki sıkılaştırmalar yerinde: imzalı update, replay koruması, audit anchoring, girdi doğrulama, rate-limit.

---

## 3. Bulgular

### 3.1 KRİTİK / YÜKSEK

| # | Bulgu | Yer | Güven |
|---|---|---|---|
| **K1** | **LDAP üzerinden yerel admin ele geçirme.** Yerel kullanıcıya yanlış parola girilince kod aynı kullanıcı adıyla LDAP'a düşüyor. LDAP başarılı olursa **yerel kaydın rolüyle** (ör. `admin`) token üretiliyor. Dizinde `admin` adlı bir hesabı olan herkes paneli admin olarak ele geçirir. LDAP girişi, yöneticinin pasifleştirdiği hesabı da yeniden aktif yapıyor (`active: true`). | `server/internal/api/auth.go:117-121, 160-173` | ✅ |
| **K2** | **RBAC sunucuda uygulanmıyor.** Rol "ekranları" yalnızca arayüzde. Sadece JWT isteyen uçlarda rol kontrolü hiç yok: olay listesi ve CSV dışa aktarımı, audit log, raporlar, politika ve parmak izi okuma, alarm kapatma/triyaj/e-posta gönderme. `viewer` rolündeki biri API'yi doğrudan çağırarak tüm olay ve audit verisini okur, alarmları kapatır. | `server/cmd/server/main.go:336-430`, `auth/middleware.go:67` | ✅ |
| **K3** | **Refresh token, 7 gün geçerli bir erişim anahtarı gibi çalışıyor.** `Verify` token türünü ayırt etmiyor. Refresh ucu, logout ve JWT iptali yok. Kullanıcı silinse ya da pasifleştirilse bile token süresi dolana kadar çalışıyor (K2 ile birleşince tüm okuma uçları açık kalıyor). | `server/internal/auth/jwt.go:70-115`, `middleware.go:17-38` | ✅ |
| **K4** | **Yamasız Go araç zinciri.** go1.25.0 ile derleniyor. Koddan erişilen 38 (ajan) ve 44 (sunucu) bilinen açık var. `gorilla/websocket` 1.5.3, `x/net` 0.53 ve `x/text` 0.37 de güncel değil. | `agent/go.mod`, `server/go.mod` | ✅ govulncheck |
| **K5** | **Web bağımlılık açıkları:** axios, follow-redirects ve react-router'da yüksek önemde açıklar. | `web/package-lock.json` | ✅ npm audit |
| **K6** | **`install-server.sh` her çalıştırmada veritabanını siliyor.** Onay sormadan, hatayı yutarak `DROP DATABASE linuxdlp; DROP USER dlp` çalıştırıyor. `deploy-server.sh` güncelleme sırasında bu betiği çağırıyor; tüm olay, alarm ve politika verisi gider. | `scripts/install-server.sh:65-66` | ✅ |
| **K7** | **Kurulum betiklerinde tedarik zinciri ve yetki yükseltme açıkları:** <br>• OpenSearch apt deposu `trusted=yes` ile ekleniyor, bu imza doğrulamasını kapatıyor. <br>• `deploy-server.sh` SSH sunucu doğrulamasını kapatıyor (`StrictHostKeyChecking=no`) ve parolayı `sshpass -p` ile komut satırında taşıyor (`ps`'te görünür). <br>• `cluster-install.sh` düğümlerde `/tmp/dlp-os` ve `/tmp/dlp-app` dizinlerini **777** yapıyor, anahtarları oraya koyuyor, sonra root olarak `provision.sh` çalıştırıyor. O düğümdeki herhangi bir kullanıcı root olabilir. | `install-server.sh:95`, `cluster-install.sh:353,385,443`, `deploy-server.sh:49-51` | ✅ |
| **K8** | **CA özel anahtarı sunucu servisine açık.** `ca.key` dosyası `dlp-server` grubuna 640 izinle açık ve `config.env` içinde `TLS_CA_KEY` olarak tanımlı. CA 10 yıl geçerli. Sunucuda bir dosya okuma açığı olursa saldırgan istediği kadar geçerli ajan sertifikası üretir. | `scripts/install-server.sh:201,304` | ✅ |
| **K9** | **Sunucuya ulaşılamazsa ajan hiç başlamıyor.** `register` hatası `log.Fatal` ile sonlanıyor. Çevrimdışı açılan bir dizüstünde hiçbir izleme çalışmıyor. Kullanıcı ağı kesip yeniden başlatarak DLP'yi kapatabilir. | `agent/cmd/agent/main.go:157-160` | ✅ |
| **K10** | **Dosya izleme kolayca atlatılıyor.** `.bak`, `.old`, `.tmp`, `.cache` ve `.part` uzantılı dosyalar her yerde taranmıyor, USB dahil: `cp tckn.csv /media/usb/x.csv.bak` hiç taranmaz. Ajan ayrıca `/build/`, `/run/`, `/snap/` ve `/.var/app/` gibi alt dizin hariç tutmaları da bildirdi. Bunlar Ubuntu'da snap Firefox'un indirme klasörünü de kapsıyor. | `agent/internal/monitor/file.go:92-97, 701` | ✅ uzantılar · 🔎 dizinler |
| **K11** | **"Engelle" (block) çoğu kanalda gerçekte engellemiyor.** Ağ, yazıcı, süreç ve pano kanallarında `block` sadece önem derecesini "kritik" yapıyor. Dosya kanalında ise dosya yazılıp kapandıktan **sonra** karantinaya alınıyor. Doküman "işlem engellenir" diyor; vaat ile davranış uyuşmuyor. | `monitor/network.go:232-235`, `cups.go:134-139`, `enforce.go` | ✅ |

### 3.2 ORTA

| # | Bulgu | Yer | Güven |
|---|---|---|---|
| O1 | HTTP sunucularında `ReadHeaderTimeout` ve `IdleTimeout` yok. Giriş yapmadan Slowloris saldırısıyla bağlantılar tüketilebilir. | `server/cmd/server/main.go:496,513` | ✅ |
| O2 | İlk admin parolası `log.Warn` ile journald'ye ve SIEM'e düz metin olarak yazılıyor. | `server/internal/bootstrap/init.go:111` | ✅ |
| O3 | Toplu kayıt token'ı süresiz kullanımlı ve 10 yıl geçerli; DB'de düz metin. `deb/setup.conf` herkesin okuyabildiği **664** izinle duruyor ve token'ı içeriyor. `used_count` artışı atomik değil, bu demo lisansındaki 3 ajan sınırının aşılmasına izin veriyor. | `bootstrap/init.go:132`, `deb/setup.conf` | ✅ |
| O4 | `hardware_id` aynı olan bir kayıt, ajanı `status=active` yapıp sertifika serisini değiştiriyor. İptal edilmiş bir makine yeni sertifikayla yeniden aktif olabilir. Başka bir ajanın `hardware_id`'si bilinirse o ajanın kaydı devralınabilir. | `server/internal/api/agents.go:59-72` | ✅ kod · ❓ devralma |
| O5 | `reload_config` komutu ajanı öldürüyor. Kod kendine SIGHUP gönderiyor ama SIGHUP için işleyici yok. Ajan yeniden başlayana kadar en az 10 sn izleme yapılmıyor. | `agent/internal/control/command.go:265`, `main.go:235` | ✅ |
| O6 | Karantina temizliği orijinal değiştirilme zamanına bakıyor. Değiştirilme zamanı eski bir dosya karantinaya girdiği gün siliniyor, delil kayboluyor. Karantina için kota da yok. | `agent/internal/quarantine/quarantine.go:180` | ✅ |
| O7 | `/run/dlp-agent` altındaki bildirim dosyaları 0644 izinli. Her yerel kullanıcı diğer kullanıcıların olaylarını okuyabiliyor (yol, kural, maskeli eşleşme). Gerekçe (justify) yanıt dizinine kullanıcı oturumunun yazamayabileceği de bildirildi. | `agent/internal/localnotify/localnotify.go:40-75`, `justify.go:42` | ✅ sızıntı · ❓ justify |
| O8 | OCR ile çıkarılan metinde kural yalnızca **ilk 500 karaktere** uygulanıyor. | `agent/internal/monitor/ocr.go:125` | ✅ |
| O9 | İçerik taramasında kör noktalar: aynı dosyaya 30 sn içinde gelen ikinci yazma taranmıyor; düz metinde 128 KB okuma sınırı var; PDF'lerde sıkıştırılmış (Flate) akışlar çözülmüyor, yani çoğu gerçek PDF taranmıyor; zip/gz/tar arşivleri açılmıyor; UTF-16 kaydedilmiş CSV boş dönüyor. | `monitor/file.go:~335-560` | 🔎 |
| O10 | Pano izleme, kullanıcının oturum ortamı olmadan servis uid'iyle çalışıyor. Hata yutulduğu için muhtemelen hiç çalışmıyor. | `monitor/clipboard.go:100-140` | ❓ |
| O11 | Güncelleme: `ProtectSystem=strict` altında `/usr/bin`'e yazılamıyor, yerinde güncelleme işlemiyor. Bu bilinçli bir karar, ama panel uzaktan güncelleme düğmesini hâlâ gösteriyor. Sürüm düşürme (eski imzalı binary'yi yeniden gönderme) de engellenmiyor. | `control/command.go:~190-290`, unit dosyası | 🔎 |
| O12 | Yalnızca `update` komutu imzalı. `shutdown`, `quarantine_*` ve politika güncellemeleri imzasız. Ele geçirilmiş bir sunucu boş politika göndererek tüm filoyu sessizleştirebilir. | `control/command.go`, `policy/engine.go` | 🔎 |
| O13 | Komut satırı loglarında parola maskeleme zayıf. `-pSECRET`, `--password=`, `curl -u user:pass` ve `Bearer` gibi biçimler sunucuya düz metin gidiyor. | `monitor/process.go:293` | 🔎 |
| O14 | Worker'da Redis `LPush` hatası kontrol edilmiyor ve ardından `LRem` çalışıyor; olay sessizce kayboluyor. Alarm kuyruğu güvenilir olmayan `BRPOP` kullanıyor, bildirim başarısızsa yeniden deneme yok. | `server/internal/worker/pool.go:199-216, 259-305` | 🔎 |
| O15 | Kurulum Redis'te `appendonly` ve `noeviction` ayarlarını yapmıyor; olay kuyruğu kayba açık. Tek düğümlü OpenSearch'te güvenlik eklentisi kapalı. | `scripts/install-server.sh:72-79,109` | ✅ |
| O16 | Panelin canlı akışı token'ı URL'de taşıyor (`?access_token=`); proxy loglarına düşer. Token `localStorage`'da tutuluyor. | `auth/middleware.go:43-51`, `web/src/hooks/useEventStream.ts:24` | ✅ |
| O17 | Alarm e-postasının konu satırına ajan verisi (`hostname` vb.) CRLF temizliği yapılmadan giriyor; başlık enjeksiyonu mümkün. | `server/internal/notify/notifier.go:~365,712-742` | ❓ |
| O18 | DB bağlantısında `DB_SSLMODE=disable` varsayılan. Şema yalnızca GORM AutoMigrate ile yönetiliyor; sürümlü migration yok (`migrations/` dizini boş). | `config/config.go:109`, `db/postgres.go:55` | 🔎 |
| O19 | Sunucu systemd unit'i ajanınkine göre zayıf (`SystemCallFilter`, `CapabilityBoundingSet` vb. yok). Sunucu `0.0.0.0` üzerinde dinliyor ve güvenlik duvarı ayarı yok. | `packaging/server/.../dlp-server.service` | 🔎 |
| O20 | Paketler ve release imzasız: `SHA256SUMS`, imza ve SBOM yok. CI'da test, vet ve zafiyet taraması adımı yok; yalnızca release workflow'u var. | `Makefile`, `.github/workflows/release.yml` | ✅ |
| O21 | Sır şifreleme başlatılamazsa sunucu yalnızca uyarı verip devam ediyor, sırları düz metin yazıyor (fail-open). `webhook_headers` şifrelenmiyor. | `server/cmd/server/main.go:~63`, `api/settings.go` | 🔎 |
| O22 | Parola politikası yalnızca 8-72 karakter. MFA yok. Hesap kilidi IP bazlı, kullanıcı bazlı değil. `session_timeout_min` ayarı hiçbir yerde kullanılmıyor. | `api/users.go:70`, `auth/security.go` | 🔎 |
| O23 | Yedekleme ve felaket kurtarma otomasyonu yok; yalnızca dokümanda elle `pg_dump` var ve oradaki DB adı da yanlış. | `docs/TOPOLOGY.md:191-205` | 🔎 |
| O24 | `db-reset.sh` varsayılan kesim tarihini sabit kodluyor; `--with-noise` ile `audit_logs` da siliniyor (ISO 27001 A.8.15'e aykırı). Betik git'e girmemiş. | `scripts/db-reset.sh:38,87-91` | 🔎 |

### 3.3 DÜŞÜK
- CSV dışa aktarımında formula injection koruması yok. **ORTA'dan DÜŞÜK'e indirildi:** `type` sunucuda sabit listeyle doğrulanıyor, `details` JSON olduğu için `{` ile başlıyor (`reports.go:214-222`).
- `/health` ucu kimlik doğrulamasız olarak sürümü ve aktif ajan sayısını döndürüyor. Ajanın sağlık sunucusu da kimliksiz.
- Audit log sunucuda hash zinciriyle korunmuyor. Başarısız girişler audit tablosuna yazılmıyor. `writeAudit` hataları yutuyor.
- Lisans kontrolü saat geri alınarak atlatılabilir. Replay koruması yalnızca bellekte tutuluyor, yeniden başlatmada sıfırlanıyor.
- Admin ayarlarındaki webhook, LDAP ve OpenSearch URL'lerinde SSRF filtresi yok (etkisi admin yetkisiyle sınırlı).
- Disk tamponu dolduğunda önem derecesine bakmadan en eski olayı siliyor. Hariç tutma kalıpları içerikte de eşleştiği için kullanıcı içeriğe kalıbı ekleyerek tespiti atlatabilir.
- DEB dizinleri 775 izinli. Sunucu paketinde `prerm`/`postrm` yok.

### 3.4 Reddedilen ajan iddiası
- "Prometheus `/metrics` ucu yok" iddiası **yanlış**: `server/cmd/server/main.go:322`'de `METRICS_TOKEN` korumalı bir uç var.

---

## 4. Ürün eksikleri (fonksiyonel)

| Alan | Durum |
|---|---|
| Gerçek önleme (inline block) | Yalnızca dosyada ve yazıldıktan sonra karantina. `fanotify` ile yazmadan önce engelleme, USB izin/ret listesi (VID/PID/seri), salt okunur mount ve CUPS iş iptali yok. |
| Kanal kapsamı | Bluetooth/OBEX, MTP/telefon, bulut senkron istemcileri, tarayıcı yüklemeleri, QUIC/HTTP3, IPv6 SNI ve bayt hacmi yok. E-posta izleme yalnızca yerel MTA spool'larına bakıyor. |
| İçerik sınıflandırma | Regex, doğrulayıcılar ve bulanık parmak izi var. EDM (kayıtlı veri eşleme), arşiv açma, PDF Flate çözme ve ML sınıflandırma yok. |
| Politika | Kullanıcı/AD grup kapsamı, zaman penceresi, uygulama ve alan adı izin listesi, ağ konumuna göre politika yok. |
| Soruşturma | Delil (gölge) kopyası, vaka yönetimi ve SLA, ticket entegrasyonu yok. Olay korelasyonu ve zaman çizelgesi ekranı yok. |
| Entegrasyon ve kimlik | CEF/LEEF çıktısı, SAML/OIDC, TOTP/MFA yok. Sunucuda `GET /api/v1/audit` var ama panelde audit ekranı yok. |
| Platform | Yalnızca DEB ve amd64 var. RPM (RHEL/Rocky/Alma), ARM64, Ansible rolü ve imzalı APT/YUM deposu yok. |
| Operasyon | Sürümlü DB migration, yedekleme ve felaket kurtarma, Redis/PG yüksek erişilebilirliği, yük testi ve kapasite rehberi, OpenAPI dokümanı yok. |
| Kalite | CI test hattı yok, web'de hiç test yok, API ve worker kapsamı %4-10, E2E test yok. |

---

## 5. Yol haritası

### Çalışma modeli (hat yapısı)

```
 Kullanıcı (karar + PR merge)
        ▲
        │ PR + doğrulama raporu
 ┌──────┴───────────────────────────────────────────────┐
 │ OPUS 5.5 — kontrol katmanı                           │
 │  • iş paketini tanımlar, kabul ölçütünü yazar        │
 │  • Sonnet çıktısının diff incelemesi                 │
 │  • go build/vet/test -race, govulncheck, npm audit,  │
 │    web build/lint, gerekiyorsa senaryo testi         │
 │  • reddet → geri bildirimle Sonnet'e iade             │
 └──────┬───────────────────────────────────────────────┘
        │ iş paketi (dal başına bir paket)
 ┌──────┴──────────┬──────────────┬──────────────┐
 │ Sonnet: ajan    │ Sonnet:      │ Sonnet: web/ │
 │ (Go agent/)     │ sunucu       │ altyapı/CI   │
 └─────────────────┴──────────────┴──────────────┘
```

- Her iş paketi ayrı bir dalda ve testleriyle birlikte gelir. Opus doğrulamadan PR açılmaz. PR'ları kullanıcı merge eder.
- Ajan geliştirme makinesinde kurulu olduğu için `git checkout` yapılmaz; dallar worktree'de açılır. Aksi halde ajan kaynak dosyaları karantinaya alabilir.
- Her fazın sonunda sürüm artırılır (`make bump`) ve CHANGELOG girdisi yazılır.

### Faz 0 — Acil güvenlik yamaları (1–2 hafta) · sürüm 1.1.2

| Paket | İçerik | Kabul ölçütü |
|---|---|---|
| 0.1 Kimlik | K1: LDAP yalnızca `auth_source=ldap` hesaplarda denensin, pasif hesap yeniden aktifleşmesin, yerel admin LDAP'tan muaf olsun. K3: `typ=access` zorunlu olsun; refresh ve logout uçları eklensin; `jti` kara listesi tutulsun; her istekte `active` durumu kontrol edilsin. | Testler: LDAP çakışması token vermez; pasif hesap giriş yapamaz; refresh token erişimde 401 alır. |
| 0.2 Yetki | K2: Sunucuda ekran/izin middleware'i olsun, her route için izin eşlemesi tanımlansın. | Viewer'ın audit, olay dışa aktarımı ve alarm e-postası çağrıları 403 döner (tablo testi). |
| 0.3 Bağımlılık | K4/K5: Go 1.26.11+ kullanılsın; x/net, x/text ve websocket güncellensin; `npm audit fix` uygulansın. | `govulncheck` ve `npm audit` sıfır erişilebilir açık gösterir. |
| 0.4 Sunucu | O1 timeout'lar eklensin; O2 admin parolası loglanmasın; O21 sır şifreleme başlatılamazsa sunucu dursun. | Birim testleri. |
| 0.5 Betik | K6 DROP yalnızca `--fresh` ile ve onayla çalışsın; K7 `trusted=yes`, 777 dizinler, `StrictHostKeyChecking=no` ve argv'deki parola kaldırılsın; `deb/setup.conf` 600 olsun. | `shellcheck` temiz; yeniden kurulum veriyi korur. |
| 0.6 Ajan | K9 ajan çevrimdışı başlasın (önbellekteki politika + backoff); O5 SIGHUP işleyicisi eklensin; O6 karantinada `Chtimes` ya da `QuarantinedAt` kullanılsın; O8 OCR'da tam metin değerlendirilsin. | Birim testleri; ajan sunucusuz başlayıp olay üretir. |
| 0.7 CI | Her PR'da go vet, `test -race`, govulncheck, npm audit, web build ve lint çalışsın. Action'lar SHA'ya sabitlensin. | Ana dala CI'sız merge yapılamaz. |

### Faz 1 — Doğruluk ve dayanıklılık (1–2 ay) · 1.2.0
- **Tespit doğruluğu:** K10 hariç tutmaları daraltılsın; O9'daki kör noktalar kapatılsın (akışlı tarama, PDF Flate, arşiv açma, UTF-16, içerik değişimine göre tarama); "taranamadı" olayı üretilsin.
- **Yerel IPC:** O7 için kullanıcı başına UNIX soketi ve `SO_PEERCRED` kullanılsın. O10 pano izleme kullanıcı oturumundaki daemon'a taşınsın.
- **Olay hattı:** O14 Redis yazmaları güvenilir yapılsın; alarmlar BLMOVE ile alınsın ve bildirimler yeniden denensin. O15 Redis AOF ve `noeviction` ayarlansın.
- **Kayıt ve PKI:** O3 token'lar hash'li saklansın, sınırlı ve atomik kullanılsın. O4 yeniden kayıt admin onayı istesin. K8 CA anahtarı servisten ayrılsın, servis yalnızca ara CA kullansın.
- **Veri katmanı:** O18 sürümlü migration (goose ya da golang-migrate) + advisory lock; DB TLS kullanılsın.
- **Hesap güvenliği:** O22 TOTP MFA, kullanıcı bazlı kilit ve parola politikası; `session_timeout_min` ayarı bağlansın.
- **Dürüstlük:** K11 her kanal için "engeller / raporlar" matrisi yazılsın, doküman düzeltilsin.
- **Kalite hedefi:** api, worker ve monitor paketlerinde kapsam ≥ %50; web'de auth, routing ve RuleBuilder testleri.
- **Paketleme:** O20 `SHA256SUMS` + imza + SBOM; O19 sunucu unit'i sertleştirilsin.

### Faz 2 — Gerçek önleme ve platform (2–4 ay) · 1.3.0
- `fanotify` ile yazmadan önce engelleme ve süreç/uid bilgisi; USB izin/ret listesi ve salt okunur mount; CUPS iş iptali.
- O12 politika ve yüksek etkili komutlar Ed25519 ile imzalansın. O11 güncellemeyi root yetkili bir yardımcı servis yapsın; sürüm düşürme engellensin, sağlık kontrolü ve geri alma eklensin.
- RPM ve ARM64 paketleri, imzalı depo, Ansible rolü; Rocky 9 ve Ubuntu 22/24 üzerinde E2E testi.
- O23 şifreli yedek zamanlayıcısı ve felaket kurtarma runbook'u; OpenSearch güvenlik eklentisi açılsın.
- O16 token HttpOnly cookie'ye taşınsın, canlı akış için kısa ömürlü bilet kullanılsın. Audit log sunucuda hash zinciriyle korunsun, başarısız girişler kaydedilsin.

### Faz 3 — Soruşturma ve uyumluluk (4–8 ay) · 1.4.0
- Delil (gölge) kopyası (şifreli, saklama süreli, erişimi audit'li), vaka yönetimi, ServiceNow/Jira webhook şablonları.
- EDM, KVKK ve PCI rapor şablonları, ISO 27001 kontrol-kanıt eşlemesi (A.5.33, A.8.15, A.8.16, A.8.20, A.8.24).
- CEF/LEEF çıktısı, SAML/OIDC, panelde audit ekranı.
- Ağ izlemesinde QUIC, IPv6 ve bayt hacmi; Bluetooth ve MTP; bulut senkron istemcileri.
- 5.000 ajanlık yük testi ve kapasite rehberi.

### Faz 4 — Rekabetçi derinlik (8–12 ay) · 2.0.0
- Çoklu kiracılık (MSSP), uç noktada veri keşfi (diskteki veriyi tarama), tarayıcı eklentisi, ML sınıflandırma (opsiyonel).
- Redis Sentinel ve PostgreSQL replikası ile yüksek erişilebilirlik.
- Bağımsız sızma testi ve ISO 27001 sertifikasyon destek dosyası.

---

## 6. Bu denetimde yapılmayanlar
- Çalışma zamanı testi yapılmadı. Ajan ve sunucu çalıştırılmadı; pano, justify ve CRLF bulguları ❓ olarak kaldı.
- 🔎 işaretli bulgularda kod alıntısı ajandan geldi; Opus o satırları tek tek yeniden okumadı.
- Rakip özellik kıyaslaması genel bilgiye dayanıyor.
