# Değişiklik Günlüğü

Bu dosya LinuxDLP'nin sürümler arasındaki değişikliklerini kayıt altına alır.
Biçim [Keep a Changelog](https://keepachangelog.com/tr/1.1.0/) yaklaşımını,
sürümleme [SemVer](https://semver.org/lang/tr/) kurallarını izler.

**Sürümleme politikası:** `agent/VERSION` ve `server/VERSION` **eş tutulur**.
Her yeni özellik/düzeltme devreye alınırken PATCH bir artırılır (`make bump`);
MINOR ve MAJOR elle belirlenir. Sürüm numarası build sırasında `-ldflags` ile
binary'ye gömülür ve `.deb` paket sürümüne yansır.

**Değişiklik türleri:** `Eklendi` · `Değişti` · `Düzeltildi` · `Güvenlik` · `Kaldırıldı`

---

## [Yayınlanmamış]

---

## [1.3.0] — 2026-11-24

Faz 2 sıkılaştırma sürümü (gerçek önleme, imzalı kontrol kanalı, oturum, yedekleme).

### Güvenlik

- **İmzalı kontrol kanalı (O12).** Sunucu ayrı bir Ed25519 kontrol anahtarıyla
  (`/var/lib/dlp-server/control_sign.key`) politika zarfını ve tüm ajan
  komutlarını (hedef `agent_id` + zaman damgalı) imzalar; ajan anahtarı ilk
  kayıtta sabitler (TOFU) ve imzasız/yanlış imzalı/başka ajana ait içeriği
  uygulamaz. Politika sürümü ajanda monoton ve kalıcı (eski politikayla geri
  alma reddedilir); komut replay listesi diske kalıcı. Opsiyonel yerel taban
  (`policy.min_rules`, `policy.baseline_file`): kuralları boşaltan politikaya
  karşı.
- **Güvenli güncelleme (O11).** Ajan doğrulanmış binary'yi yalnızca hazırlar;
  root yetkili ayrı `dlp-agent-updater` (systemd path + oneshot) imzayı ve
  sürümü yeniden doğrular, **sürüm düşürmeyi reddeder**, atomik yerleştirir,
  60 sn sağlık kontrolü başarısızsa geri alır. Panel uzaktan güncellemesi artık
  `ProtectSystem=strict` altında çalışıyor.
- **Panel oturumu (O16).** Refresh token yalnızca `HttpOnly; Secure;
  SameSite=Strict` cookie'de; access token yalnızca bellekte (localStorage'da
  token yok). Cookie'li uçlarda `Origin`/`Sec-Fetch-Site` kontrolü. Canlı akış
  30 sn'lik tek kullanımlık biletle açılıyor (`?access_token=` kaldırıldı);
  logout/pasifleştirmede açık akış kapanıyor.
- **Audit bütünlüğü.** `audit_logs` SHA-256 hash zinciri (advisory lock ile
  sıralı), `GET /api/v1/audit/verify` ilk kırık kaydı raporlar
  (`docs/OTURUM-VE-AUDIT.md`).
- **OpenSearch güvenliği.** `install-server.sh --opensearch-secure`: güvenlik
  eklentisi açık, TLS (ara CA), yalnızca olay indekslerine yetkili `dlp_server`
  kullanıcısı.

### Eklendi

- **USB aygıt denetimi.** Ayarlar → Özellikler: `off | audit |
  block_unlisted | readonly_unlisted` + `vid:pid[:serial]` izin listesi;
  listede olmayan aygıt sysfs `authorized=0` ile bağlanmaz ya da salt okunur
  yapılır.
- **USB yazma engeli (fanotify).** `usb_write=block` iken çıkarılabilir
  medyaya yazma amaçlı açmalar yazılmadan önce reddedilir (içerikten bağımsız;
  içerik tabanlı yazma-öncesi engelleme fanotify ile mümkün değildir).
  Zaman aşımı/çözülemeyen açma için `fanotify_fail: open|closed`.
- **Yazıcı.** `block` kuralı eşleşen CUPS işi iptal ediliyor (`cancel`;
  ajan `lpadmin` grubuna ekleniyor).
- **Yedekleme ve felaket kurtarma (O23).** `dlp-backup.sh` (pg_dump + config +
  veri dizini, age ya da openssl ile şifreli, SHA-256, saklama süresi),
  `dlp-restore.sh`, `dlp-backup.timer` (opt-in: `install-server.sh --backup`),
  `docs/FELAKET-KURTARMA.md`. Kök CA anahtarı varsayılan olarak yedeğe girmez.

### Opus doğrulamasında düzeltilenler

- Ajan unit'inde `~@privileged` fanotify çağrılarını da engelliyordu (USB yazma
  engeli sahada kurulamazdı); `fanotify_init`/`fanotify_mark` geri açıldı.
- İmzalı politika zarfı ≤1.2.x ajanlara gitseydi boş kural setiyle
  körleşirlerdi; zarf artık `?signed=1` ile isteniyor, eski ajanlar geçiş
  süresince düz biçim alıyor (yeni ajan imzasızı yine reddeder).

### Yükseltme notları

- **Önce sunucuyu, sonra ajanları güncelleyin.** 1.3.0 ajan imzasız politika
  kabul etmez; 1.3.0 sunucu eski ajanlara geçiş için düz biçim verir (logda
  uyarı). Eski ajanlar uzaktan güncellenemez (O11 öncesi), `.deb` ile kurun.
- `control_sign.key` yedeklenmeli; kaybolursa ajanlar yeniden enroll gerekir.
- Panel artık yalnızca HTTPS ile çalışır (Secure cookie); kullanıcılar bir kez
  yeniden giriş yapabilir.
- USB denetimi ve yazma engeli varsayılan kapalı (`off`).

---

## [1.2.0] — 2026-11-24

Faz 1 sıkılaştırma sürümü (denetim yol haritası: doğruluk ve dayanıklılık).

### Güvenlik

- **Hesap güvenliği (O22).** TOTP MFA (RFC 6238; kurulum/kapatma profil
  sayfasında, 10 tek kullanımlık kurtarma kodu, admin sıfırlaması,
  `mfa_required_for_admin`). Kullanıcı adı bazlı hesap kilidi (10 hata → 15 dk).
  Parola politikası: en az 12 karakter (`password_min_length`), 3 karakter sınıfı,
  kullanıcı adını içeremez; `POST /api/v1/me/password`. `session_timeout_min`
  artık hareketsizlik zaman aşımı; oturumun mutlak ömrü 12 saat. Parola
  değişikliği / MFA sıfırlama / pasifleştirme o kullanıcının tüm token'larını
  geçersiz kılar (`tokens_valid_after`). Başarısız girişler audit'e yazılır.
- **Kayıt ve PKI (O3, O4, K8).** Kayıt token'ları DB'de yalnızca SHA-256 özeti;
  kullanım sayısı + lisans sınırı tek transaction'da (sınır yarışla aşılamaz).
  Toplu token her ajan paketi indirmesinde yeniden üretilir (30 gün, 100 kullanım);
  "yenile" eski token'ları iptal eder. İptal edilmiş makine yeniden kayıtla
  aktifleşmez; aynı `hardware_id` başka sertifikayla gelirse admin onayı bekler
  (`POST /api/v1/agents/{id}/approve`, panelde "Onay Bekliyor"). Kurulum kök CA +
  ara CA (2 yıl, `pathlen:0`) üretir; servis yalnızca ara CA anahtarını kullanır,
  kök anahtar `root:root 0600` ve config dışında.
- **Yerel IPC (O7, O10).** Bildirim/gerekçe dosyaları kaldırıldı; ajan
  `/run/dlp-agent/ipc.sock` üzerinden `SO_PEERCRED` ile yalnızca ilgili kullanıcıya
  gönderir, gerekçe yanıtını yalnızca isteğin sahibi verebilir. Pano okuma
  kullanıcı oturumundaki daemon'a taşındı (eski root döngüsü çalışmıyordu).
- **Bildirim (O17).** E-posta başlıklarında CR/LF ve kontrol karakterleri
  temizleniyor, Konu RFC 2047 ile kodlanıyor, alıcılar doğrulanıyor; syslog
  mesajı tek satır.
- **Sırlar (O21).** `webhook_headers` at-rest şifreli ve API'de maskeli.
- **Komut satırı maskeleme (O13).** `-pSECRET`, `--password=`, `curl -u`,
  URL içi parola, `Authorization` başlıkları, `*_TOKEN=` vb. maskeleniyor.
- **Veritabanı (O18).** Uzak DB için varsayılan `sslmode=verify-full`
  (`DB_SSLROOTCERT`); DSN değerleri tırnaklı. AutoMigrate advisory lock altında
  + sıralı kod içi migration altyapısı (`docs/VERITABANI-MIGRATION.md`).
- **Sunucu servisi (O19).** systemd sertleştirmesi (ProtectSystem=strict,
  SystemCallFilter, boş CapabilityBoundingSet …); `ADMIN_LISTEN`/`AGENT_LISTEN`;
  `install-server.sh --firewall` (ufw); `prerm`/`postrm` (veri silinmez).
- **Release (O20).** `make release-artifacts`: `SHA256SUMS` + Ed25519 imza +
  CycloneDX SBOM (`tools/sbom`).

### Düzeltildi

- **Tespit (K10, O9).** `.bak/.old/.tmp/.cache` uzantıları artık taranıyor;
  çıkarılabilir medyada uzantı hariç tutması yok; snap/flatpak indirme klasörleri
  taranıyor; tarayıcı indirmesi rename sonrası taranıyor. Akışlı metin tarama
  (128 KB sınırı kalktı), PDF FlateDecode, zip/tar/gz (bomba korumalı), UTF-16,
  içerik değişince yeniden tarama. Taranamayan dosyalar `scan_status:
  unscannable` + neden ile raporlanıyor.
- **Olay hattı (O14).** Redis yazma hatasında olay processing listesinde kalıyor
  (sessiz kayıp yok). Alarm kuyruğu `BLMOVE` + yeniden deneme (üstel, 5 deneme)
  + dead-letter; yeni metrikler.
- **Dürüstlük (K11).** `docs/KANAL-DAVRANIS-MATRISI.md`; dokümanlar, panel
  metinleri ve ajan bildirimi "engellendi" iddiasını yalnızca gerçekten
  uygulanan yerde kullanıyor.
- `writeAudit` hataları loglanıyor; kararsız lisans testi düzeltildi.

### Yükseltme notları

- Aynı makineye yeni sertifikayla yeniden kurulan ajan admin onayı bekler.
- Eski toplu kayıt token'ı 30 gün / 100 kullanımla sınırlanır; yeni kurulumlar
  için paneldan ajan paketini yeniden indirin.
- `webhook_headers` panelde maskeli görünür; değiştirmek için yeniden yazın.
- Uzak PostgreSQL kullanıyorsanız `DB_SSLROOTCERT` verin ya da `DB_SSLMODE`'u
  açıkça ayarlayın.
- Yeni parola kuralı yalnızca yeni/değişen parolalara uygulanır.

---

## [1.1.2] — 2026-11-24

Faz 0 güvenlik sürümü: 2026-11-24 denetimindeki (`docs/GUVENLIK-DENETIMI-2026-11-24.md`)
acil bulguların kapatılması.

### Güvenlik

- **K1 — LDAP/Kerberos ile yerel hesap devralma kapatıldı.** Hesaplara kimlik
  kaynağı (`auth_source`: local/ldap/kerberos) eklendi. Yerel hesapta yanlış
  parola artık LDAP'a düşmüyor; LDAP/Kerberos aynı adlı yerel hesaba (ör.
  `admin`) token vermiyor; pasif hesap LDAP girişiyle yeniden aktifleşmiyor.
  Eski sürümlerin LDAP/Kerberos hesaplarına verdiği sabit parolalar açılışta
  tespit edilip kullanılamaz hale getiriliyor.
- **K2 — Rol yetkileri sunucuda uygulanıyor.** JWT isteyen her rota için açık
  izin kuralı (`server/internal/auth/rbac.go`); kuralı olmayan rota reddedilir
  (fail-closed). viewer ve özel roller salt-okunur; alarm triyajı/kapatma/
  e-posta admin+analyst. Rota–kural eşleşmesi testle korunur.
- **K3 — Oturum güvenliği.** Token'lara tür (`typ`) ve `jti` eklendi; korumalı
  uçlar yalnızca erişim token'ı kabul eder. `POST /api/v1/auth/refresh`
  (tek kullanımlık rotasyon) ve `POST /api/v1/auth/logout` (iptal listesi:
  Redis + bellek) eklendi. Her istekte kullanıcının var/aktif olduğu kontrol
  edilir ve rol DB'den alınır (≤30 sn önbellek; kullanıcı güncellemede temizlenir).
  Panel 401'de bir kez yeniler, çıkışta logout ucunu çağırır.
- **K4/K5 — Bağımlılıklar.** Go 1.26.11 araç zinciri (`toolchain` satırı);
  gorilla/websocket (GO-2026-6278), pgx 5.13, go-ldap 3.4.15, go-ntlmssp 0.1.1,
  x/net 0.63, x/text 0.44, x/crypto 0.59. Web: axios 1.21, react-router 7.18,
  vite 8.3, zod 4.6. `govulncheck` ve `npm audit`: 0 açık.
- **K6 — `install-server.sh` artık veriyi silmiyor.** Mevcut veritabanı, CA,
  JWT anahtarları ve `config.env` korunur. Silme yalnızca `--fresh` + onay
  (etkileşimsiz: `--fresh --yes-i-know`).
- **K7 — Kurulum betikleri.** OpenSearch deposunda `trusted=yes` kaldırıldı
  (imza doğrulanır); SSH'ta `StrictHostKeyChecking=accept-new` + kalıcı
  known_hosts; parolalar argv yerine `SSHPASS`/stdin ile; `cluster-install.sh`
  777 `/tmp` dizinleri yerine 0700 `mktemp -d`; `curl -k` kullanımları CA ile
  doğrulanıyor.
- **O1** — HTTP sunucularına `ReadHeaderTimeout`, `IdleTimeout`, `MaxHeaderBytes`.
- **O2** — İlk admin parolası loga yazılmıyor; `/var/lib/dlp-server/initial-admin-password`
  (0600, `ADMIN_PASSWORD_FILE` ile değiştirilebilir).
- **O3 (kısmi)** — `setup.conf` paket içinde 0600.
- **O21** — Sır şifreleme başlatılamazsa sunucu duruyor (fail-closed).

### Düzeltildi

- **K9 — Ajan sunucuya ulaşamasa da başlıyor.** Diskteki son politika (yoksa
  varsayılanlar) ile izleme başlar, kayıt arka planda backoff ile yeniden
  denenir; olaylar disk tamponunda bekler.
- **O5** — `reload_config` (SIGHUP) ajanı sonlandırmıyor; config yeniden
  yüklenir, politika tazelenir.
- **O6** — Karantina saklama süresi dosyanın eski tarihinden değil karantinaya
  alınma anından sayılıyor (delil erken silinmiyor); toplam boyut için uyarı
  eşiği `monitor.quarantine_warn_mb` (varsayılan 2048).
- **O8** — OCR metninde kurallar ilk 500 karakter yerine metnin tamamına
  (1 MiB'a kadar) uygulanıyor.
- **O15** — Kurulum Redis'te `appendonly yes`, `appendfsync everysec`,
  `maxmemory-policy noeviction` ayarlıyor.
- `.deb` sunucu paketi `/var/lib/dlp-server` ve `/var/log/dlp-server`
  dizinlerini oluşturuyor.

### Eklendi

- **CI** (`.github/workflows/ci.yml`): her PR'da go vet, gofmt, `test -race`,
  govulncheck (ajan + sunucu) ve web için `npm audit`, lint, build. Action'lar
  commit SHA'sına sabit.

- `scripts/opensearch-reconcile.sh` — arama indeksindeki **fazla** belgeleri
  temizler. Sunucuda çalıştırılır; indeksteki her belgenin PostgreSQL'de
  karşılığı olup olmadığına bakar ve karşılığı olmayanları siler.
  1.1.1'deki saklama süpürmesi yalnızca **zamana** bakar; elle silinen
  kayıtların (panelden silinen ajanın olayları, `db-reset.sh` ile temizlenen
  test verisi) indeksteki kopyaları saklama süresi dolana kadar orada kalır.
  Bu script farkı kimlik bazında kapatır.
  Varsayılan davranış yalnızca tarama + onay; PostgreSQL'e erişilemezse veya
  `events` tablosu boşsa hiçbir şey silinmez (fail-closed).

### Değişti

- Web lint hataları (28) temizlendi; davranış değişmedi.
- Kod tabanı `gofmt` ile biçimlendirildi.

### Yükseltme notları

- viewer rolü artık alarm triyajı/kapatma/yorum/e-posta yapamaz ve audit,
  olay CSV'si gibi yalnızca rolün ekranlarına bağlı verileri okuyabilir.
- Mevcut oturumlar yükseltmeden sonra geçersiz olur (token türü yok); kullanıcılar
  yeniden giriş yapar.
- İlk admin parolası artık journal'da değil, yukarıdaki dosyada.

---

## [1.1.1] — 2026-08-11

### Eklendi

- **Performans ve Kapasite ekranı** (panel → Sistem → Performans, yalnızca admin).
  Ham metriklerin yanında bir **değerlendirme motoru** çalışır: her bulgu için
  seviye (ok/info/warn/critical), ne olduğu ve ne yapılması gerektiği yazılır.
  Ekran şu soruları sayıya bağlar:
  - OpenSearch ne kadar yoğun çalışıyor (indeksleme/arama hızı ve gecikmesi,
    düğüm başına JVM heap · CPU · disk, thread pool kuyruk/red sayaçları)
  - Shard'lar dolu mu (shard başına boyut 50 GB yumuşak sınıra, belge sayısı
    Lucene'in ~2,1 milyar sert sınırına göre; sınıra kalan gün projeksiyonu)
  - Arama kopyası eksiksiz mi (PostgreSQL olay sayısı ↔ indeks belge sayısı)
  - Filebeat gerekli mi (mimari gerekçesiyle birlikte cevaplanır)
- `GET /api/v1/performance` — performans/kapasite raporu (admin).
- `internal/telemetry` örnekleyici: 15 saniyede bir örnek alır, bellekte son
  1 saati tutar. Panel grafiklerinin kaynağıdır; OpenSearch küme sorguları
  istek başına değil örnekleme turunda bir kez yapılır.
- `internal/search/stats.go` — küme sağlığı, indeks ve düğüm telemetrisi
  (`_cluster/health`, `_cat/indices`, `_nodes/stats`).
- `POST /api/v1/events/index-dead-letter/requeue` — kalıcı olarak
  indekslenemeyen olayları yeniden indeksleme takvimine alır (admin).
- `OPENSEARCH_SHARDS` ve `OPENSEARCH_REPLICAS` ortam değişkenleri. Yalnızca
  indeks ilk oluşturulurken uygulanır; çok düğümlü kümede replika 1 önerilir.
- Yeni Prometheus metrikleri: `linuxdlp_events_indexed_total`,
  `linuxdlp_events_index_failed_total`, `linuxdlp_events_index_retried_total`,
  `linuxdlp_events_index_recovered_total`, `linuxdlp_events_index_dead_total`,
  `linuxdlp_events_index_dropped_total`, `linuxdlp_index_retry_depth`,
  `linuxdlp_index_dead_depth`.
- Redis düşürme politikası (`maxmemory-policy`) denetimi. Kuyruk barındıran
  Redis'te `noeviction` dışındaki politikalar işlenmemiş olayları silebilir;
  bu artık eviction gerçekleşmeden **önce** bulgu olarak raporlanır.

### Düzeltildi

- **OpenSearch indeksleme hataları artık yeniden deneniyor.** Önceden hata
  yalnızca loglanıp yutuluyordu: olay PostgreSQL'de kalıyor ama arama
  indeksine hiç girmiyordu ve bunu ölçen bir sayaç yoktu. Artık başarısız
  olayın kimliği bir yeniden deneme takvimine (Redis ZSET) alınıyor ve üstel
  geri çekilmeyle (30 sn → 30 dk, en fazla 6 deneme) tekrar deneniyor.
  Yeniden denemede kayıt PostgreSQL'den okunur; böylece akış sunucu yeniden
  başlasa da sürer ve saklama süresi dolup silinmiş bir olay yanlışlıkla
  indekslenmez. Tüm denemeleri tükenen olaylar index dead-letter'a alınır ve
  panelden yeniden kuyruğa alınabilir.
- **Saklama süresi artık arama indeksine de uygulanıyor.** Süpürücü önceden
  yalnızca PostgreSQL'den siliyordu; süresi dolan olaylar OpenSearch
  indeksinde kalmaya devam ediyordu. Bunun iki sonucu vardı: imha edilmiş
  sayılan veriye Arama ekranından erişilebiliyordu (ISO 27001 A.5.33) ve
  shard gereksiz şişiyordu. Süpürme artık aynı kesim tarihini indekse de
  uygular (`_delete_by_query`, `conflicts=proceed`, 50.000'lik turlar hâlinde);
  hata süpürmeyi durdurmaz, bir sonraki turda tekrar denenir.

### Değişti

- Arama indeksi shard/replika sayısı artık sabit `1/0` değil, yapılandırılabilir.
- Alarm e-postası şablonu yardım metninden `{{user}}`, `{{login_user}}`,
  `{{command}}` ve `{{cmdline}}` kısaltmaları çıkarıldı. Bu kısaltmalar sunucu
  tarafında **desteklenmeye devam ediyor** — şablona elle yazıldıklarında
  doldurulurlar; yalnızca paneldeki öneri listesinde görünmüyorlar.

---

## [1.1.0] — 2026-07-09

Sızma testi bulgularının ardından kapsamlı API/sunucu güvenlik sıkılaştırması.

### Güvenlik

- **Sıkı istek çözme** (`decodeJSON`): `Content-Type: application/json` zorunlu,
  gövde 1 MiB ile sınırlı, fazladan veri reddedilir. Tüm create/update
  uçlarına uygulandı.
- **Mutlak kaynak tavanları**: grup 1000, politika 2000, kullanıcı 1000,
  rol 200, enrollment token 1000. Tavan aşılırsa 409 döner — rate-limit'in
  durduramadığı zamana yayılmış birikimi engeller.
- **Global API rate-limit**: IP başına tüm `/api/` uçlarına 600/dk. Mevcut
  yazma (60/dk) ve arama (30/dk) limitleri korunur.
- **Girdi doğrulama** tamamlandı: RBAC/enrollment açıklamaları, LDAP kullanıcı
  adı ve eşleşmeleri, ayar anahtar/değer boyutları, enrollment kullanım ve süre
  sınırları, toplu atama ve karantina parametreleri, alarm yorumları.
- **Ajan sertleştirme** (ele geçirilmiş kontrol kanalına karşı): WebSocket
  okuma sınırı 16 MiB, politika çekmede `io.LimitReader`, güncelleme binary'si
  256 MiB ile sınırlı, yapılandırmadaki sayısal alanlar aralığa sıkıştırılıyor.
- Rate limiter artık ham `X-Forwarded-For` yerine doğrulanmış gerçek IP
  kullanıyor (başlık taklidiyle limit atlatma kapatıldı).

---

## [1.0.10] — 2026-07-07

### Eklendi

- Komut alarmlarında komut satırı, istemci ve kullanıcı (sudo altında
  `loginuid` ile asıl kullanıcı) bilgisi gösterimi.
- Olay listesinde komut/kullanıcı alanlarına renk vurgusu.

---

## [1.0.9] — 2026-07-06

### Eklendi

- **Ticari lisanslama**: `LICENSE` (tescilli, TR/EN) + `EULA.md` (Türkçe, KVKK
  veri sorumlusu = müşteri) ve Ed25519 imzalı `.lic` lisans anahtarı sistemi.
  Payload: lisans kimliği, müşteri, geçerlilik tarihleri, azami ajan sayısı,
  modüller. Demo mod (lisanssız) en fazla 3 ajanla çalışır; süresi dolan
  lisansta yeni kayıt reddedilir, mevcut ajanlar çalışmaya devam eder
  (görünürlük cezadan önce gelir).
- `GET`/`POST /api/v1/license` ve panelde Ayarlar → Lisans yükleme ekranı.
- Detaylı kullanım kılavuzu ve güncellenmiş topoloji dokümanı.

### Güvenlik

- Gizlilik temizliği: mutlak yerel yollar, iç IP adresleri ve kişisel kullanıcı
  adları depodan çıkarıldı; dağıtım betikleri bu değerleri git dışındaki
  `scripts/.deploy.env` dosyasından okuyor.

---

## [1.0.8] — 2026-07-05

### Düzeltildi

- Alarm triyajında durum geçişlerindeki tutarsızlıklar.
- Sunucu `.deb` paketi binary ve web panelini içermiyordu.

---

## [1.0.7] — 2026-07-05

Deponun başlangıç sürümü. Bu sürümden öncesi depo geçmişinden önceye aittir.

### Eklendi

- **Bulanık doküman parmak izi**: gear rolling hash tabanlı içerik tanımlı
  parçalama; tam kopya ve kısmi kopya (parça kesişimi) tespiti. Sunucu
  docx/pdf/rtf/xlsx içinden metin çıkarır, parmak izleri ajanlara dağıtılır.
- **SNI bulut sınıflandırma**: TLS ClientHello'dan (bağlantı açılmadan) hedef
  alan adı çıkarılır ve bulut depolama / webmail / dosya transferi / üretken
  yapay zekâ / kod barındırma / paylaşım sitesi olarak sınıflandırılır.
- **Gerekçe (justify) akışı**: kullanıcıya masaüstü diyaloğuyla gerekçe
  sorulur; yanıt olaya işlenir (verildi/reddedildi/zaman aşımı).
- **Operasyonel yetenekler**: alarm triyajı (durum, atama, çözüm, yorumlar),
  kullanıcı risk skoru, güvenilir kuyruk (BLMOVE + açılışta yetim iş kurtarma),
  Prometheus `/metrics`, kademeli (canary) sürüm dağıtımı ve otomatik terfi,
  zamanlanmış e-posta raporları, SSE ile canlı olay akışı.
- Panel: yeniden tasarlanmış giriş ekranı, canlı olay akışı, alarm triyaj
  paneli, risk raporları, parmak izi ve dağıtım ekranları, politika şablonları.

---

[1.1.1]: https://github.com/yusufekici24/LinuxDLP/releases/tag/v1.1.1
[1.1.0]: https://github.com/yusufekici24/LinuxDLP/releases/tag/v1.1.0
[1.0.10]: https://github.com/yusufekici24/LinuxDLP/releases/tag/v1.0.10
[1.0.9]: https://github.com/yusufekici24/LinuxDLP/releases/tag/v1.0.9
[1.0.8]: https://github.com/yusufekici24/LinuxDLP/releases/tag/v1.0.8
