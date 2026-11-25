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
