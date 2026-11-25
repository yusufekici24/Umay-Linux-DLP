# LinuxDLP Kullanım Kılavuzu

LinuxDLP, Linux uç noktaları için geliştirilmiş bir Veri Sızıntısı Önleme
(DLP — Data Loss Prevention) çözümüdür. Bu kılavuz; kurulum, yapılandırma,
günlük kullanım ve sorun giderme adımlarını kapsar.

---

## İçindekiler

1. [Genel Bakış](#1-genel-bakış)
2. [Sistem Gereksinimleri](#2-sistem-gereksinimleri)
3. [Sunucu Kurulumu](#3-sunucu-kurulumu)
4. [İlk Giriş ve Lisans](#4-ilk-giriş-ve-lisans)
5. [Agent Dağıtımı](#5-agent-dağıtımı)
6. [Web Paneli](#6-web-paneli)
7. [Politika Yönetimi](#7-politika-yönetimi)
8. [Olaylar ve Alarmlar](#8-olaylar-ve-alarmlar)
9. [Karantina Yönetimi](#9-karantina-yönetimi)
10. [Doküman Parmak İzleri](#10-doküman-parmak-izleri)
11. [Ajan Güncelleme ve Rollout](#11-ajan-güncelleme-ve-rollout)
12. [Entegrasyonlar](#12-entegrasyonlar)
13. [Veri Saklama ve Denetim](#13-veri-saklama-ve-denetim)
14. [Sorun Giderme](#14-sorun-giderme)

---

## 1. Genel Bakış

LinuxDLP üç bileşenden oluşur:

| Bileşen | Görev |
|---|---|
| **Agent** (`dlp-agent`) | Uç noktalarda çalışır; dosya, USB, ağ, pano, e-posta, yazdırma ve ekran etkinliklerini izler, politikaları uygular. |
| **Sunucu** (`dlp-server`) | Merkezi yönetim: ajan kayıtları, politika dağıtımı, olay toplama, alarm üretimi, raporlama. |
| **Web Paneli** | Tarayıcı tabanlı yönetim arayüzü (sunucu tarafından servis edilir). |

### Mimari

- Ajan ↔ Sunucu iletişimi **mTLS** (karşılıklı sertifika doğrulaması) ile
  şifrelenir; ajan sertifikaları kurulum sırasında otomatik üretilir
  (enrollment).
- Politikalar sunucuda tanımlanır, WebSocket üzerinden ajanlara anında
  iletilir; ajan sunucuya erişemediğinde son bilinen politika ile çalışmaya
  devam eder.
- Panel oturumları JWT ile korunur; rol tabanlı yetkilendirme (RBAC)
  ekran bazında uygulanır.

### Varsayılan Portlar

| Port | Kullanım |
|---|---|
| **8443** | Ajan mTLS kanalı (olay gönderimi, politika, komutlar) |
| **9443** | Yönetim: web paneli, REST API, enrollment |

---

## 2. Sistem Gereksinimleri

### Sunucu

- Debian/Ubuntu tabanlı 64-bit Linux
- PostgreSQL 14+ ve Redis (kurulum betiği otomatik kurabilir)
- İsteğe bağlı: OpenSearch (gelişmiş olay arama için)
- En az 2 çekirdek CPU, 4 GB RAM (ajan sayısına göre ölçeklendirin)

### Agent

- Debian/Ubuntu tabanlı 64-bit Linux istemci
- systemd
- Masaüstü bildirimleri için: X11 veya Wayland oturumu,
  `libnotify-bin`/`libglib2.0-bin` (paket önerilen bağımlılık olarak gelir)
- OCR taraması etkinse ek bellek payı (unit dosyasında sınırlandırılmıştır)

---

## 3. Sunucu Kurulumu

### 3.1 Paket ile kurulum

```bash
sudo dpkg -i dlp-server_<sürüm>_amd64.deb
```

### 3.2 Betik ile kurulum (önerilen, bağımlılıklar dahil)

```bash
sudo bash scripts/install-server.sh
```

Betik sırasıyla:

1. `dlp-server` sistem kullanıcısını ve dizinleri oluşturur
   (`/etc/dlp-server`, `/var/lib/dlp-server`, `/var/log/dlp-server`),
2. PostgreSQL ve Redis'i kurar; veritabanı/kullanıcı yoksa rastgele parolayla oluşturur,
   varsa **dokunmaz** (parola `config.env` ile eşitlenir). Redis'e `appendonly yes`,
   `appendfsync everysec` ve `maxmemory-policy noeviction` yazılır (idempotent),
3. CA, sunucu sertifikası ve JWT anahtarlarını yoksa üretir (mevcutlar korunur; sunucu
   sertifikası 30 günden az kaldıysa yenilenir),
4. systemd servisini kurup başlatır.

**Yeniden çalıştırma / güncelleme veriyi korur.** Mevcut `config.env` değiştirilmez,
veritabanı silinmez. Sıfırdan kurulum için (yıkıcı!):

```bash
sudo bash scripts/install-server.sh --fresh                 # terminalde "linuxdlp" yazarak onay
sudo bash scripts/install-server.sh --fresh --yes-i-know    # etkileşimsiz ortam (CI/uzak)
```

`--fresh` `linuxdlp` veritabanını ve `dlp` kullanıcısını siler, CA/sertifika/JWT
anahtarlarını ve `config.env`'i yeniden üretir (kayıtlı ajanların yeniden enroll olması
gerekir). `deploy-server.sh` ve `cluster-install.sh` bu bayrağı hiçbir zaman geçirmez.
Uzak dağıtımda (`deploy-server.sh`, `cluster-install.sh`) SSH host anahtarı ilk bağlantıda
`~/.ssh/known_hosts` içine kaydedilir (değişirse bağlantı reddedilir); parola yerine SSH
anahtarı (`ssh-copy-id`) önerilir.

Yapılandırma dosyası: `/etc/dlp-server/config.env`
(veritabanı/Redis bağlantısı, portlar, isteğe bağlı `LICENSE_FILE`,
`METRICS_TOKEN` gibi değerler).

### 3.3 Servis yönetimi

```bash
sudo systemctl status dlp-server     # durum
sudo journalctl -u dlp-server -f     # canlı log
sudo systemctl restart dlp-server    # yeniden başlat
```

---

## 4. İlk Giriş ve Lisans

### 4.1 İlk yönetici hesabı

Sunucu ilk açılışında `admin` kullanıcısı **rastgele üretilmiş 20
karakterlik parola** ile oluşturulur. Parola loga yazılmaz; yalnızca 0600
izinli bir dosyaya (`kullanıcı:parola`) yazılır
(`/var/lib/dlp-server/initial-admin-password`, `ADMIN_PASSWORD_FILE` env ile
değiştirilebilir):

```bash
sudo cat /var/lib/dlp-server/initial-admin-password
```

Parolayı güvenli bir yere kaydedin ve girişten sonra dosyayı silin. Panele giriş:
`https://<sunucu-ip>:9443`

> İlk girişten sonra **Kullanıcılar** ekranından parolanızı değiştirmeniz ve
> ek yönetici hesapları tanımlamanız önerilir.

### 4.2 Lisans

LinuxDLP tescilli yazılımdır ve lisans anahtarı ile çalışır:

| Durum | Davranış |
|---|---|
| **Demo mod** (lisans yok) | En fazla **3 ajan** kaydedilebilir; tüm özellikler açıktır. |
| **Lisanslı** | Lisansta tanımlı ajan sayısına ve tarihe kadar tam kullanım. |
| **Süresi dolmuş** | Mevcut ajanlar izlenmeye devam eder; **yeni ajan kaydı reddedilir**. |

Lisans yüklemek için: **Ayarlar → Lisans** ekranından `.lic` dosyanızı
yükleyin. Durum kartında müşteri adı, süre sonu ve anlık ajan kullanımı
(örn. `12 / 50`) görüntülenir.

Alternatif olarak dosyayı sunucuda `/var/lib/dlp-server/license.lic`
yoluna kopyalayıp servisi yeniden başlatabilirsiniz.

---

## 5. Agent Dağıtımı

### 5.1 Panelden hazır paket (önerilen)

1. **Ayarlar → Agent Dağıtımı** ekranına gidin.
2. *Sunucu Dış IP / Hostname* alanını doldurun ve paketi indirin.
   Paket; ajan `.deb` dosyasını, CA sertifikasını ve hazır `setup.conf`
   dosyasını içerir.
3. Hedef makinede:

```bash
sudo dpkg -i dlp-agent_*.deb
```

Kurulum sonrası ajan otomatik olarak sunucuya kaydolur (enrollment),
sertifikasını alır ve **Ajanlar** ekranında görünür.

### 5.2 Elle kurulum

1. Panelden bir **enrollment token** üretin.
2. `deployments/setup.conf.example` dosyasını `install -m 0600` ile kopyalayıp doldurun
   (enrollment token içerir; dosya `0600 root` kalmalıdır):

```ini
SERVER_IP=<sunucu-ip>
AGENT_PORT=8443
ADMIN_PORT=9443
ENROLLMENT_TOKEN=<panelden-alınan-token>
```

3. Dosyayı `/etc/dlp-agent/setup.conf` konumuna kopyalayıp paketi kurun:

```bash
sudo cp setup.conf /etc/dlp-agent/setup.conf
sudo dpkg -i dlp-agent_*.deb
```

### 5.3 Ajan servisi

```bash
sudo systemctl status dlp-agent
sudo journalctl -u dlp-agent -f
```

Masaüstü bildirim köprüsü (`dlp-agent-notify`) kullanıcı oturumunda ayrı
bir systemd user servisi olarak çalışır ve kurulumda otomatik etkinleşir.

---

## 6. Web Paneli

Sol menüdeki ekranlar ve görevleri:

| Ekran | İşlev |
|---|---|
| **Dashboard** | Genel durum: ajan sayısı, son olaylar, alarm özeti. |
| **Olaylar** | Tüm DLP olayları; canlı akış, sayfalama, satır detay paneli. |
| **Alarmlar** | Kritik olaylardan üretilen alarmlar; triyaj süreci. |
| **Arama** | Olaylar üzerinde gelişmiş arama (OpenSearch entegrasyonu ile). |
| **Ajanlar** | Kayıtlı uç noktalar; sağlık, sürüm, grup, uzaktan komutlar. |
| **Gruplar** | Ajan grupları; gruba toplu komut ve politika hedefleme. |
| **Politikalar** | DLP kuralları, şablonlar, dışlamalar. |
| **Parmak İzleri** | Korunacak dokümanların parmak izi kayıtları. |
| **Rollouts** | Kademeli (canary) ajan güncelleme kampanyaları. |
| **Raporlar** | Ajan/kural/hassas veri raporları, kullanıcı risk skorları. |
| **Kullanıcılar** | Panel kullanıcıları ve rolleri. |
| **Ayarlar** | Agent dağıtımı, genel, yetkiler, LDAP/AD, Kerberos, bildirimler, özellikler, saklama, lisans. |
| **Sistem** | Sunucu sağlığı: veritabanı, Redis, işleyici kuyruğu, dead-letter. |

### Ajan Detayı

Bir ajana tıklandığında açılan ekranda:

- **Sağlık ve sürüm bilgisi** — CPU/bellek, son görülme, agent sürümü
- **Uzaktan komutlar** — yeniden başlat, yapılandırma yenile, kapat,
  sürüm güncelle, sağlık raporu iste
- **Karantina** — bloklanmış dosyaları görüntüle, geri al veya kalıcı sil
- **Sertifika iptali (revoke)** — şüpheli/emekli makineyi sistemden düşür

> Yüksek etkili komutlar (güncelleme, kapatma, karantina geri alma/silme)
> tekrar-oynatma (replay) korumalıdır ve denetim günlüğüne yazılır.

---

## 7. Politika Yönetimi

Politikalar **Politikalar** ekranında tanımlanır ve kaydedildiği anda tüm
ajanlara iletilir.

### 7.1 Kural tipleri

| Tip | İzlenen etkinlik |
|---|---|
| `file_access` / `file_transfer` | Dosya erişimi / taşınabilir ortama veya dışa dosya aktarımı |
| `usb_connect` / `usb_transfer` | USB cihaz takılması / USB'ye dosya kopyalama |
| `network_upload` | Ağ üzerinden dışa veri yükleme (bulut depolama, web posta vb. alan adı sınıflandırmalı) |
| `clipboard_sensitive` | Panoya hassas veri kopyalanması |
| `email_sent` / `email_sensitive` | E-posta gönderimi / hassas içerikli e-posta |
| `print_job` / `print_sensitive` | Yazdırma / hassas içerik yazdırma |
| `ocr_sensitive_data` | Ekrandaki/görüntüdeki hassas verinin OCR ile tespiti |
| `screenshot_attempt` | Ekran görüntüsü alma girişimi |
| `risky_process` | Riskli uygulama çalıştırma (tor, proxy araçları vb.) |
| `command_executed` | Komut yürütme kaydı (feature flag ile açılır) |

### 7.2 Eylemler

| Eylem | Sonuç |
|---|---|
| `log` | Olay yalnızca kayda geçer. |
| `alert` | Olay + panelde alarm üretilir. |
| `notify` | Kullanıcıya masaüstü bildirimi gösterilir. |
| `block` | Dosya olaylarında dosya yazıldıktan **sonra** karantinaya alınır; diğer kanallarda (ağ, pano, yazıcı, süreç, e-posta, OCR, USB cihazı) işlem ENGELLENMEZ, yalnızca kritik olay olarak raporlanır. Ayrıntı: [Kanal Davranış Matrisi](KANAL-DAVRANIS-MATRISI.md). |
| `justify` | Kullanıcıdan gerekçe istenir (90 sn); yanıt olayla birlikte kaydedilir. |

### 7.3 Hazır hassas veri tipleri

Kural oluştururken hazır desenler seçilebilir: **TC Kimlik No**
(algoritma doğrulamalı), **IBAN (TR)**, **Vergi No (VKN)**, **Kredi Kartı**
(Luhn doğrulamalı), **E-posta**, **Telefon (TR)**, **IP Adresi**. Özel
düzenli ifade (regex) de yazılabilir.

### 7.4 Şablonlar

Politika ekranındaki şablon seçici ile tek tıkla başlangıç paketi
yüklenebilir: **KVKK**, **PCI-DSS**, **Kaynak Kodu Koruması**, **Gizli
Doküman**, **Veri Sızıntısı** senaryoları.

### 7.5 Dışlamalar

Yanlış pozitifleri azaltmak için yol (`/var/cache`), desen (`\.log$`) veya
süreç bazında dışlama tanımlanabilir. Sistem dizinleri (`/proc`, `/sys`,
`/dev`, `/run`) varsayılan olarak dışlanır.

---

## 8. Olaylar ve Alarmlar

### 8.1 Olaylar ekranı

- **Canlı akış**: sağ üstteki anahtar ile yeni olaylar gerçek zamanlı düşer.
- **Sayfalama**: 50/100/200 kayıt; toplam sayı başlıkta.
- **Detay paneli**: satıra tıklayınca sağdan açılır; tüm alanlar ve JSON
  kopyalama.

Önem dereceleri: `info`, `warning`, `critical`.

### 8.2 Alarm triyajı

**Alarmlar** ekranında her alarm için:

1. **Durum** atayın: açık → inceleniyor → çözüldü/yanlış pozitif.
2. **Sorumlu** atayın (panel kullanıcısı).
3. **Çözüm notu** ve **yorumlar** ekleyin.

Triyaj geçmişi denetim amacıyla saklanır.

### 8.3 Kullanıcı bildirimleri

Kural eylemi `notify`/`block`/`justify` olduğunda uç noktadaki kullanıcıya
resmî Türkçe masaüstü bildirimi gösterilir (ör. *"T.C. Kimlik No içeren
dosya karantinaya alındı"*; dosya dışı kanallarda bildirim yalnızca tespiti bildirir, işlemi durdurmaz).

---

## 9. Karantina Yönetimi

`block` eylemli dosya kuralı tetiklendiğinde dosya, uç noktada
`/var/lib/dlp-agent/quarantine/` altına (yalnızca ajan erişimli) taşınır;
orijinal sahip/izin bilgileri saklanır.

Panelden: **Ajanlar → (ajan) → Karantina** kartında:

- **Listele** — karantinadaki dosyalar ve alınma nedenleri
- **Geri Al** — dosyayı orijinal yerine, orijinal izinleriyle iade eder
- **Sil** — kalıcı olarak imha eder

Karantina kayıtları varsayılan olarak **60 gün** sonra otomatik temizlenir
(ajan yapılandırmasında `monitor.quarantine_retention_days`).

---

## 10. Doküman Parmak İzleri

Belirli dokümanların (sözleşme, müşteri listesi vb.) **kısmen kopyalanmış
hâllerini bile** yakalamak için parmak izi kullanılır:

1. **Parmak İzleri** ekranından dokümanı yükleyin
   (docx / pdf / rtf / xlsx desteklenir).
2. Sunucu içeriği parçalara ayırıp parmak izini çıkarır; dosyanın kendisi
   saklanmaz.
3. Parmak izleri tüm ajanlara dağıtılır; ajan, dışa giden içerikte tam
   eşleşmeyi (%100) veya kısmi örtüşmeyi (≥%60) tespit ederek olay üretir
   (`fingerprint_match` ve benzerlik yüzdesi olay detayında görünür).

---

## 11. Ajan Güncelleme ve Rollout

### 11.1 İmzalı güncelleme

Ajan yalnızca **Ed25519 imzası doğrulanan** güncellemeleri kabul eder;
imzasız veya değiştirilmiş binary reddedilir. Standart dağıtım yöntemi
yeni `.deb` paketinin kurulmasıdır.

### 11.2 Canary rollout

**Rollouts** ekranıyla güncelleme önce küçük bir ajan yüzdesine (canary)
dağıtılır; belirlenen gözlem süresi (soak) boyunca ajanlar sağlıklıysa
kampanya otomatik olarak tüm filoya genişler, aksi hâlde durdurulur.

---

## 12. Entegrasyonlar

| Entegrasyon | Ayar yeri | Not |
|---|---|---|
| **E-posta (SMTP)** | Ayarlar → Bildirimler | Alarm e-postaları + zamanlı özet raporları; test düğmesi mevcut. |
| **Webhook** | Ayarlar → Bildirimler | Alarmları JSON olarak dış sisteme iletir. |
| **Syslog / SIEM** | Sunucu yapılandırması | RFC 5424 biçiminde olay iletimi. |
| **LDAP / Active Directory** | Ayarlar → LDAP/AD | Panel kullanıcılarını dizinden içe aktarma; bağlantı testi. |
| **Kerberos SSO** | Ayarlar → Kerberos/SSO | Keytab yükleyerek tek oturum açma. |
| **Prometheus** | `METRICS_TOKEN` env | `GET /metrics` (statik token korumalı). |
| **OpenSearch** | Ayarlar → Saklama | Gelişmiş olay arama dizini. |

### Özellik bayrakları

**Ayarlar → Özellikler** altındaki anahtarlar (ör. USB izleme, komut
yürütme loglama) tüm ajanlara anında yayılır. Ajan, sunucuya erişemese bile
son bilinen ayarları diskten yükleyerek tutarlı davranır.

---

## 13. Veri Saklama ve Denetim

- **Saklama süreleri**: Ayarlar → Saklama'da olay ve alarm saklama süresi
  gün olarak belirlenir (ISO 27001 için önerilen en az 365 gün). Süresi
  dolan kayıtlar sunucu tarafından **otomatik silinir** ve silme işlemi
  denetim günlüğüne yazılır.
- **Denetim günlüğü**: Panelde yapılan tüm yönetimsel işlemler (giriş,
  politika değişikliği, uzaktan komut, lisans yükleme…) kim/ne zaman/nereden
  bilgisiyle kaydedilir.
- **Ajan audit bütünlüğü**: Ajanın yerel denetim günlüğü hash zinciriyle
  korunur; günlük başlığı her kalp atışında sunucuya iletilir. Yerel
  günlükte kurcalama tespit edilirse `agent_audit_anomaly` kritik olayı ve
  alarmı üretilir.

---

## 14. Sorun Giderme

### Ajan panelde görünmüyor

1. Ajan servisini kontrol edin: `sudo systemctl status dlp-agent`
2. Ağ erişimini doğrulayın: `curl -sk https://<sunucu-ip>:9443/health`
3. Enrollment hatası için: `sudo journalctl -u dlp-agent -n 50`
4. **Demo modda 3 ajan sınırı** aşılmış olabilir — Ayarlar → Lisans'tan
   durumu kontrol edin. Lisans süresi dolmuşsa yeni kayıt reddedilir.

### Masaüstü bildirimi gelmiyor

1. Kullanıcı oturumunda köprü servisini kontrol edin:
   `systemctl --user status dlp-agent-notify`
2. Tanı logu: `$XDG_RUNTIME_DIR/dlp-agent-notify.log`
3. Test bildirimi: `dlp-agent --notify-test`

### Sunucu sağlığı

- Panel: **Sistem** ekranı (veritabanı, Redis, kuyruk durumu).
- Uçtan kontrol: `curl -sk https://<sunucu-ip>:9443/health`
- İşlenemeyen olaylar **dead-letter** kuyruğunda birikir; Sistem
  ekranındaki kartta görünür ve yönetici tarafından yeniden kuyruğa
  alınabilir.

### Lisans sorunları

| Belirti | Çözüm |
|---|---|
| "demo mod: en fazla 3 ajan" | Lisans yükleyin (Ayarlar → Lisans). |
| "lisans süresi dolmuş" | Yenilenmiş `.lic` dosyasını yükleyin. |
| "lisans doğrulanamadı" | Dosya bozuk/uyumsuz; satıcınızdan yeniden isteyin. |

### Log dosyaları

| Bileşen | Konum |
|---|---|
| Sunucu | `journalctl -u dlp-server`, `/var/log/dlp-server/` |
| Ajan | `journalctl -u dlp-agent` |
| Bildirim köprüsü | `$XDG_RUNTIME_DIR/dlp-agent-notify.log` |

---

## Destek

Lisanslama ve teknik destek için: **yusuf.142536@gmail.com**

Bu yazılım tescillidir; kullanım koşulları için depo kökündeki
[LICENSE](../LICENSE) ve [EULA.md](../EULA.md) dosyalarına bakın.
