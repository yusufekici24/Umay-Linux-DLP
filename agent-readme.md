# LinuxDLP Ajan (dlp-agent) — 1.1.0

Linux istemcilerde çalışan, düşük kaynak tüketen tek-binary DLP ajanı. Dosya, USB, ağ,
pano, yazıcı, e-posta, süreç ve komut kanallarını izler; hassas veriyi tespit eder,
sunucuya raporlar ve politikaya göre (yalnızca dosya olaylarında, yazıldıktan sonra) karantina uygular; diğer kanallar yalnızca raporlanır (bkz. docs/KANAL-DAVRANIS-MATRISI.md). `dlp-agent_*.deb`
paketi ve `systemd` ile yönetilir.

> Ürün geneli için **[README.md](README.md)**, sunucu için **[server-readme.md](server-readme.md)**.

---

## 1. İzleme Modülleri

| Modül | Mekanizma | Tespit |
|-------|-----------|--------|
| **Dosya** | inotify (`golang.org/x/sys/unix`) | Oluşturma/yazma/taşıma/silme; içerik taraması |
| **USB / Harici Disk** | udev netlink soketi | Aygıt takma + USB'ye veri aktarımı |
| **Ağ** | `/proc/net` + pcap (CAP_NET_RAW) | Dış ağa yükleme/aktarım |
| **SNI sınıflandırma** | AF_PACKET + cBPF (443/tcp ClientHello) | Hedef alan adı + kategori (bulut depolama, webmail, üretken YZ, kod barındırma, paste, mesajlaşma) — TLS **açılmadan** |
| **Pano** | clipboard okuma | Panoya kopyalanan hassas veri |
| **Yazıcı** | CUPS günlüğü | Yazdırılan belge + OCR taraması |
| **E-posta** | MTA günlüğü | Giden e-posta içeriği |
| **Süreç** | `/proc` analizi | Riskli uygulama/davranış |
| **Komut yürütme** | netlink proc-connector (PROC_EVENT_EXEC, CAP_NET_ADMIN) | Gerçek zamanlı komut denetimi: hesap/yetki, veri sızdırma, kalıcılık komutları; sudo altında `loginuid` ile asıl kullanıcı |
| **OCR** | tesseract-ocr | Görüntü/yazdırma içindeki metin |

**İçerik analizi:** DOCX/XLSX/PPTX/ODT, PDF, RTF, eski Office (.doc/.xls), düz metin ve
uzantısız dosyalar (magic-byte) desteklenir. Hassas desenler: TC Kimlik No (algoritma),
Vergi No, kredi kartı (Luhn), IBAN, e-posta, pasaport, telefon + sunucudan gelen regex
kuralları.

**Doküman parmak izi:** Sunucudan senkronlanan bulanık parmak izleriyle (CDC parçalama)
tam eşleşme (%100) ve **kısmi kopya** (≥%60 parça kesişimi) tespiti — belge içeriği
sunucuya gönderilmeden, istemci üzerinde.

**Dinamik yol izleme:** Yapılandırılan kökler 60 sn'de bir yeniden taranır; yeni
mount'lar ve alt dizinler otomatik izlemeye alınır. `/media`, `/run/media`, `/mnt`
her zaman izlenir (USB/harici disk için); eksik yol servisi çökertmez.

**Gürültü azaltma:** Tarayıcı/IDE/paket-yöneticisi önbellekleri, `.cache`, `.local/share`,
geçici/yedek/lock dosyaları otomatik hariç tutulur; aynı dosya için kısa süreli tekrar
olayları debounce edilir.

---

## 2. Çalışma Mantığı

```
Enrollment (setup.conf: SERVER_IP + ENROLLMENT_TOKEN)
   → sunucudan benzersiz X.509 istemci sertifikası alınır → config.yaml yazılır
        │
        ▼
mTLS (TLS 1.3) ile sunucuya kayıt → heartbeat (sağlık + audit hash çıpası) ──> :8443
        │
   İzleme modülleri çalışır → olaylar batch'lenir → :8443/events
        │                         (sunucu erişilemezse disk buffer'a yazılır, 1GB'a kadar)
        ▼
WebSocket politika stream → politika + özellik bayrağı + parmak izi güncelleme
                            + uzaktan komut (restart/stop/update/reload/karantina)
```

**Dayanıklılık:** Sunucu erişilemezken olaylar diske (JSONL halka tampon, vars. 1 GB)
yazılır; bağlantı dönünce otomatik tekrar gönderilir. Yeniden bağlanma **üstel geri
çekilme** ile (15 sn → 15 dk tavan) yapılır. Özellik bayrakları `features.json`'a
kalıcı yazılır: sunucuya ulaşılamazsa **son bilinen ayarlar** geçerli kalır, derleme
varsayılanına dönülmez.

**Uzaktan yönetim ve komut güvenliği:** Sunucu paneli ajanı yeniden başlatır/durdurur/
yükseltir, karantinayı yönetir. Ajan kendi servisini `systemctl` ile yönetmez; **exit
kodu** ile çıkar (`0` → systemd yeniden başlatır, `10` → kalıcı durdurma). Yüksek etkili
komutlarda (update/shutdown/restart/karantina) `command_id` + `issued_at` zorunludur
(**tekrar-oynatma koruması**: dedup + tazelik penceresi + rate-limit). Sürüm
yükseltmede yeni binary **Ed25519 imzası + SHA-256** ile doğrulanır (imzasız güncelleme
reddedilir — fail-closed); indirme HTTPS + host pinning iledir.

**Karantina:** `block` aksiyonlu dosya ihlallerinde dosya `/var/lib/dlp-agent/quarantine/`
altına (orijinal sahip/izin bilgisiyle manifest'e kaydedilerek) taşınır; panelden
**geri alınabilir veya silinebilir**. 60 gün sonra otomatik temizlenir (yapılandırılabilir).

**Kullanıcı bildirimi ve gerekçe:** İhlalde son kullanıcıya masaüstü bildirimi gösterilir
(Wayland/X11; per-user `dlp-agent-notify` systemd servisi; resmi Türkçe metin: veri türü +
konum + uygulanan işlem). `justify` aksiyonunda kullanıcıdan **gerekçe** istenir
(zenity/kdialog diyalog, 90 sn zaman aşımı); yanıt olay detayına işlenir.

---

## 3. Kurulum (DEB)

```bash
# 1) Enrollment bilgileri
sudo cp /etc/dlp-agent/setup.conf.example /etc/dlp-agent/setup.conf
sudo nano /etc/dlp-agent/setup.conf        # SERVER_IP, ENROLLMENT_TOKEN (gerekirse port)

# 2) Kur — postinst otomatik enroll eder, sertifika alır, servisi başlatır
sudo dpkg -i dlp-agent_<sürüm>_amd64.deb
sudo systemctl status dlp-agent
journalctl -u dlp-agent -f
```

**Yükseltme:** `sudo apt install ./dlp-agent_<yeni>.deb` — mevcut sertifika/enrollment
korunur, yeniden enroll edilmez, servis yeni binary ile yeniden başlatılır. Panelden
uzaktan yükseltme ve **aşamalı canary rollout** da desteklenir (bkz. server-readme).

**Dosya yerleşimi:**

| Yol | İçerik | İzin |
|-----|--------|------|
| `/usr/bin/dlp-agent` | Binary | `755 root:root` |
| `/etc/dlp-agent/` | Yapılandırma | `750 root:dlp-agent` (salt-okunur servise) |
| `/etc/dlp-agent/certs/*.crt` | Sertifikalar | `640 dlp-agent` |
| `/etc/dlp-agent/certs/*.key` | Özel anahtar | `600 dlp-agent` |
| `/var/lib/dlp-agent/` | Durum, disk buffer, karantina, features.json | `700 dlp-agent` |
| `/var/log/dlp-agent/` | Yerel denetim günlüğü | `700 dlp-agent` |
| `/usr/lib/systemd/user/dlp-agent-notify.service` | Kullanıcı bildirim köprüsü | per-user servis |

---

## 4. Gerekli Erişimler ve Yetenekler

Ajan `dlp-agent` sistem kullanıcısı (root değil, `nologin`, ev dizini yok) ile çalışır.

| İzin / Erişim | Neden | Kapsam |
|---------------|-------|--------|
| `CAP_NET_RAW` | pcap ile ağ paketi yakalama + SNI çıkarımı | Yalnızca bu yetenek |
| `CAP_NET_ADMIN` | netlink proc-connector (komut denetimi) | Yalnızca bu yetenek |
| `CAP_DAC_READ_SEARCH` | Tüm kullanıcı dosyalarını içerik taraması için okuma | Yalnızca bu yetenek |
| `CAP_DAC_OVERRIDE` + `CAP_FOWNER` | **Bloklama/karantina**: ihlal eden dosyayı taşıma, izin düşürme, geri alma | Yalnızca bu yetenekler |
| Egress 8443/tcp | Sunucuya mTLS bağlantısı | Yalnızca sunucu IP'si |
| Yerel 127.0.0.1:9090 | Sağlık ucu | Loopback (dışa kapalı) |
| `/home`, `/media`, `/run/media`, `/mnt`, `/tmp` yazma | Karantinaya alma / bloklama | ReadWritePaths ile sınırlı |

> Ajan **hiçbir dinleyici port açmaz**; tüm bağlantıları giden yöndedir. Sunucudan ajana
> doğrudan erişim yoktur (komutlar mevcut WS oturumu üzerinden gelir).

---

## 5. Güvenlik Sertleştirme (CIS / systemd)

Ajan, saldırı yüzeyini en aza indirmek için kapsamlı `systemd` sertleştirmesiyle çalışır:

| Kontrol | Değer |
|---------|-------|
| Ayrıcalık | `NoNewPrivileges=yes`, root değil, yalnızca 5 capability |
| Dosya sistemi | `ProtectSystem=strict`, `ReadOnlyPaths=/etc/dlp-agent`, sınırlı `ReadWritePaths` |
| Kernel | `ProtectKernelModules/Tunables/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` |
| Bellek | `MemoryDenyWriteExecute=yes`, `LockPersonality=yes`; `MemoryHigh=6G` / `MemoryMax=8G` (OCR tavanı) |
| Sistem çağrısı | `SystemCallFilter=@system-service` (+ ayrıcalıklı/mount/swap/reboot reddi), `SystemCallArchitectures=native` |
| Soket aileleri | Yalnızca `AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` |
| Diğer | `RestrictSUIDSGID`, `RestrictNamespaces`, `RestrictRealtime`, `RemoveIPC`, `KeyringMode=private`, `UMask=0077` |
| Kaynak | `LimitNOFILE=65536`, `LimitNPROC=512`, `TasksMax=512` (DoS direnci) |
| Derleme | PIE + RELRO + trimpath |

**Sızma testi notları (uygulanan kontroller):**

- Sunucuya bağlantıda **mTLS + TLS 1.3 + sertifika doğrulama** zorunlu (MITM'e kapalı).
- Uzaktan güncelleme **Ed25519 imza + SHA-256** doğrulamalı, fail-closed; yüksek etkili
  komutlarda `command_id`/`issued_at` ile **tekrar-oynatma koruması**.
- Ele geçirilmiş kontrol kanalına karşı okuma tavanları: WS/politika yanıtı **16 MiB**,
  güncelleme indirmesi **256 MiB**; config sayısal alanları makul aralığa sıkıştırılır
  (kurcalanmış config ile bellek/disk tüketimi engellenir).
- Özel anahtar `600`, sertifikalar `640`; `setup.conf` (enrollment token) `600` ve token
  ilk başarılı kayıttan sonra **silinir** (tek kullanımlık).
- Yerel denetim günlüğü tamper-evident (hash zinciri); son hash heartbeat ile sunucuya
  **çıpalanır** — kurcalama sunucuda kritik alarm üretir.
- Bloklama dosyaları karantina dizinine `000` izinle taşınır.

> Not: `ProtectProc=invisible`/`ProcSubset=pid`, ağ (`/proc/net`) ve süreç izleme
> modülleri `/proc`'a eriştiği için **bilinçli olarak kullanılmaz**.

---

## 6. Yapılandırma (`/etc/dlp-agent/config.yaml`)

Enrollment sırasında otomatik üretilir. Başlıca alanlar:

```yaml
server:
  url: "https://<sunucu>:8443"        # https zorunlu
tls:
  ca_cert: "/etc/dlp-agent/certs/ca.crt"
  cert:    "/etc/dlp-agent/certs/agent.crt"
  key:     "/etc/dlp-agent/certs/agent.key"
agent:
  data_dir: "/var/lib/dlp-agent"
  log_dir:  "/var/log/dlp-agent"
  health_addr: "127.0.0.1:9090"
monitor:
  watch_paths: ["/home", "/tmp", "/media", "/run/media", "/mnt"]
  exclude_paths: ["/proc", "/sys", "/dev", "/run", ...]
  max_file_size_mb: 100
  quarantine_retention_days: 60
reporter:
  batch_size: 10
  flush_seconds: 5
  buffer_max_mb: 1024
```

> Maskeleme, komut denetimi, USB izleme gibi özellik aç/kapa ayarları **sunucudan**
> özellik bayraklarıyla gelir (WS push + policy fetch); istemcide elle değiştirilmez.
> Sayısal alanlar açılışta makul aralıklara sıkıştırılır.

---

### 6.1 İmzalı kontrol kanalı ve güvenli güncelleme (Faz 2)

- **Kontrol imzası (O12):** Sunucu politikayı (`GET /policies/active` zarfı) ve tüm komutları
  ayrı bir Ed25519 anahtarıyla imzalar (`/var/lib/dlp-server/control_sign.key`, otomatik üretilir;
  yedeğe dahil edin). Ajan public anahtarı enrollment'ta `DataDir/control_pub.pem` olarak sabitler
  (TOFU); pin'siz mevcut ajan ilk imzalı politikada sabitler (loglanır). Farklı anahtar reddedilir.
  **Anahtar rotasyonu yoktur:** anahtar değişirse ajanlar yeniden kaydedilmeli (enroll pin'in üzerine
  yazar) ya da `control_pub.pem` silinip yeniden sabitlenmelidir. Politika `version`'ı (zarf sürümü,
  üretim zamanı) monotondur ve `policy_state.json`'da kalıcıdır; geri alınamaz. Sunucu saati
  geri alınırsa ajanlarda `policy_state.json` silinmelidir. İmzasız `policy_update`/
  `feature_flags_update`/`fingerprint_sync` WS mesajları uygulanmaz, yalnızca imzalı politikayı
  yeniden çekmeyi tetikler. Görülen `command_id` listesi `replay_seen.json`'da kalıcıdır (15 dk, 1024 kayıt).
- **Yerel taban (opsiyonel):** `policy.min_rules` / `policy.baseline_file` (PolicyRule JSON dizisi,
  ajan yazamayacak şekilde root sahipli). İmzalı politika eşiğin altındaysa taban kurallar eklenir ve
  `policy_baseline_enforced` olayı üretilir; taban yetersizse politika reddedilir (`policy_rejected`).
- **Güncelleme (O11):** ajan imzayı doğrular, binary'yi `/var/lib/dlp-agent/update/staged` altına
  indirip `request.json` yazar; `dlp-agent-update.path` → `dlp-agent-update.service` (root,
  `dlp-agent-updater`) imzayı ve sürümü yeniden doğrular, yalnızca daha yeni sürümü kabul eder (eşit/eski
  reddedilir, `allow_downgrade` yoktur), yedekler (`/usr/bin/dlp-agent.bak`), atomik yerleştirir,
  ajanı yeniden başlatır ve 60 sn içinde `/health` 200 vermezse yedeğe döner. Sonuç
  `update/result.json` ile bir sonraki açılışta sunucuya raporlanır.

## 7. Operasyon ve Sorun Giderme

```bash
systemctl status dlp-agent
journalctl -u dlp-agent -f
curl -s http://127.0.0.1:9090/health | jq    # yerel sağlık (CPU/RAM, modüller, buffer)
systemd-analyze security dlp-agent           # sertleştirme skoru
```

| Belirti | Olası neden / çözüm |
|---------|---------------------|
| Servis başlamıyor | Sertifika eksik → `setup.conf` ile yeniden kur; `journalctl` kontrol |
| Olaylar gitmiyor | Sunucuya 8443 erişimi yok → firewall; buffer dolarsa bağlantıda gönderilir |
| Çok fazla olay | Politika `.*` gibi geniş desen içeriyor olabilir → panelden daralt |
| Yükseltme reddediliyor | İmza doğrulaması başarısız → sürüm `make agent-sign` ile imzalanmalı |
| Masaüstü bildirimi gelmiyor | Kullanıcı servisi kontrol: `systemctl --user status dlp-agent-notify`; tanı: `$XDG_RUNTIME_DIR/dlp-agent-notify.log`; test: `dlp-agent --notify-test` |
| USB izlenmiyor | `/media`, `/run/media`, `/mnt` her zaman izlenir; mount noktasını `journalctl` ile doğrula |

---

## 8. Derleme

```bash
make build-agent        # CGO ile binary (PIE + RELRO + trimpath)
make deb-agent          # dlp-agent_<sürüm>_amd64.deb
make agent-keygen       # sürüm imzalama anahtar çifti (bir kez; private repo DIŞI)
make agent-sign         # yeni binary'yi imzala (her sürümde — imzasız update reddedilir)
```

Sürüm tek kaynaktan: `agent/VERSION` (şu an **1.1.0**). Paket benzersiz sürümle
damgalanır; aynı sürümün yeniden kurulumunda dahi yeni binary devreye alınır ve
enrollment korunur.
