# LinuxDLP Ajan (dlp-agent)

Linux istemcilerde çalışan, düşük kaynak tüketen tek-binary DLP ajanı. Dosya, USB, ağ,
pano, yazıcı, e-posta ve süreç kanallarını izler; hassas veriyi tespit eder, sunucuya
raporlar ve politikaya göre engelleme uygular. `dlp-agent_*.deb` paketi ve `systemd`
ile yönetilir.

> Ürün geneli için **[readme.md](readme.md)**, sunucu için **[server-readme.md](server-readme.md)**.

---

## 1. İzleme Modülleri

| Modül | Mekanizma | Tespit |
|-------|-----------|--------|
| **Dosya** | inotify (`golang.org/x/sys/unix`) | Oluşturma/yazma/taşıma/silme; içerik taraması |
| **USB / Harici Disk** | udev netlink soketi | Aygıt takma + USB'ye veri aktarımı |
| **Ağ** | `/proc/net` + pcap (CAP_NET_RAW) | Dış ağa yükleme/aktarım |
| **Pano** | clipboard okuma | Panoya kopyalanan hassas veri |
| **Yazıcı** | CUPS günlüğü | Yazdırılan belge + OCR taraması |
| **E-posta** | MTA günlüğü | Giden e-posta içeriği |
| **Süreç** | `/proc` analizi | Riskli uygulama/davranış |
| **OCR** | tesseract-ocr | Görüntü/yazdırma içindeki metin |

**İçerik analizi:** DOCX/XLSX/PPTX/ODT, PDF, RTF, eski Office (.doc/.xls), düz metin ve
uzantısız dosyalar (magic-byte) desteklenir. Hassas desenler: TC Kimlik No (algoritma),
Vergi No, kredi kartı (Luhn), IBAN, e-posta, pasaport, telefon + sunucudan gelen regex
kuralları.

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
mTLS (TLS 1.3) ile sunucuya kayıt → heartbeat (sağlık) ──> :8443
        │
   İzleme modülleri çalışır → olaylar batch'lenir → :8443/events
        │                         (sunucu erişilemezse disk buffer'a yazılır, 1GB'a kadar)
        ▼
WebSocket politika stream → politika güncelleme + uzaktan komut (restart/stop/update/reload)
```

**Dayanıklılık:** Sunucu erişilemezken olaylar diske (JSONL halka tampon, vars. 1 GB)
yazılır; bağlantı dönünce otomatik tekrar gönderilir. Yeniden bağlanma **üstel geri
çekilme** ile (15 sn → 15 dk tavan) yapılır; sunucu çökse bile istemci ağı şişmez.

**Uzaktan yönetim:** Sunucu paneli ajanı yeniden başlatır/durdurur/yükseltir.
Ajan kendi servisini `systemctl` ile yönetmez; bunun yerine **exit kodu** ile çıkar
(`0` → systemd yeniden başlatır, `10` → kalıcı durdurma). Sürüm yükseltmede yeni binary
**SHA-256** ile doğrulanır.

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
korunur, yeniden enroll edilmez, servis yeni binary ile yeniden başlatılır.

**Dosya yerleşimi:**

| Yol | İçerik | İzin |
|-----|--------|------|
| `/usr/bin/dlp-agent` | Binary | `755 root:root` |
| `/etc/dlp-agent/` | Yapılandırma | `750 root:dlp-agent` (salt-okunur servise) |
| `/etc/dlp-agent/certs/*.crt` | Sertifikalar | `640 dlp-agent` |
| `/etc/dlp-agent/certs/*.key` | Özel anahtar | `600 dlp-agent` |
| `/var/lib/dlp-agent/` | Durum, disk buffer, karantina | `700 dlp-agent` |
| `/var/log/dlp-agent/` | Yerel denetim günlüğü | `700 dlp-agent` |

---

## 4. Gerekli Erişimler ve Yetenekler

Ajan `dlp-agent` sistem kullanıcısı (root değil, `nologin`, ev dizini yok) ile çalışır.

| İzin / Erişim | Neden | Kapsam |
|---------------|-------|--------|
| `CAP_NET_RAW` | pcap ile ağ paketi yakalama | Yalnızca bu yetenek |
| `CAP_DAC_READ_SEARCH` | Tüm kullanıcı dosyalarını içerik taraması için okuma | Yalnızca bu yetenek |
| Egress 8443/tcp | Sunucuya mTLS bağlantısı | Yalnızca sunucu IP'si |
| Yerel 127.0.0.1:9090 | Sağlık ucu | Loopback (dışa kapalı) |
| `/home`, `/media`, `/mnt` yazma | **Bloklama**: ihlal eden dosyayı karantinaya alma | ReadWritePaths ile sınırlı |

> Ajan **hiçbir dinleyici port açmaz**; tüm bağlantıları giden yöndedir. Sunucudan ajana
> doğrudan erişim yoktur (komutlar mevcut WS oturumu üzerinden gelir).

---

## 5. Güvenlik Sertleştirme (CIS / systemd)

Ajan, saldırı yüzeyini en aza indirmek için kapsamlı `systemd` sertleştirmesiyle çalışır:

| Kontrol | Değer |
|---------|-------|
| Ayrıcalık | `NoNewPrivileges=yes`, root değil, yalnızca 2 capability |
| Dosya sistemi | `ProtectSystem=strict`, `ReadOnlyPaths=/etc/dlp-agent`, sınırlı `ReadWritePaths` |
| Kernel | `ProtectKernelModules/Tunables/Logs`, `ProtectControlGroups`, `ProtectClock`, `ProtectHostname` |
| Bellek | `MemoryDenyWriteExecute=yes`, `LockPersonality=yes` |
| Sistem çağrısı | `SystemCallFilter=@system-service` (+ ayrıcalıklı/mount/swap/reboot reddi), `SystemCallArchitectures=native` |
| Soket aileleri | Yalnızca `AF_UNIX AF_INET AF_INET6 AF_NETLINK AF_PACKET` |
| Diğer | `RestrictSUIDSGID`, `RestrictNamespaces`, `RestrictRealtime`, `KeyringMode=private`, `UMask=0077` |
| Kaynak | `LimitNOFILE=65536`, `LimitNPROC=512`, `TasksMax=512` (DoS direnci) |

**Sızma testi notları (uygulanan kontroller):**
- Sunucuya bağlantıda **mTLS + TLS 1.3 + sertifika doğrulama** zorunlu (MITM'e kapalı).
- Özel anahtar `600`, sertifikalar `640`; `setup.conf` (enrollment token) `600` ve token
  ilk başarılı kayıttan sonra **silinir** (tek kullanımlık).
- Yerel denetim günlüğü tamper-evident (hash zinciri).
- Bloklama dosyaları karantina dizinine `000` izinle taşınır.

> Not: `ProtectProc=invisible`/`ProcSubset=pid`, ağ (`/proc/net`) ve süreç izleme
> modülleri `/proc`'a eriştiği için **bilinçli olarak kullanılmaz**.

---

## 6. Yapılandırma (`/etc/dlp-agent/config.yaml`)

Enrollment sırasında otomatik üretilir. Başlıca alanlar:

```yaml
server:
  url: "https://<sunucu>:8443"
tls:
  ca_cert: "/etc/dlp-agent/certs/ca.crt"
  cert:    "/etc/dlp-agent/certs/agent.crt"
  key:     "/etc/dlp-agent/certs/agent.key"
agent:
  data_dir: "/var/lib/dlp-agent"
  log_dir:  "/var/log/dlp-agent"
  health_addr: "127.0.0.1:9090"
monitor:
  watch_paths: ["/home", "/tmp", "/media", "/mnt"]
  exclude_paths: ["/proc", "/sys", "/dev", "/run", ...]
  max_file_size_mb: 100
reporter:
  batch_size: 10
  flush_seconds: 5
  buffer_max_mb: 1024
```

> Maskeleme, izleme özellik açma/kapama gibi politika-bağlı ayarlar **sunucudan** gelir;
> istemcide elle değiştirilmez.

---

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
| Yükseltme görünmüyor | `apt install ./...deb` ile kur; postinst servisi yeniden başlatır |

---

## 8. Derleme

```bash
make build-agent        # CGO ile binary
make deb-agent          # dlp-agent_<sürüm>_amd64.deb
```

Sürüm tek kaynaktan: `agent/VERSION`. Paket benzersiz sürümle damgalanır; aynı sürümün
yeniden kurulumunda dahi yeni binary devreye alınır ve enrollment korunur.
