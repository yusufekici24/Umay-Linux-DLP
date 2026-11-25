# Kanal Davranış Matrisi

Bu tablo `agent/internal/monitor/*.go` ve `enforce.go` koduna göre yazılmıştır
(Faz 1, bulgu K11; Faz 2 ile güncellendi). LinuxDLP ağırlıklı olarak bir
**tespit + raporlama** ürünüdür. Faz 2 ile üç kanalda gerçek zorlama eklendi:
USB aygıt denetimi, USB yazma engeli (fanotify) ve CUPS iş iptali.

Dosya karantinası `enforce.go:enforceBlock`: kural eylemi `block` ise ve
olay dosya tabanlıysa (`file_transfer`, `file_access`, `usb_transfer`), dosya
**yazıldıktan sonra** `/var/lib/dlp-agent/quarantine/` altına taşınır
(`quarantine.Quarantine`). `file.go` dışında hiçbir izleyici `enforceBlock`
çağırmaz.

| Kanal | İzleyici (kaynak) | `block` eyleminde ne olur | Sınıf |
|---|---|---|---|
| Dosya (yerel disk, izlenen dizinler) | `file.go` (inotify: `IN_CLOSE_WRITE`, move) | Dosya **yazıldıktan sonra** karantinaya alınır; yazma/kopya tamamlanmıştır, bu süre içinde başka süreç dosyayı okumuş/kopyalamış olabilir. Karantina başarısız olursa (`block_result=failed`) dosya yerinde kalır. | Karantinaya alır (yazıldıktan sonra) |
| USB aygıt (takılma) | `usb.go` + `usbcontrol.go` (udev `add`, sysfs kimliği) | Politika `usb_control.mode`: `off` (yalnız raporlar), `audit` (vid:pid/serial olaya eklenir), `block_unlisted` (izin listesinde olmayan aygıtta `/sys/.../authorized`=0: çekirdek sürücüyü bağlamaz; kritik olay + kullanıcı bildirimi), `readonly_unlisted` (blok aygıtına `BLKROSET`; **bağlı aygıt remount edilmez**, olay anında henüz bağlı değildir). Eşleşme: `vid:pid` büyük/küçük harf duyarsız, `serial` tam eşleşme. | **Engeller** (`block_unlisted`) / salt okunur yapar (`readonly_unlisted`) |
| USB ortama yazma | `fanotify.go` (`FAN_OPEN_PERM`, `FAN_MARK_FILESYSTEM`) | Yalnızca `usb_control.usb_write=block` iken: USB üzerindeki bağlı dosya sistemlerinde yazma amaçlı (`O_WRONLY/O_RDWR/O_TRUNC`) açmalar `FAN_DENY` ile reddedilir; okuma serbest. **İçerik-bağımsız** bir yazma engelidir: içerik açma anında henüz yazılmadığı için içeriğe göre yazma-öncesi engelleme fanotify ile mümkün değildir. Yazma amacı, olay fd'sinden değil (fd özgün bayrakları taşımaz) `/proc/<tid>/syscall`'dan okunur; `openat2`/io_uring gibi çözülemeyen durumda `fanotify_fail` uygulanır (`open`=izin ver varsayılan, `closed`=reddet; gerekçe: kullanıcı iş sürekliliği, askıda kalan izin olayı sistemi kilitlemesin; yüksek güvenlikte `closed`). Her olaya `fanotify_timeout_ms` (varsayılan 500) içinde yanıt verilir. Ajanın kendi G/Ç'si muaf. | **Engeller** (yazma açması; içerikten bağımsız) |
| USB ortamdaki dosyalar | `file.go` (`/media`, `/run/media` izlenen dizin) | İçerik taraması: yukarıdaki dosya kanalı gibi yazıldıktan sonra karantina (yalnızca izlenen dizin yapılandırmasında yer alıyorsa). | Karantinaya alır (yazıldıktan sonra) |
| Ağ (IP/port) | `network.go` (`/proc/net/tcp` yoklaması) | Bağlantı kesilmez; olay şiddeti `critical` olur. | Yalnızca raporlar |
| Ağ (TLS SNI) | `sni.go` (AF_PACKET, pasif) | TLS içeriği açılmaz, trafik engellenmez; yalnızca hedef alan adı/kategori olaya eklenir. | Yalnızca raporlar |
| Yazıcı / CUPS | `cups.go`, `ocr.go` | `block` kuralı spool kontrol dosyasındaki iş adı/kullanıcıyla eşleşirse `cancel <iş-no>` çalıştırılır (`block_result=cancelled/failed`). **Yarış:** spool 5 sn'de bir taranır; küçük işler taramadan önce basılmış olabilir (best-effort). İçerik (OCR) eşleşmesi iptal tetiklemez. Öneri (uygulanmadı): kuyrukta `JobHoldUntil=indefinite` / `job-hold-until` ile işleri önce tutup ajan onayından sonra serbest bırakmak yarışı kapatır. `cancel` için ajan kullanıcısı `lpadmin` grubunda olmalı veya işi iptal yetkisi olmalı. | **İptal eder** (best-effort) |
| Pano | `clipboard.go` (xclip/wl-paste yoklaması) | Pano temizlenmez/engellenmez; olay `critical` olur. | Yalnızca raporlar |
| Süreç (riskli uygulama, ekran görüntüsü) | `process.go` (/proc yoklaması) | Süreç sonlandırılmaz; olay raporlanır. | Yalnızca raporlar |
| Komut denetimi | `cmdaudit.go` (netlink proc connector) | Komut çalışmasına müdahale edilmez; yalnızca log olayı (özellik bayrağıyla açılır, politika eylemi değerlendirmez). | Yalnızca raporlar |
| E-posta | `email.go` (posta dizinleri, Thunderbird, SMTP süreçleri) | E-posta engellenmez/geri çağrılmaz; olay raporlanır. | Yalnızca raporlar |
| OCR (görüntü/PDF içeriği) | `ocr.go` | Çıkarılan metin politikaya girer; yalnızca olay üretir, dosya karantinaya alınmaz (karantina yalnızca `file.go` yolundan). | Yalnızca raporlar |

## Diğer eylemler

| Eylem | Davranış |
|---|---|
| `log` | Yalnızca kayıt. |
| `alert` | Kayıt + panelde alarm. |
| `notify` | Kayıt + masaüstü bildirimi. |
| `block` | Yukarıdaki tabloya göre: dosya olaylarında karantina, yazdırmada iş iptali; diğerlerinde `alert` benzeri kritik kayıt. Masaüstü bildirimi "engellendi" der (`notify.go`), bu dosya dışı kanallarda gerçeği yansıtmaz. |
| `justify` | Kullanıcıdan gerekçe istenir; işlem beklemez. |

## Bilinen sınırlar

- Karantina kullanıcı alanında ve olay sonrasıdır: dosya yazıldıktan ve (varsa)
  kapatıldıktan sonra taşınır; yarış penceresi vardır.
- Yoklama tabanlı izleyiciler (ağ, süreç, pano) kısa ömürlü olayları kaçırabilir.
- Ağ/SNI (netfilter/nft), pano, süreç, e-posta engelleme hâlâ yoktur.
- fanotify yazma engeli ve `authorized=0` gerçek çekirdekte sahada doğrulanmalıdır;
  unit'te `CAP_SYS_ADMIN`/`CAP_SYS_PTRACE` gerekir (bkz. `dlp-agent.service`).
  `fanotify_init` seccomp `@privileged` listesinde reddedilirse engel kurulamaz
  (ajan uyarı yazar, çalışmaya devam eder).
- `notify.go` içindeki "Erişim engellendi" bildirim metni dosya dışı kanallarda
  yanıltıcıdır; ajan kodu bu iş paketinin dışında olduğu için değiştirilmedi.
