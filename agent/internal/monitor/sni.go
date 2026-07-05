package monitor

import (
	"encoding/binary"
	"strings"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

// SNI dinleyicisi: dışa giden TLS ClientHello'lardan (443/tcp) hedef alan
// adını (SNI) pasif olarak çıkarır. TLS içeriği AÇILMAZ — yalnızca el
// sıkışmanın şifresiz kısmındaki sunucu adı okunur. Böylece ağ monitörü
// "hangi IP'ye" değil "hangi servise" (Google Drive, Dropbox, ...) veri
// gittiğini raporlayabilir. CAP_NET_RAW gerektirir; yoksa sessizce devre
// dışı kalır ve izleme IP tabanlı sürer.
type SNISniffer struct {
	mu    sync.RWMutex
	byIP  map[string]sniEntry // remote IP → son görülen SNI
	fd    int
	stopc chan struct{}
}

type sniEntry struct {
	domain string
	seen   time.Time
}

const sniCacheTTL = 30 * time.Minute

// cBPF filtresi (link-type RAW/IPv4): "tcp and dst port 443".
// Çekirdek yalnızca eşleşen paketleri kullanıcı alanına kopyalar; 443 dışı
// trafik ajana hiç ulaşmaz (CPU maliyeti ~sıfır).
var bpfTCPDst443 = []unix.SockFilter{
	{Code: 0x30, Jt: 0, Jf: 0, K: 9},          // ldb [9]      — IP protokolü
	{Code: 0x15, Jt: 0, Jf: 6, K: 6},          // jeq #6 (TCP)
	{Code: 0x28, Jt: 0, Jf: 0, K: 6},          // ldh [6]      — fragment alanı
	{Code: 0x45, Jt: 4, Jf: 0, K: 0x1fff},     // jset — fragment ise bırak
	{Code: 0xb1, Jt: 0, Jf: 0, K: 0},          // ldxb 4*([0]&0xf) — IP hdr uzunluğu
	{Code: 0x48, Jt: 0, Jf: 0, K: 2},          // ldh [x+2]    — TCP dst port
	{Code: 0x15, Jt: 0, Jf: 1, K: 443},        // jeq #443
	{Code: 0x06, Jt: 0, Jf: 0, K: 0x00040000}, // ret 256KB
	{Code: 0x06, Jt: 0, Jf: 0, K: 0},          // ret 0 (bırak)
}

func NewSNISniffer() *SNISniffer {
	return &SNISniffer{
		byIP:  make(map[string]sniEntry),
		fd:    -1,
		stopc: make(chan struct{}),
	}
}

// Start AF_PACKET soketini açar; CAP_NET_RAW yoksa hata döner (çağıran
// devre dışı olarak loglar, izleme IP tabanlı devam eder).
func (s *SNISniffer) Start() error {
	// SOCK_DGRAM: paket IP başlığıyla başlar (ethernet başlığı soyulur) —
	// BPF programımız RAW link-type varsayar.
	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, int(htons(unix.ETH_P_IP)))
	if err != nil {
		return err
	}
	prog := unix.SockFprog{
		Len:    uint16(len(bpfTCPDst443)),
		Filter: &bpfTCPDst443[0],
	}
	if err := unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &prog); err != nil {
		unix.Close(fd)
		return err
	}
	s.fd = fd
	go s.readLoop()
	go s.gcLoop()
	log.Info().Msg("SNI dinleyicisi başlatıldı (443/tcp ClientHello)")
	return nil
}

func (s *SNISniffer) Stop() {
	close(s.stopc)
	if s.fd >= 0 {
		unix.Close(s.fd)
	}
}

// Lookup verilen uzak IP için son görülen SNI alan adını döndürür.
func (s *SNISniffer) Lookup(remoteIP string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.byIP[remoteIP]
	if !ok || time.Since(e.seen) > sniCacheTTL {
		return ""
	}
	return e.domain
}

func (s *SNISniffer) readLoop() {
	buf := make([]byte, 2048)
	for {
		n, _, err := unix.Recvfrom(s.fd, buf, 0)
		if err != nil {
			select {
			case <-s.stopc:
				return
			default:
			}
			if err == unix.EINTR {
				continue
			}
			log.Warn().Err(err).Msg("SNI dinleyici okuma hatası, durduruluyor")
			return
		}
		if n < 40 {
			continue
		}
		pkt := buf[:n]

		ihl := int(pkt[0]&0x0f) * 4
		if ihl < 20 || n < ihl+20 {
			continue
		}
		dstIP := net4String(pkt[16:20])

		tcp := pkt[ihl:]
		dataOff := int(tcp[12]>>4) * 4
		if len(tcp) < dataOff {
			continue
		}
		payload := tcp[dataOff:]

		if domain := parseSNI(payload); domain != "" {
			s.mu.Lock()
			s.byIP[dstIP] = sniEntry{domain: domain, seen: time.Now()}
			s.mu.Unlock()
		}
	}
}

func (s *SNISniffer) gcLoop() {
	ticker := time.NewTicker(10 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopc:
			return
		case <-ticker.C:
			cutoff := time.Now().Add(-sniCacheTTL)
			s.mu.Lock()
			for ip, e := range s.byIP {
				if e.seen.Before(cutoff) {
					delete(s.byIP, ip)
				}
			}
			s.mu.Unlock()
		}
	}
}

// parseSNI TLS ClientHello içinden server_name uzantısını çıkarır.
// Şifreli içerik okunmaz; ClientHello el sıkışmanın açık kısmıdır.
func parseSNI(b []byte) string {
	// TLS record: tip(1)=0x16 handshake, versiyon(2), uzunluk(2)
	if len(b) < 5 || b[0] != 0x16 {
		return ""
	}
	rec := b[5:]
	// Handshake: tip(1)=0x01 ClientHello, uzunluk(3)
	if len(rec) < 38 || rec[0] != 0x01 {
		return ""
	}
	p := rec[4:] // client_version(2) + random(32)
	if len(p) < 34 {
		return ""
	}
	p = p[34:]

	// session_id
	if len(p) < 1 {
		return ""
	}
	sidLen := int(p[0])
	if len(p) < 1+sidLen+2 {
		return ""
	}
	p = p[1+sidLen:]

	// cipher_suites
	csLen := int(binary.BigEndian.Uint16(p))
	if len(p) < 2+csLen+1 {
		return ""
	}
	p = p[2+csLen:]

	// compression_methods
	cmLen := int(p[0])
	if len(p) < 1+cmLen+2 {
		return ""
	}
	p = p[1+cmLen:]

	// extensions
	extLen := int(binary.BigEndian.Uint16(p))
	p = p[2:]
	if len(p) < extLen {
		extLen = len(p)
	}
	for len(p) >= 4 {
		extType := binary.BigEndian.Uint16(p)
		l := int(binary.BigEndian.Uint16(p[2:]))
		if len(p) < 4+l {
			return ""
		}
		if extType == 0 { // server_name
			sn := p[4 : 4+l]
			// server_name_list uzunluk(2) + tip(1)=0 + isim uzunluk(2) + isim
			if len(sn) < 5 || sn[2] != 0 {
				return ""
			}
			nameLen := int(binary.BigEndian.Uint16(sn[3:]))
			if len(sn) < 5+nameLen {
				return ""
			}
			return strings.ToLower(string(sn[5 : 5+nameLen]))
		}
		p = p[4+l:]
	}
	return ""
}

func net4String(b []byte) string {
	var sb strings.Builder
	for i, v := range b {
		if i > 0 {
			sb.WriteByte('.')
		}
		sb.WriteString(itoaByte(v))
	}
	return sb.String()
}

func itoaByte(v byte) string {
	if v == 0 {
		return "0"
	}
	var d [3]byte
	i := 3
	for v > 0 {
		i--
		d[i] = '0' + v%10
		v /= 10
	}
	return string(d[i:])
}

func htons(v uint16) uint16 {
	return v<<8 | v>>8
}

// ── Alan adı kategori sınıflandırması ────────────────────────────────────

// domainCategories DLP açısından anlamlı hedef kategorileri. Suffix eşleşir:
// "drive.google.com" → cloud_storage. En uzun eşleşen sonek kazanır.
var domainCategories = map[string]string{
	// Bulut depolama / dosya paylaşım
	"drive.google.com": "cloud_storage", "docs.google.com": "cloud_storage",
	"dropbox.com": "cloud_storage", "dropboxapi.com": "cloud_storage",
	"onedrive.live.com": "cloud_storage", "sharepoint.com": "cloud_storage",
	"box.com": "cloud_storage", "mega.nz": "cloud_storage", "mega.io": "cloud_storage",
	"wetransfer.com": "file_transfer", "we.tl": "file_transfer",
	"transfer.sh": "file_transfer", "file.io": "file_transfer",
	"sendspace.com": "file_transfer", "mediafire.com": "file_transfer",
	"disk.yandex.com": "cloud_storage", "disk.yandex.com.tr": "cloud_storage",
	"icloud.com": "cloud_storage", "pcloud.com": "cloud_storage",
	"storage.googleapis.com": "cloud_storage", "s3.amazonaws.com": "cloud_storage",
	"blob.core.windows.net": "cloud_storage",

	// Web posta
	"mail.google.com": "webmail", "outlook.live.com": "webmail",
	"outlook.office.com": "webmail", "mail.yahoo.com": "webmail",
	"proton.me": "webmail", "protonmail.com": "webmail",
	"mail.yandex.com": "webmail", "gmx.com": "webmail",

	// Mesajlaşma / sosyal
	"web.whatsapp.com": "messaging", "web.telegram.org": "messaging",
	"t.me": "messaging", "discord.com": "messaging", "slack.com": "messaging",
	"teams.microsoft.com": "messaging",
	"facebook.com":        "social", "instagram.com": "social",
	"x.com": "social", "twitter.com": "social", "linkedin.com": "social",
	"reddit.com": "social",

	// Kod barındırma / paylaşım
	"github.com": "code_hosting", "gist.github.com": "code_hosting",
	"gitlab.com": "code_hosting", "bitbucket.org": "code_hosting",
	"pastebin.com": "paste_site", "paste.ee": "paste_site",
	"hastebin.com": "paste_site", "dpaste.org": "paste_site",

	// Üretken yapay zekâ (veri sızıntısı açısından yeni kanal)
	"chat.openai.com": "generative_ai", "chatgpt.com": "generative_ai",
	"api.openai.com": "generative_ai", "claude.ai": "generative_ai",
	"api.anthropic.com": "generative_ai", "gemini.google.com": "generative_ai",
	"copilot.microsoft.com": "generative_ai", "perplexity.ai": "generative_ai",
	"deepseek.com": "generative_ai", "mistral.ai": "generative_ai",
}

// classifyDomain alan adını en uzun eşleşen sonekle sınıflandırır.
// Eşleşme yoksa boş döner (bilinmeyen hedef).
func classifyDomain(domain string) string {
	domain = strings.ToLower(strings.TrimSuffix(domain, "."))
	for d := domain; d != ""; {
		if cat, ok := domainCategories[d]; ok {
			return cat
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return ""
}
