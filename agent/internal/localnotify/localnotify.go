// Package localnotify: ajan (dlp-agent) ile kullanıcı oturumundaki daemon
// arasındaki yerel IPC. Eski dosya tabanlı köprü (O7) herkesin herkesin
// olayını okumasına izin veriyordu; yerine /run/dlp-agent/ipc.sock UNIX soketi
// kullanılır. Yetkilendirme SO_PEERCRED ile çekirdeğin bildirdiği uid'e göre
// yapılır — istemcinin beyanına güvenilmez.
package localnotify

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/rs/zerolog/log"
	"golang.org/x/sys/unix"
)

const (
	SocketPath = "/run/dlp-agent/ipc.sock"

	maxLine       = 2 << 20 // pano metni (1 MiB) + zarf
	maxConns      = 256
	maxConnsPerID = 8
	writeTimeout  = 5 * time.Second
)

// Mesaj türleri.
const (
	TypeHello     = "hello"        // ajan → daemon: yetenekler
	TypeNotify    = "notify"       // ajan → daemon
	TypeJustify   = "justify"      // ajan → daemon
	TypeJustResp  = "justify_resp" // daemon → ajan
	TypeClipboard = "clipboard"    // daemon → ajan
)

// Msg tek satırlık JSON IPC zarfı (iki yönde de aynı).
type Msg struct {
	T             string `json:"t"`
	ID            string `json:"id,omitempty"`
	Title         string `json:"title,omitempty"`
	Body          string `json:"body,omitempty"`
	Urgency       string `json:"urgency,omitempty"`
	Path          string `json:"path,omitempty"`
	Justification string `json:"justification,omitempty"`
	Provided      bool   `json:"provided,omitempty"`
	Text          string `json:"text,omitempty"`
	Clipboard     bool   `json:"clipboard,omitempty"` // hello: pano okuması istenir mi
}

// Notification daemon tarafında gösterilecek bildirim.
type Notification struct {
	Title   string
	Body    string
	Urgency string
}

// JustifyRequest ajanın kullanıcıdan istediği gerekçe.
type JustifyRequest struct {
	ID, Title, Body, Path string
}

// JustifyResponse kullanıcının yanıtı.
type JustifyResponse struct {
	ID            string
	Justification string
	Provided      bool
}

type peer struct {
	uid uint32
	c   net.Conn
	wmu sync.Mutex
}

func (p *peer) send(m Msg) error {
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	p.wmu.Lock()
	defer p.wmu.Unlock()
	_ = p.c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err = p.c.Write(append(b, '\n'))
	return err
}

type pendingJustify struct {
	uid uint32
	ch  chan JustifyResponse
}

// Server ajan tarafı: bağlı daemon'ları uid'e göre tutar ve yalnızca olayın
// sahibi uid'e gönderir.
type Server struct {
	path string

	mu      sync.Mutex
	ln      net.Listener
	peers   map[*peer]struct{}
	pending map[string]pendingJustify
	clip    func(uid uint32, text string)
}

func NewServer(path string) *Server {
	return &Server{path: path, peers: map[*peer]struct{}{}, pending: map[string]pendingJustify{}}
}

// SetClipboardHandler pano metni geldiğinde (uid = SO_PEERCRED) çağrılacak
// işleyiciyi ayarlar. Listen'dan ÖNCE ayarlanırsa daemon'lara pano okuması
// istendiği bildirilir.
func (s *Server) SetClipboardHandler(fn func(uid uint32, text string)) {
	s.mu.Lock()
	s.clip = fn
	s.mu.Unlock()
}

// Listen soketi açar ve bağlantıları arka planda kabul eder.
func (s *Server) Listen() error {
	_ = os.Remove(s.path) // eski çalıştırmadan kalan
	ln, err := net.Listen("unix", s.path)
	if err != nil {
		return err
	}
	// UMask=0077 → soket 0600 doğar; her yerel kullanıcının bağlanabilmesi
	// için 0666. Erişim denetimi bağlantıda değil mesaj yönlendirmede (peer uid).
	if err := os.Chmod(s.path, 0o666); err != nil {
		_ = ln.Close()
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return nil
}

func (s *Server) Close() {
	s.mu.Lock()
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	_ = os.Remove(s.path)
}

// PeerUID bağlantının SO_PEERCRED uid'ini döner.
func PeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, fmt.Errorf("unix soketi değil")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, err
	}
	var cred *unix.Ucred
	var serr error
	if err := raw.Control(func(fd uintptr) {
		cred, serr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, err
	}
	if serr != nil {
		return 0, serr
	}
	return cred.Uid, nil
}

func (s *Server) register(p *peer) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for q := range s.peers {
		if q.uid == p.uid {
			n++
		}
	}
	if len(s.peers) >= maxConns || n >= maxConnsPerID {
		return false
	}
	s.peers[p] = struct{}{}
	return true
}

func (s *Server) serve(c net.Conn) {
	defer c.Close()
	uid, err := PeerUID(c)
	if err != nil {
		log.Warn().Err(err).Msg("ipc: peer uid alınamadı, bağlantı reddedildi")
		return
	}
	p := &peer{uid: uid, c: c}
	if !s.register(p) {
		log.Warn().Uint32("uid", uid).Msg("ipc: bağlantı sınırı aşıldı")
		return
	}
	defer func() {
		s.mu.Lock()
		delete(s.peers, p)
		s.mu.Unlock()
	}()

	s.mu.Lock()
	wantClip := s.clip != nil
	s.mu.Unlock()
	_ = p.send(Msg{T: TypeHello, Clipboard: wantClip})

	sc := bufio.NewScanner(c)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	for sc.Scan() {
		var m Msg
		if json.Unmarshal(sc.Bytes(), &m) != nil {
			continue
		}
		switch m.T {
		case TypeJustResp:
			if !s.handleResponse(uid, m) {
				log.Warn().Uint32("uid", uid).Msg("ipc: sahibi olmayan/bilinmeyen gerekçe yanıtı reddedildi")
			}
		case TypeClipboard:
			s.mu.Lock()
			fn := s.clip
			s.mu.Unlock()
			if fn != nil && m.Text != "" {
				fn(uid, m.Text)
			}
		}
	}
}

// sendTo mesajı yalnızca uid'i eşleşen bağlantılara yollar; kaç bağlantıya
// ulaştığını döner.
func (s *Server) sendTo(uid uint32, m Msg) int {
	s.mu.Lock()
	var targets []*peer
	for p := range s.peers {
		if p.uid == uid {
			targets = append(targets, p)
		}
	}
	s.mu.Unlock()
	n := 0
	for _, p := range targets {
		if p.send(m) == nil {
			n++
		}
	}
	return n
}

// Notify bildirimi yalnızca uid'in oturumlarına yollar (bağlı daemon yoksa
// düşer — bildirim zaten olay/rapor tarafında kayıtlıdır).
func (s *Server) Notify(uid uint32, title, body string) bool {
	if s == nil {
		return false
	}
	return s.sendTo(uid, Msg{T: TypeNotify, Title: title, Body: body, Urgency: "critical"}) > 0
}

// Justify gerekçe isteğini uid'e yollar. Dönen kanala yanıt yalnızca aynı uid
// bağlantısından gelirse düşer. delivered=false → uid'in oturumunda daemon yok.
func (s *Server) Justify(uid uint32, req JustifyRequest) (<-chan JustifyResponse, bool) {
	ch := make(chan JustifyResponse, 1)
	s.mu.Lock()
	s.pending[req.ID] = pendingJustify{uid: uid, ch: ch}
	s.mu.Unlock()
	ok := s.sendTo(uid, Msg{T: TypeJustify, ID: req.ID, Title: req.Title, Body: req.Body, Path: req.Path}) > 0
	if !ok {
		s.CancelJustify(req.ID)
	}
	return ch, ok
}

func (s *Server) CancelJustify(id string) {
	s.mu.Lock()
	delete(s.pending, id)
	s.mu.Unlock()
}

// handleResponse yanıtı yalnızca isteğin sahibi uid ise kabul eder.
func (s *Server) handleResponse(peerUID uint32, m Msg) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pending[m.ID]
	if !ok || p.uid != peerUID {
		return false
	}
	delete(s.pending, m.ID)
	p.ch <- JustifyResponse{ID: m.ID, Justification: m.Justification, Provided: m.Provided}
	return true
}

// UIDFromString "1000" biçimli uid'i çözer.
func UIDFromString(s string) (uint32, bool) {
	v, err := strconv.ParseUint(s, 10, 32)
	return uint32(v), err == nil
}
