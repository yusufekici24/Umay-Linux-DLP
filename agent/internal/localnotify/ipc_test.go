package localnotify

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func startTest(t *testing.T) (*Server, *Client) {
	t.Helper()
	srv := NewServer(filepath.Join(t.TempDir(), "ipc.sock"))
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	c, err := Dial(srv.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	if m, err := c.Recv(); err != nil || m.T != TypeHello {
		t.Fatalf("hello gelmedi: %v %v", m, err)
	}
	return srv, c
}

func recvOrTimeout(t *testing.T, c *Client) Msg {
	t.Helper()
	ch := make(chan Msg, 1)
	go func() { m, _ := c.Recv(); ch <- m }()
	select {
	case m := <-ch:
		return m
	case <-time.After(3 * time.Second):
		t.Fatal("mesaj zaman aşımı")
		return Msg{}
	}
}

func TestSocketMode(t *testing.T) {
	srv, _ := startTest(t)
	fi, err := os.Stat(srv.path)
	if err != nil || fi.Mode().Perm() != 0o666 {
		t.Fatalf("soket izni 0666 olmalı: %v %v", fi.Mode(), err)
	}
}

// Başka uid'e giden bildirim bu bağlantıya ulaşmaz; kendi uid'imize ulaşır.
func TestNotifyRoutedByPeerUID(t *testing.T) {
	srv, c := startTest(t)
	me := uint32(os.Getuid())
	if srv.Notify(me+1, "BASKASI", "x") {
		t.Fatal("hiç bağlantısı olmayan uid'e iletildi")
	}
	if !srv.Notify(me, "BENIM", "y") {
		t.Fatal("kendi uid'e iletilemedi")
	}
	if m := recvOrTimeout(t, c); m.T != TypeNotify || m.Title != "BENIM" {
		t.Fatalf("beklenmeyen mesaj: %+v", m)
	}
}

func TestJustifyResponseOwnership(t *testing.T) {
	cases := []struct {
		name     string
		owner    uint32
		peer     uint32
		id       string
		accepted bool
	}{
		{"sahibi", 1000, 1000, "a", true},
		{"baska uid sahte yanit", 1000, 1001, "a", false},
		{"root bile olsa sahibi degil", 1000, 0, "a", false},
		{"bilinmeyen id", 1000, 1000, "zzz", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := NewServer("")
			ch := make(chan JustifyResponse, 1)
			s.pending["a"] = pendingJustify{uid: tc.owner, ch: ch}
			got := s.handleResponse(tc.peer, Msg{T: TypeJustResp, ID: tc.id, Justification: "ok", Provided: true})
			if got != tc.accepted {
				t.Fatalf("kabul=%v, beklenen %v", got, tc.accepted)
			}
			if !tc.accepted && len(ch) != 0 {
				t.Fatal("reddedilen yanıt kanala düştü")
			}
			if !tc.accepted && tc.id == "a" {
				if _, still := s.pending["a"]; !still {
					t.Fatal("sahte yanıt bekleyen isteği tüketti")
				}
			}
		})
	}
}

func TestJustifyEndToEndAndClipboardUID(t *testing.T) {
	srv := NewServer(filepath.Join(t.TempDir(), "ipc.sock"))
	gotUID := make(chan uint32, 1)
	srv.SetClipboardHandler(func(uid uint32, text string) {
		if text == "metin" {
			gotUID <- uid
		}
	})
	if err := srv.Listen(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	c, err := Dial(srv.path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if m, _ := c.Recv(); !m.Clipboard {
		t.Fatal("hello pano isteğini bildirmeli")
	}

	// Pano: uid peer'dan gelir (mesajda uid alanı yok).
	_ = c.Send(Msg{T: TypeClipboard, Text: "metin"})
	select {
	case uid := <-gotUID:
		if uid != uint32(os.Getuid()) {
			t.Fatalf("peer uid %d, beklenen %d", uid, os.Getuid())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("pano işleyicisi çağrılmadı")
	}

	// Justify: sahibi (aynı uid) yanıtlar.
	ch, ok := srv.Justify(uint32(os.Getuid()), JustifyRequest{ID: "j1", Title: "t", Body: "b"})
	if !ok {
		t.Fatal("iletilemedi")
	}
	if m := recvOrTimeout(t, c); m.T != TypeJustify || m.ID != "j1" {
		t.Fatalf("beklenmeyen: %+v", m)
	}
	_ = c.Send(Msg{T: TypeJustResp, ID: "j1", Justification: "gerekce", Provided: true})
	select {
	case r := <-ch:
		if !r.Provided || r.Justification != "gerekce" {
			t.Fatalf("yanıt: %+v", r)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("yanıt gelmedi")
	}
	// Başka uid için istek: daemon yok → delivered=false, bekleyen kayıt silinir.
	if _, ok := srv.Justify(uint32(os.Getuid())+1, JustifyRequest{ID: "j2"}); ok {
		t.Fatal("başka uid'e iletilmemeli")
	}
	if _, still := srv.pending["j2"]; still {
		t.Fatal("iletilemeyen istek pending'de kaldı")
	}
}
