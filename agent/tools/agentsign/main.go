// agentsign, LinuxDLP agent auto-update binary'lerini imzalamak için ÇEVRİMDIŞI
// kullanılan release aracıdır. Private key yalnızca burada (release makinesinde)
// bulunur; sunucuya veya ajana asla kopyalanmaz.
//
// Kullanım:
//
//	# 1) Bir kez: anahtar çifti üret (public key agent'a gömülür)
//	go run ./tools/agentsign keygen --priv-out release_private_key.pem
//
//	# 2) Her release: derlenmiş binary'yi imzala
//	go run ./tools/agentsign sign \
//	    --key release_private_key.pem --version 1.4.0 --binary ../dlp-agent
//
// 'sign' çıktısındaki expected_sha256 + signature, sunucunun update komutuna
// konur. Ajan, gömülü public key ile imzayı doğrulamadan binary'yi değiştirmez.
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"

	"github.com/linuxdlp/agent/internal/updatesig"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "sign":
		sign(os.Args[2:])
	case "pubkey":
		pubkey(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `agentsign — LinuxDLP release imzalama aracı

Komutlar:
  keygen  --priv-out <dosya> [--pubkey-out <dosya>]   Ed25519 anahtar çifti üret
  sign    --key <priv> --version <v> --binary <yol>   binary'yi imzala
  pubkey  --key <priv>                                 public key'i (base64) yazdır`)
}

// flagVal basit --key value ayrıştırması (harici bağımlılık olmadan).
func flagVal(args []string, name string) string {
	for i := 0; i < len(args)-1; i++ {
		if args[i] == name {
			return args[i+1]
		}
	}
	return ""
}

func keygen(args []string) {
	privOut := flagVal(args, "--priv-out")
	if privOut == "" {
		privOut = "release_private_key.pem"
	}
	pubOut := flagVal(args, "--pubkey-out")
	if pubOut == "" {
		pubOut = "internal/updatesig/release_pubkey.pem"
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)

	// Private key: PKCS#8 PEM, 0600, yalnızca release makinesinde.
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	must(err)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := os.Stat(privOut); err == nil {
		fmt.Fprintf(os.Stderr, "HATA: %s zaten var — üzerine yazmayı reddediyorum.\n", privOut)
		os.Exit(1)
	}
	must(os.WriteFile(privOut, privPEM, 0600))

	// Public key: agent'a gömülecek base64 satırı.
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	content := "# LinuxDLP release imza public key (Ed25519, base64).\n" +
		"# 'make agent-keygen' / agentsign keygen ile üretildi.\n" +
		pubB64 + "\n"
	must(os.WriteFile(pubOut, []byte(content), 0644))

	fmt.Printf("Anahtar çifti üretildi.\n")
	fmt.Printf("  Private key (GİZLİ, çevrimdışı sakla): %s\n", privOut)
	fmt.Printf("  Public key (agent'a gömüldü):          %s\n", pubOut)
	fmt.Printf("  Public key (base64):                   %s\n", pubB64)
	fmt.Printf("\nŞimdi agent'ı yeniden derleyin (make build-agent).\n")
}

func sign(args []string) {
	keyPath := flagVal(args, "--key")
	version := flagVal(args, "--version")
	binary := flagVal(args, "--binary")
	if keyPath == "" || version == "" || binary == "" {
		fmt.Fprintln(os.Stderr, "HATA: --key, --version ve --binary zorunlu")
		os.Exit(2)
	}

	priv := loadPriv(keyPath)

	f, err := os.Open(binary)
	must(err)
	defer f.Close()
	h := sha256.New()
	_, err = io.Copy(h, f)
	must(err)
	shaHex := hex.EncodeToString(h.Sum(nil))

	sig := updatesig.Sign(priv, version, shaHex)

	fmt.Printf("Binary imzalandı: %s (v%s)\n\n", binary, version)
	fmt.Printf("expected_sha256: %s\n", shaHex)
	fmt.Printf("signature:       %s\n\n", sig)
	fmt.Printf("Sunucu update komutu alanları:\n")
	fmt.Printf(`  "target_version": "%s",
  "expected_sha256": "%s",
  "signature": "%s"
`, version, shaHex, sig)
}

func pubkey(args []string) {
	priv := loadPriv(flagVal(args, "--key"))
	pub := priv.Public().(ed25519.PublicKey)
	fmt.Println(base64.StdEncoding.EncodeToString(pub))
}

func loadPriv(path string) ed25519.PrivateKey {
	if path == "" {
		fmt.Fprintln(os.Stderr, "HATA: --key zorunlu")
		os.Exit(2)
	}
	data, err := os.ReadFile(path)
	must(err)
	block, _ := pem.Decode(data)
	if block == nil {
		fmt.Fprintln(os.Stderr, "HATA: PEM çözülemedi")
		os.Exit(1)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(err)
	priv, ok := key.(ed25519.PrivateKey)
	if !ok {
		fmt.Fprintln(os.Stderr, "HATA: anahtar Ed25519 değil")
		os.Exit(1)
	}
	return priv
}

func must(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "HATA: %v\n", err)
		os.Exit(1)
	}
}
