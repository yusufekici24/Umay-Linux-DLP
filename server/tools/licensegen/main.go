// licensegen, LinuxDLP müşteri lisans anahtarlarını üretmek için ÇEVRİMDIŞI
// kullanılan araçtır. Private key yalnızca lisans veren tarafında bulunur;
// müşteri sunucusuna veya repoya asla kopyalanmaz.
//
// Kullanım:
//
//	# 1) Bir kez: anahtar çifti üret (public key sunucuya gömülür)
//	go run ./tools/licensegen keygen --priv-out license_private_key.pem
//
//	# 2) Her müşteri: lisans dosyası üret
//	go run ./tools/licensegen issue \
//	    --key license_private_key.pem --customer "Örnek A.Ş." \
//	    --expires 2027-12-31 --max-agents 100 --out ornek-as.lic
//
//	# 3) Doğrulama/inceleme
//	go run ./tools/licensegen inspect --key license_private_key.pem --file ornek-as.lic
package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/linuxdlp/server/internal/license"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "keygen":
		keygen(os.Args[2:])
	case "issue":
		issue(os.Args[2:])
	case "inspect":
		inspect(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `licensegen — LinuxDLP lisans üretme aracı

Komutlar:
  keygen  --priv-out <dosya> [--pubkey-out <dosya>]        Ed25519 anahtar çifti üret
  issue   --key <priv> --customer <ad> --expires <YYYY-AA-GG>
          --max-agents <n> [--modules a,b] [--out <dosya>]  lisans dosyası üret
  inspect --key <priv> --file <lic>                         lisansı doğrula ve yazdır`)
}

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
		privOut = "license_private_key.pem"
	}
	pubOut := flagVal(args, "--pubkey-out")
	if pubOut == "" {
		pubOut = "internal/license/license_pubkey.pem"
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	must(err)

	der, err := x509.MarshalPKCS8PrivateKey(priv)
	must(err)
	privPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if _, err := os.Stat(privOut); err == nil {
		fmt.Fprintf(os.Stderr, "HATA: %s zaten var — üzerine yazmayı reddediyorum.\n", privOut)
		os.Exit(1)
	}
	must(os.WriteFile(privOut, privPEM, 0600))

	pubB64 := base64.StdEncoding.EncodeToString(pub)
	content := "# LinuxDLP lisans doğrulama public key (Ed25519, base64).\n" +
		"# 'make license-keygen' / licensegen keygen ile üretildi.\n" +
		pubB64 + "\n"
	must(os.WriteFile(pubOut, []byte(content), 0644))

	fmt.Printf("Anahtar çifti üretildi.\n")
	fmt.Printf("  Private key (GİZLİ, çevrimdışı sakla): %s\n", privOut)
	fmt.Printf("  Public key (sunucuya gömüldü):         %s\n", pubOut)
	fmt.Printf("\nŞimdi sunucuyu yeniden derleyin (make build-server).\n")
}

func issue(args []string) {
	keyPath := flagVal(args, "--key")
	customer := flagVal(args, "--customer")
	expires := flagVal(args, "--expires")
	maxAgentsStr := flagVal(args, "--max-agents")
	if keyPath == "" || customer == "" || expires == "" || maxAgentsStr == "" {
		fmt.Fprintln(os.Stderr, "HATA: --key, --customer, --expires ve --max-agents zorunlu")
		os.Exit(2)
	}
	maxAgents, err := strconv.Atoi(maxAgentsStr)
	if err != nil || maxAgents <= 0 {
		fmt.Fprintln(os.Stderr, "HATA: --max-agents pozitif tam sayı olmalı")
		os.Exit(2)
	}
	// Süre sonu: verilen günün SONUNA kadar geçerli (23:59:59 UTC).
	expDay, err := time.Parse("2006-01-02", expires)
	if err != nil {
		fmt.Fprintln(os.Stderr, "HATA: --expires biçimi YYYY-AA-GG olmalı (örn. 2027-12-31)")
		os.Exit(2)
	}
	expiresAt := expDay.Add(24*time.Hour - time.Second).UTC()

	var modules []string
	if m := flagVal(args, "--modules"); m != "" {
		modules = strings.Split(m, ",")
	}

	priv := loadPriv(keyPath)

	idRaw := make([]byte, 8)
	_, err = rand.Read(idRaw)
	must(err)
	lic := &license.License{
		LicenseID: "LIC-" + strings.ToUpper(hex.EncodeToString(idRaw)),
		Customer:  customer,
		IssuedAt:  time.Now().UTC().Truncate(time.Second),
		ExpiresAt: expiresAt,
		MaxAgents: maxAgents,
		Modules:   modules,
	}
	raw, err := license.Encode(priv, lic)
	must(err)

	out := flagVal(args, "--out")
	if out == "" {
		out = "linuxdlp-" + sanitize(customer) + ".lic"
	}
	must(os.WriteFile(out, raw, 0600))

	fmt.Printf("Lisans üretildi: %s\n", out)
	fmt.Printf("  ID        : %s\n", lic.LicenseID)
	fmt.Printf("  Müşteri   : %s\n", lic.Customer)
	fmt.Printf("  Süre sonu : %s\n", lic.ExpiresAt.Format("2006-01-02 15:04:05 MST"))
	fmt.Printf("  Ajan limiti: %d\n", lic.MaxAgents)
	fmt.Printf("\nMüşteri sunucusunda: dosyayı LICENSE_FILE yoluna kopyalayın\n")
	fmt.Printf("(varsayılan /var/lib/dlp-server/license.lic) veya panelden yükleyin.\n")
}

func inspect(args []string) {
	priv := loadPriv(flagVal(args, "--key"))
	file := flagVal(args, "--file")
	if file == "" {
		fmt.Fprintln(os.Stderr, "HATA: --file zorunlu")
		os.Exit(2)
	}
	raw, err := os.ReadFile(file)
	must(err)
	lic, err := license.Decode(raw, priv.Public().(ed25519.PublicKey))
	must(err)
	enc, _ := json.MarshalIndent(lic, "", "  ")
	fmt.Printf("İmza GEÇERLİ.\n%s\n", enc)
}

func sanitize(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == ' ', r == '.', r == '-', r == '_':
			b.WriteRune('-')
		}
	}
	return strings.Trim(b.String(), "-")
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
