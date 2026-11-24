package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func mkCA(t *testing.T, cn string, parent *x509.Certificate, parentKey *rsa.PrivateKey) (*x509.Certificate, *rsa.PrivateKey) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	signer, sk := tmpl, key
	if parent != nil {
		signer, sk = parent, parentKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signer, &key.PublicKey, sk)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key
}

func writeCA(t *testing.T, dir, name string, c *x509.Certificate, k *rsa.PrivateKey) (crt, key string) {
	t.Helper()
	crt, key = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600)
	kb, _ := x509.MarshalPKCS8PrivateKey(k)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kb}), 0o600)
	return
}

func TestLoadCAForEnrollment(t *testing.T) {
	dir := t.TempDir()
	root, rootKey := mkCA(t, "root", nil, nil)
	inter, interKey := mkCA(t, "inter", root, rootKey)
	other, otherKey := mkCA(t, "other", nil, nil)
	rootCrt, rootKeyF := writeCA(t, dir, "ca", root, rootKey)
	interCrt, interKeyF := writeCA(t, dir, "interm", inter, interKey)
	otherCrt, _ := writeCA(t, dir, "other", other, otherKey)

	// Eski kurulum: ara CA yok, kök imzalar.
	r, iss, _, err := loadCAForEnrollment(rootCrt, "", rootKeyF)
	if err != nil || !r.Equal(root) || !iss.Equal(root) {
		t.Fatalf("eski kurulum: %v", err)
	}
	// Yeni kurulum: ara CA imzalar, kök yalnızca güven çapası.
	r, iss, _, err = loadCAForEnrollment(rootCrt, interCrt, interKeyF)
	if err != nil || !r.Equal(root) || !iss.Equal(inter) {
		t.Fatalf("ara CA kurulumu: %v", err)
	}
	// Ara CA sertifikası + KÖK anahtar (yanlış yapılandırma) reddedilmeli.
	if _, _, _, err = loadCAForEnrollment(rootCrt, interCrt, rootKeyF); err == nil {
		t.Error("ara CA ile eşleşmeyen anahtar kabul edildi")
	}
	// Kökten imzalanmamış ara CA reddedilmeli.
	if _, _, _, err = loadCAForEnrollment(rootCrt, otherCrt, interKeyF); err == nil {
		t.Error("kökten imzalanmamış ara CA kabul edildi")
	}
}
