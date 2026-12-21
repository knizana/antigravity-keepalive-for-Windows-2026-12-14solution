package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

const (
	certCommonNameCA   = "Antigravity Keepalive Local CA"
	certValidityYears  = 10
	certRenewThreshold = 30 * 24 * time.Hour
)

type CertPaths struct {
	Dir      string
	CACert   string
	LeafCert string
	LeafKey  string
}

func certPathsForDir(certDir string) CertPaths {
	return CertPaths{
		Dir:      certDir,
		CACert:   filepath.Join(certDir, "ca.pem"),
		LeafCert: filepath.Join(certDir, "leaf.pem"),
		LeafKey:  filepath.Join(certDir, "leaf.key"),
	}
}

// EnsureCertificates validates existing certificates for all whitelisted hosts and
// generates a fresh local CA + leaf pair in pure Go if missing, invalid, or expiring soon.
// The CA private key is kept only in memory during signing and never written to disk.
// Returns regenerated=true when new certificates were written.
func EnsureCertificates(paths CertPaths, hosts []string) (regenerated bool, err error) {
	if _, err := ValidateCertificates(paths, hosts); err == nil {
		return false, nil
	}
	if err := os.MkdirAll(paths.Dir, 0o750); err != nil {
		return false, fmt.Errorf("create certs dir: %w", err)
	}
	if err := generateCertificates(paths, hosts); err != nil {
		return false, err
	}
	if _, err := ValidateCertificates(paths, hosts); err != nil {
		return false, fmt.Errorf("verify newly generated certs: %w", err)
	}
	return true, nil
}

// ValidateCertificates checks that ca.pem, leaf.pem, and leaf.key match, verify cleanly
// for every whitelisted host, and have sufficient remaining lifetime.
func ValidateCertificates(paths CertPaths, hosts []string) (time.Time, error) {
	caPEM, err := os.ReadFile(paths.CACert)
	if err != nil {
		return time.Time{}, fmt.Errorf("read ca.pem: %w", err)
	}
	pair, err := tls.LoadX509KeyPair(paths.LeafCert, paths.LeafKey)
	if err != nil {
		return time.Time{}, fmt.Errorf("load leaf keypair: %w", err)
	}
	if len(pair.Certificate) == 0 {
		return time.Time{}, errors.New("empty leaf certificate chain")
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil {
		return time.Time{}, fmt.Errorf("parse leaf cert: %w", err)
	}
	return verifyLeafAgainstCA(caPEM, leaf, hosts)
}

// ValidatePublicCertificates verifies ca.pem and leaf.pem without reading leaf.key,
// allowing non-privileged status checks when leaf.key is restricted to service accounts.
func ValidatePublicCertificates(paths CertPaths, hosts []string) (time.Time, error) {
	caPEM, err := os.ReadFile(paths.CACert)
	if err != nil {
		return time.Time{}, fmt.Errorf("read ca.pem: %w", err)
	}
	leafPEM, err := os.ReadFile(paths.LeafCert)
	if err != nil {
		return time.Time{}, fmt.Errorf("read leaf.pem: %w", err)
	}
	block, _ := pem.Decode(leafPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return time.Time{}, errors.New("parse leaf.pem failed")
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse leaf cert: %w", err)
	}
	return verifyLeafAgainstCA(caPEM, leaf, hosts)
}

func verifyLeafAgainstCA(caPEM []byte, leaf *x509.Certificate, hosts []string) (time.Time, error) {
	now := time.Now()
	if now.Before(leaf.NotBefore) {
		return time.Time{}, errors.New("leaf cert not yet valid")
	}
	if leaf.NotAfter.Sub(now) < certRenewThreshold {
		return time.Time{}, fmt.Errorf("leaf cert expires soon (%s)", leaf.NotAfter.Format(time.RFC3339))
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return time.Time{}, errors.New("parse ca.pem failed")
	}
	for _, host := range hosts {
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:     host,
			Roots:       roots,
			CurrentTime: now,
			KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return time.Time{}, fmt.Errorf("verify leaf for %s: %w", host, err)
		}
	}
	return leaf.NotAfter, nil
}

func generateCertificates(paths CertPaths, hosts []string) error {
	if len(hosts) == 0 {
		return errors.New("no hosts specified for leaf certificate")
	}
	now := time.Now()
	notBefore := now.Add(-1 * time.Hour)
	notAfter := now.AddDate(certValidityYears, 0, 0)

	caKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}
	caSerial, err := randomSerial()
	if err != nil {
		return err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: caSerial,
		Subject: pkix.Name{
			CommonName: certCommonNameCA,
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create CA cert: %w", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("parse CA cert: %w", err)
	}

	leafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return fmt.Errorf("generate leaf key: %w", err)
	}
	leafSerial, err := randomSerial()
	if err != nil {
		return err
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: leafSerial,
		Subject: pkix.Name{
			CommonName: hosts[0],
		},
		NotBefore:             notBefore,
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              append([]string(nil), hosts...),
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		return fmt.Errorf("create leaf cert: %w", err)
	}

	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		return fmt.Errorf("marshal leaf key: %w", err)
	}
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})

	if err := writeFileAtomic(paths.CACert, caPEM, 0o644); err != nil {
		return fmt.Errorf("write ca.pem: %w", err)
	}
	if err := writeFileAtomic(paths.LeafCert, leafPEM, 0o644); err != nil {
		return fmt.Errorf("write leaf.pem: %w", err)
	}
	if err := writeFileAtomic(paths.LeafKey, leafKeyPEM, 0o600); err != nil {
		return fmt.Errorf("write leaf.key: %w", err)
	}
	return nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial: %w", err)
	}
	if serial.Sign() == 0 {
		serial.SetInt64(1)
	}
	return serial, nil
}

func writeFileAtomic(dst string, data []byte, perm os.FileMode) error {
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	// On Windows os.Rename fails if destination exists with read-only attributes; remove first.
	_ = os.Remove(dst)
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
