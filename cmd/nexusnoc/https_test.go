package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestHybridServerProcess(t *testing.T) {
	if os.Getenv("NX_TEST_HYBRID_SERVER") != "1" {
		t.Skip("subprocess helper")
	}
	if err := serve(); err != nil {
		t.Fatal(err)
	}
}
func TestHybridLoginSurvivesRestart(t *testing.T) {
	tmp := t.TempDir()
	key, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, key, priv)
	if err != nil {
		t.Fatal(err)
	}
	private, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemCert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath := filepath.Join(tmp, "cert.pem")
	keyPath := filepath.Join(tmp, "key.pem")
	if err = os.WriteFile(certPath, pemCert, 0600); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), 0600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	base := "https://" + addr
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("NEXUSNOC_DATA_DIR", filepath.Join(tmp, "data"))
	t.Setenv("NEXUSNOC_PUBLIC_URL", base)
	t.Setenv("NEXUSNOC_ADDR", addr)
	t.Setenv("NEXUSNOC_TLS_MODE", "hybrid-required")
	t.Setenv("NEXUSNOC_TLS_CERT_FILE", certPath)
	t.Setenv("NEXUSNOC_TLS_KEY_FILE", keyPath)
	t.Setenv("NEXUSNOC_TLS_CA_FILE", certPath)
	t.Setenv("NEXUSNOC_DEMO", "false")
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(pemCert)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS13}, DisableKeepAlives: true}
	jar, _ := cookiejar.New(nil)
	cl := &http.Client{Transport: tr, Timeout: 3 * time.Second, Jar: jar}
	for run := 0; run < 2; run++ {
		func() {
			cmd := exec.Command(exe, "-test.run=^TestHybridServerProcess$")
			cmd.Env = append(os.Environ(), "NX_TEST_HYBRID_SERVER=1")
			var logs bytes.Buffer
			cmd.Stdout = &logs
			cmd.Stderr = &logs
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if runtime.GOOS == "windows" {
					_ = cmd.Process.Kill()
				} else {
					_ = cmd.Process.Signal(os.Interrupt)
				}
				_ = cmd.Wait()
			}()
			deadline := time.Now().Add(12 * time.Second)
			for {
				if err = healthcheck("/readyz"); err == nil {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal(err)
				}
				time.Sleep(80 * time.Millisecond)
			}
			if run == 0 {
				pw := fmt.Sprintf("local-fixture-%x", der[len(der)-16:])
				body := fmt.Sprintf(`{"organization":"Lab","name":"Owner","email":"lab@example.test","password":%q}`, pw)
				resp, err := cl.Post(base+"/api/v1/setup", "application/json", bytes.NewBufferString(body))
				if err != nil {
					t.Fatal(err)
				}
				io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				if resp.StatusCode != 201 || len(resp.Cookies()) == 0 || !resp.Cookies()[0].Secure {
					t.Fatal("secure session setup failed", resp.StatusCode)
				}
			}
			resp, err := cl.Get(base + "/api/v1/auth/me")
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != 200 || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.X25519MLKEM768 {
				t.Fatal("authenticated hybrid handshake failed", run, resp.Status)
			}
			t.Logf("start %d: /auth/me HTTP %d, TLS 1.3, group %s", run+1, resp.StatusCode, resp.TLS.CurveID)
			classical := tr.TLSClientConfig.Clone()
			classical.CurvePreferences = []tls.CurveID{tls.X25519}
			if c, err := tls.Dial("tcp", addr, classical); err == nil {
				c.Close()
				t.Fatal("classical-only handshake accepted")
			}
			untrusted := tr.TLSClientConfig.Clone()
			untrusted.RootCAs = x509.NewCertPool()
			if c, err := tls.Dial("tcp", addr, untrusted); err == nil {
				c.Close()
				t.Fatal("untrusted certificate accepted")
			}
		}()
	}
}
