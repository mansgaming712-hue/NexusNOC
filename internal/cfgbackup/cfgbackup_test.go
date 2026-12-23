package cfgbackup

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func startFakeSSHServer(t *testing.T, wantUser, wantPass string, pubKey ssh.PublicKey, configOut *sync.Map) (port uint16, hostFP string, clientKeyPEM string) {
	t.Helper()
	hk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hk)
	if err != nil {
		t.Fatal(err)
	}
	hostFP = ssh.FingerprintSHA256(signer.PublicKey())

	ck, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalECPrivateKey(ck)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
	ckPub, err := ssh.NewPublicKey(&ck.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if pubKey == nil {
		pubKey = ckPub
	}

	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(pass) == wantPass {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if c.User() == wantUser && string(key.Marshal()) == string(pubKey.Marshal()) {
				return nil, nil
			}
			return nil, fmt.Errorf("denied")
		},
	}
	cfg.AddHostKey(signer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(nc net.Conn) {
				defer nc.Close()
				_, chans, reqs, err := ssh.NewServerConn(nc, cfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					if nc.ChannelType() != "session" {
						_ = nc.Reject(ssh.UnknownChannelType, "only session")
						continue
					}
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer ch.Close()
						for req := range chReqs {
							if req.Type == "exec" {
								_ = req.Reply(true, nil)
								v, _ := configOut.Load("cfg")
								_, _ = io.WriteString(ch, v.(string))
								var exit [4]byte
								binary.BigEndian.PutUint32(exit[:], 0)
								_, _ = ch.SendRequest("exit-status", false, exit[:])
								return
							}
							_ = req.Reply(false, nil)
						}
					}()
				}
			}(conn)
		}
	}()
	return uint16(ln.Addr().(*net.TCPAddr).Port), hostFP, clientKeyPEM
}

func TestPullDiffEncryptionAndChangeAlert(t *testing.T) {
	var cfgOut sync.Map
	cfgOut.Store("cfg", "hostname core-r1\ninterface Gi0/1\n description uplink\n")
	port, hostFP, keyPEM := startFakeSSHServer(t, "backup-ro", "ssh-pass-secret-123", nil, &cfgOut)

	// SSRF: default policy refuses loopback SSH.
	defaultPol, err := policy.New(policy.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Pull(context.Background(), defaultPol, "127.0.0.1", port, Credential{Username: "backup-ro", Password: "ssh-pass-secret-123"}, DefaultCommand, 0); err == nil {
		t.Fatal("default policy should refuse loopback SSH")
	}

	// Host-key mismatch refused.
	allowPol, err := policy.New(policy.Config{AllowLoopback: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Pull(context.Background(), allowPol, "127.0.0.1", port, Credential{Username: "backup-ro", Password: "ssh-pass-secret-123", HostKeySHA256: "SHA256:wrongkey"}, DefaultCommand, 0); err == nil {
		t.Fatal("expected host key mismatch error")
	}

	// Key auth works cleanly.
	txt, gotFP, err := Pull(context.Background(), allowPol, "127.0.0.1", port, Credential{Username: "backup-ro", PrivateKeyPEM: keyPEM, HostKeySHA256: hostFP}, DefaultCommand, 0)
	if err != nil || !strings.Contains(txt, "hostname core-r1") || gotFP != hostFP {
		t.Fatalf("key auth pull failed: txt=%q fp=%q err=%v", txt, gotFP, err)
	}

	// Full service flow: encrypted cred_enc and config_enc, TOFU pin, diff, change alert.
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "cb.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ten, err := st.CreateTenant(ctx, "Acme", "acme")
	if err != nil {
		t.Fatal(err)
	}
	res, err := st.DB.ExecContext(ctx, `INSERT INTO snmp_devices(tenant_id, name, address, port, interval_s, timeout_s, retries, walk_mode, version, sealed)
		VALUES (?, 'core-r1', '127.0.0.1', 161, 60, 2, 1, 'bulk', '2c', 'v1:test')`, ten.ID)
	if err != nil {
		t.Fatal(err)
	}
	devID, _ := res.LastInsertId()
	box, err := secret.New(strings.Repeat("k", 40))
	if err != nil {
		t.Fatal(err)
	}
	var changedCount int
	var lastDiff DiffResult
	svc := &Service{
		DB:        st.DB,
		Box:       box,
		PolicyFor: func(int64) *policy.Policy { return allowPol },
		OnChange: func(_ context.Context, _ Target, _ SnapshotMeta, diff DiffResult) {
			changedCount++
			lastDiff = diff
		},
	}
	tgt := &Target{TenantID: ten.ID, DeviceID: devID, SSHPort: port, Command: DefaultCommand, IntervalHours: 24, AlertOnChange: true, Enabled: true}
	if err := svc.CreateTarget(ctx, tgt, Credential{Username: "backup-ro", Password: "ssh-pass-secret-123"}); err != nil {
		t.Fatal(err)
	}
	var rawCredEnc string
	if err := st.DB.QueryRow(`SELECT cred_enc FROM device_backup_targets WHERE id=?`, tgt.ID).Scan(&rawCredEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawCredEnc, "v1:") || strings.Contains(rawCredEnc, "ssh-pass-secret-123") {
		t.Fatalf("cred_enc not AES-256-GCM sealed: %q", rawCredEnc)
	}

	s1, err := svc.PullNow(ctx, ten.ID, tgt.ID)
	if err != nil || s1.Changed {
		t.Fatalf("first pull: snap=%+v err=%v", s1, err)
	}
	// Stored config MUST be encrypted at rest.
	var rawCfgEnc string
	if err := st.DB.QueryRow(`SELECT config_enc FROM device_config_snapshots WHERE id=?`, s1.ID).Scan(&rawCfgEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(rawCfgEnc, "v1:") || strings.Contains(rawCfgEnc, "hostname core-r1") {
		t.Fatalf("config_enc not AES-256-GCM sealed: %q", rawCfgEnc)
	}

	// Host key fingerprint was TOFU-pinned.
	reloaded, err := svc.GetTarget(ctx, ten.ID, tgt.ID)
	if err != nil || reloaded.HostKeyFP != hostFP {
		t.Fatalf("expected host key %q pinned, got %q (%v)", hostFP, reloaded.HostKeyFP, err)
	}

	// Change device config -> second pull records change, triggers alert, and diffs cleanly.
	cfgOut.Store("cfg", "hostname core-r1\ninterface Gi0/1\n description new-uplink\ninterface Gi0/2\n")
	s2, err := svc.PullNow(ctx, ten.ID, tgt.ID)
	if err != nil || !s2.Changed {
		t.Fatalf("second pull: snap=%+v err=%v", s2, err)
	}
	if changedCount != 1 || !lastDiff.Changed || lastDiff.AddedLines != 2 || lastDiff.RemovedLines != 1 {
		t.Fatalf("unexpected change alert: count=%d diff=%+v", changedCount, lastDiff)
	}
	diff, err := svc.DiffSnapshots(ctx, ten.ID, tgt.ID, s1.ID, s2.ID)
	if err != nil || !strings.Contains(diff.Unified, "- description uplink") || !strings.Contains(diff.Unified, "+ description new-uplink") {
		t.Fatalf("unexpected diff: %+v (%v)", diff, err)
	}
}

func TestValidateCommandRejectsShellChars(t *testing.T) {
	for _, bad := range []string{"", "show run; rm -rf /", "show run | grep pass", "show $(id)", "show\nrun"} {
		if err := ValidateCommand(bad); err == nil {
			t.Errorf("command %q should be rejected", bad)
		}
	}
	for _, ok := range []string{"show running-config", "show configuration", "export terse", "display current-configuration"} {
		if err := ValidateCommand(ok); err != nil {
			t.Errorf("command %q rejected: %v", ok, err)
		}
	}
}
