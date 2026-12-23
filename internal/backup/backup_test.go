package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestBackupRestoreEncryptedRoundTrip(t *testing.T) {
	ctx := context.Background()
	tmp := t.TempDir()
	srcDB := filepath.Join(tmp, "noctower.db")
	st, err := store.Open(ctx, srcDB)
	if err != nil {
		t.Fatal(err)
	}
	key := strings.Repeat("k", 40)
	box, err := secret.New(key)
	if err != nil {
		t.Fatal(err)
	}
	// Seed a tenant and a sealed secret value.
	secretPlain := "super-secret-plaintext-marker-9876"
	sealedVal, err := box.Seal(secretPlain, "test:1")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO tenants(name, slug, created_at) VALUES('Backup Org', 'backup-org', 1)`); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}
	if _, err := st.DB.ExecContext(ctx, `INSERT INTO sites(tenant_id, name, created_at) VALUES(1, ?, 1)`, "PlainSiteMarker"); err != nil {
		_ = st.Close()
		t.Fatal(err)
	}

	archivePath := filepath.Join(tmp, "noctower.bak")
	m, err := Create(ctx, st.DB, box, archivePath)
	_ = st.Close()
	if err != nil {
		t.Fatal(err)
	}
	if m.SchemaVersion <= 0 || m.DBSize <= 0 {
		t.Fatalf("unexpected manifest: %+v", m)
	}

	// Verify archive is encrypted: no SQLite header or plaintext markers on disk.
	raw, err := os.ReadFile(archivePath)
	if err != nil {
		t.Fatal(err)
	}
	for _, needle := range []string{"SQLite format 3", "PlainSiteMarker", "Backup Org", secretPlain} {
		if bytes.Contains(raw, []byte(needle)) {
			t.Fatalf("encrypted backup contains plaintext %q", needle)
		}
	}

	// Wrong key must fail.
	wrongBox, _ := secret.New(strings.Repeat("w", 40))
	if _, err := Restore(ctx, wrongBox, archivePath, filepath.Join(tmp, "wrong"), false); err == nil {
		t.Fatal("restore with wrong key succeeded")
	}

	// Tampered byte must fail.
	tampered := append([]byte(nil), raw...)
	tampered[len(tampered)-1] ^= 0x01
	badPath := filepath.Join(tmp, "tampered.bak")
	_ = os.WriteFile(badPath, tampered, 0o600)
	if _, err := Restore(ctx, box, badPath, filepath.Join(tmp, "tampered"), false); err == nil {
		t.Fatal("restore of tampered archive succeeded")
	}

	// Valid restore into clean dir.
	restoreDir := filepath.Join(tmp, "restored")
	rm, err := Restore(ctx, box, archivePath, restoreDir, false)
	if err != nil {
		t.Fatal(err)
	}
	if rm.SchemaVersion != m.SchemaVersion {
		t.Fatalf("manifest schema mismatch: %d != %d", rm.SchemaVersion, m.SchemaVersion)
	}
	// Refuse overwrite without force.
	if _, err := Restore(ctx, box, archivePath, restoreDir, false); err == nil {
		t.Fatal("restore overwrote existing DB without force")
	}

	rst, err := store.Open(ctx, filepath.Join(restoreDir, "noctower.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer rst.Close()
	var name string
	if err := rst.DB.QueryRow(`SELECT name FROM sites WHERE tenant_id=1`).Scan(&name); err != nil || name != "PlainSiteMarker" {
		t.Fatalf("restored site missing: %q %v", name, err)
	}
	if got, err := box.Open(sealedVal, "test:1"); err != nil || got != secretPlain {
		t.Fatalf("sealed secret decrypt failed: %v", err)
	}
}

func TestRestoreRejectsPathTraversal(t *testing.T) {
	box, _ := secret.New(strings.Repeat("t", 40))
	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gz)
	payload := []byte("evil")
	_ = tw.WriteHeader(&tar.Header{Name: "../evil.db", Mode: 0o600, Size: int64(len(payload))})
	_, _ = tw.Write(payload)
	_ = tw.Close()
	_ = gz.Close()

	sealed, err := box.SealBytes(gzBuf.Bytes(), ArchiveAAD)
	if err != nil {
		t.Fatal(err)
	}
	tmp := t.TempDir()
	p := filepath.Join(tmp, "evil.bak")
	_ = os.WriteFile(p, sealed, 0o600)
	if _, err := Restore(context.Background(), box, p, filepath.Join(tmp, "out"), false); err == nil {
		t.Fatal("expected path traversal rejection")
	}
}
