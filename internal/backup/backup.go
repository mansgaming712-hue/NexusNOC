// Package backup creates and restores AES-256-GCM encrypted SQLite snapshot
// archives without encrypting the live SQLite database file.
package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/secret"
	"github.com/mansgaming712-hue/noctower/internal/version"
	_ "modernc.org/sqlite" // registers the "sqlite" driver
)

const (
	// ArchiveAAD binds encrypted backup archives to the backup context.
	ArchiveAAD = "noctower-backup-v1"
	// MaxExtractBytes bounds a single restored database file (4 GiB).
	MaxExtractBytes = 4 << 30
	dbEntryName     = "noctower.db"
	manifestName    = "manifest.json"
)

// Manifest records non-secret metadata inside an encrypted backup archive.
type Manifest struct {
	Format        string `json:"format"`
	Version       string `json:"version"`
	SchemaVersion int    `json:"schema_version"`
	CreatedAt     string `json:"created_at"`
	DBSize        int64  `json:"db_size_bytes"`
}

// Create snapshots db via VACUUM INTO, packages the snapshot and manifest as a
// tar.gz (never including secret.key), encrypts it with box (AES-256-GCM), and
// writes it atomically to outPath with mode 0600.
func Create(ctx context.Context, db *sql.DB, box *secret.Box, outPath string) (Manifest, error) {
	if db == nil || box == nil {
		return Manifest{}, errors.New("database and secret box are required")
	}
	tmpDir, err := os.MkdirTemp("", "noctower-backup-*")
	if err != nil {
		return Manifest{}, err
	}
	defer os.RemoveAll(tmpDir)

	snapPath := filepath.Join(tmpDir, dbEntryName)
	escaped := strings.ReplaceAll(snapPath, "'", "''")
	if _, err := db.ExecContext(ctx, fmt.Sprintf("VACUUM INTO '%s'", escaped)); err != nil {
		return Manifest{}, fmt.Errorf("snapshot database: %w", err)
	}
	dbBytes, err := os.ReadFile(snapPath)
	if err != nil {
		return Manifest{}, err
	}
	var schemaVer int
	_ = db.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM schema_migrations`).Scan(&schemaVer)

	m := Manifest{
		Format:        ArchiveAAD,
		Version:       version.Version,
		SchemaVersion: schemaVer,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		DBSize:        int64(len(dbBytes)),
	}
	mBytes, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return Manifest{}, err
	}

	var gzBuf bytes.Buffer
	gz := gzip.NewWriter(&gzBuf)
	tw := tar.NewWriter(gz)
	for _, item := range []struct {
		name string
		data []byte
	}{
		{manifestName, mBytes},
		{dbEntryName, dbBytes},
	} {
		hdr := &tar.Header{
			Name:    item.name,
			Mode:    0o600,
			Size:    int64(len(item.data)),
			ModTime: time.Unix(0, 0).UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return Manifest{}, err
		}
		if _, err := tw.Write(item.data); err != nil {
			return Manifest{}, err
		}
	}
	if err := tw.Close(); err != nil {
		return Manifest{}, err
	}
	if err := gz.Close(); err != nil {
		return Manifest{}, err
	}

	sealed, err := box.SealBytes(gzBuf.Bytes(), ArchiveAAD)
	if err != nil {
		return Manifest{}, err
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o700); err != nil {
		return Manifest{}, err
	}
	tmpOut := outPath + ".tmp"
	if err := os.WriteFile(tmpOut, sealed, 0o600); err != nil {
		return Manifest{}, err
	}
	if err := os.Rename(tmpOut, outPath); err != nil {
		_ = os.Remove(tmpOut)
		return Manifest{}, err
	}
	return m, nil
}

// Restore decrypts inPath using box, validates the archive entries and SQLite
// integrity, and installs noctower.db into dataDir. It refuses to overwrite an
// existing database unless force is true.
func Restore(ctx context.Context, box *secret.Box, inPath, dataDir string, force bool) (Manifest, error) {
	if box == nil {
		return Manifest{}, errors.New("secret box is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return Manifest{}, err
	}
	destDB := filepath.Join(dataDir, dbEntryName)
	if !force {
		if _, err := os.Stat(destDB); err == nil {
			return Manifest{}, fmt.Errorf("destination %s already exists (use -force to overwrite)", destDB)
		}
	}

	sealed, err := os.ReadFile(inPath)
	if err != nil {
		return Manifest{}, err
	}
	gzBytes, err := box.OpenBytes(sealed, ArchiveAAD)
	if err != nil {
		return Manifest{}, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(gzBytes))
	if err != nil {
		return Manifest{}, fmt.Errorf("corrupt backup compression: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	var manifest Manifest
	var hasManifest, hasDB bool
	var dbData []byte
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, fmt.Errorf("corrupt backup archive: %w", err)
		}
		// Refuse path traversal, directories, symlinks, hardlinks, and unknown files.
		clean := filepath.ToSlash(filepath.Clean(hdr.Name))
		if hdr.Typeflag != tar.TypeReg || strings.Contains(clean, "..") || strings.Contains(clean, "/") {
			return Manifest{}, fmt.Errorf("refusing unsafe archive entry %q", hdr.Name)
		}
		if hdr.Size < 0 || hdr.Size > MaxExtractBytes {
			return Manifest{}, fmt.Errorf("archive entry %q exceeds size limit", hdr.Name)
		}
		data, err := io.ReadAll(io.LimitReader(tr, MaxExtractBytes+1))
		if err != nil {
			return Manifest{}, err
		}
		if int64(len(data)) > MaxExtractBytes {
			return Manifest{}, fmt.Errorf("archive entry %q exceeds size limit", hdr.Name)
		}
		switch clean {
		case manifestName:
			if err := json.Unmarshal(data, &manifest); err != nil {
				return Manifest{}, fmt.Errorf("invalid manifest: %w", err)
			}
			hasManifest = true
		case dbEntryName:
			dbData = data
			hasDB = true
		default:
			return Manifest{}, fmt.Errorf("unexpected archive entry %q", hdr.Name)
		}
	}
	if !hasManifest || !hasDB {
		return Manifest{}, errors.New("backup archive is missing required files")
	}

	tmpDB := filepath.Join(dataDir, ".restore-"+fmt.Sprintf("%d", time.Now().UnixNano())+".db")
	defer os.Remove(tmpDB)
	if err := os.WriteFile(tmpDB, dbData, 0o600); err != nil {
		return Manifest{}, err
	}
	// Verify SQLite integrity before replacing the target database.
	chkDB, err := sql.Open("sqlite", "file:"+tmpDB+"?_pragma=query_only(1)")
	if err != nil {
		return Manifest{}, err
	}
	var integrity string
	qerr := chkDB.QueryRowContext(ctx, "PRAGMA integrity_check").Scan(&integrity)
	_ = chkDB.Close()
	if qerr != nil || integrity != "ok" {
		return Manifest{}, fmt.Errorf("restored database integrity check failed: %s %v", integrity, qerr)
	}

	if force {
		_ = os.Remove(destDB + "-wal")
		_ = os.Remove(destDB + "-shm")
		_ = os.Remove(destDB)
	}
	if err := os.Rename(tmpDB, destDB); err != nil {
		return Manifest{}, err
	}
	return manifest, nil
}
