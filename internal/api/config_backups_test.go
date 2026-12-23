package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/mansgaming712-hue/noctower/internal/cfgbackup"
	"github.com/mansgaming712-hue/noctower/internal/policy"
	"github.com/mansgaming712-hue/noctower/internal/store"
)

func TestConfigBackupsAPI(t *testing.T) {
	e := newEnv(t)
	pol, err := policy.New(policy.Config{Allow: []string{"192.0.2.0/24"}})
	if err != nil {
		t.Fatal(err)
	}
	e.api.PolicyFor = func(int64) *policy.Policy { return pol }
	e.api.SNMP.Policy = func(int64) *policy.Policy { return pol }
	owner := e.setup()

	code, dev, _ := owner.do("POST", "/api/v1/snmp/devices", map[string]any{
		"name": "Core Switch", "address": "192.0.2.10",
		"credential": map[string]string{"version": "2c", "community": "public-ro"},
	})
	must(t, code, 201, dev)
	devID := int64(dev["id"].(float64))

	code, vUser, _ := owner.do("POST", "/api/v1/users", map[string]string{
		"email": "viewer-cb@example.com", "name": "Viewer", "role": store.RoleViewer, "password": testPassword,
	})
	must(t, code, 201, vUser)
	viewer := e.client()
	if code, _, _ := viewer.do("POST", "/api/v1/auth/login", map[string]string{"email": "viewer-cb@example.com", "password": testPassword}); code != 200 {
		t.Fatalf("viewer login: %d", code)
	}

	// Viewer cannot enroll config backup target.
	if code, _, _ := viewer.do("POST", "/api/v1/config-backups", map[string]any{
		"device_id": devID, "credential": map[string]any{"username": "ro", "password": "pw"},
	}); code != 403 {
		t.Fatalf("viewer create: got %d, want 403", code)
	}

	// Enroll target with write-only SSH password.
	sshPass := "super-secret-ssh-pass"
	code, tgt, _ := owner.do("POST", "/api/v1/config-backups", map[string]any{
		"device_id": devID, "ssh_port": 22, "command": "show running-config", "interval_hours": 24,
		"credential": map[string]any{"username": "backup-ro", "password": sshPass},
	})
	must(t, code, 201, tgt)
	tgtID := idStr(int64(tgt["id"].(float64)))

	// Verify credential is sealed at rest and never returned in JSON.
	var credEnc string
	if err := e.st.DB.QueryRow(`SELECT cred_enc FROM device_backup_targets WHERE id=?`, tgtID).Scan(&credEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(credEnc, "v1:") || strings.Contains(credEnc, sshPass) {
		t.Fatalf("cred_enc not sealed: %q", credEnc)
	}
	raw, _ := json.Marshal(tgt)
	if strings.Contains(string(raw), sshPass) {
		t.Fatalf("API leaked SSH password: %s", raw)
	}

	// Stub SSH pull to simulate two config versions and diff them via API.
	configs := []string{
		"hostname core-sw\ninterface Gi0/1\n description old\n",
		"hostname core-sw\ninterface Gi0/1\n description new\n",
	}
	idx := 0
	e.api.ConfigBackups.PullFn = func(_ context.Context, _ *policy.Policy, _ string, _ uint16, _ cfgbackup.Credential, _ string, _ int) (string, string, error) {
		s := configs[idx]
		idx++
		return s, "SHA256:testfp", nil
	}

	code, s1, _ := owner.do("POST", "/api/v1/config-backups/"+tgtID+"/pull", map[string]any{})
	must(t, code, 200, s1)
	code, s2, _ := owner.do("POST", "/api/v1/config-backups/"+tgtID+"/pull", map[string]any{})
	must(t, code, 200, s2)
	if s2["changed"] != true {
		t.Fatalf("expected second pull to mark changed=true: %v", s2)
	}
	v1 := idStr(int64(s1["id"].(float64)))
	v2 := idStr(int64(s2["id"].(float64)))

	// Stored config must be encrypted at rest.
	var cfgEnc string
	if err := e.st.DB.QueryRow(`SELECT config_enc FROM device_config_snapshots WHERE id=?`, v1).Scan(&cfgEnc); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(cfgEnc, "v1:") || strings.Contains(cfgEnc, "hostname core-sw") {
		t.Fatalf("config_enc not sealed: %q", cfgEnc)
	}

	// Read version + diff work cleanly.
	code, gotV1, _ := viewer.do("GET", "/api/v1/config-backups/"+tgtID+"/versions/"+v1, nil)
	must(t, code, 200, gotV1)
	if !strings.Contains(gotV1["content"].(string), "description old") {
		t.Fatalf("unexpected version content: %v", gotV1)
	}
	code, diff, _ := viewer.do("GET", "/api/v1/config-backups/"+tgtID+"/diff?from="+v1+"&to="+v2, nil)
	must(t, code, 200, diff)
	if diff["changed"] != true || !strings.Contains(diff["unified"].(string), "+ description new") {
		t.Fatalf("unexpected diff: %v", diff)
	}
}
