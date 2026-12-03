package snmp

import (
	"context"
	"errors"
	"github.com/mansgaming712-hue/nexusnoc/internal/policy"
	"github.com/mansgaming712-hue/nexusnoc/internal/secret"
	"github.com/mansgaming712-hue/nexusnoc/internal/store"
	"math"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStalePollCannotWriteOrAlert(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "snmp.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	tenant, err := st.CreateTenant(ctx, "Lab", "lab")
	if err != nil {
		t.Fatal(err)
	}
	other, err := st.CreateTenant(ctx, "Other", "other")
	if err != nil {
		t.Fatal(err)
	}
	p, _ := policy.New(policy.Config{Allow: []string{"192.0.2.1/32"}})
	box, _ := secret.New(strings.Repeat("k", 40))
	callbacks := 0
	s := Service{DB: st.DB, Box: box, Policy: func(int64) *policy.Policy { return p }, Observe: func(context.Context, int64, Device, string, Snapshot) { callbacks++ }}
	c := Config{Name: "fixture", Address: "192.0.2.1", Port: 161}
	cred := Credential{Version: "2c", Community: "input-only-fixture"}
	id, err := s.Enroll(ctx, tenant.ID, c, cred)
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := box.Open(j.sealed, aad(other.ID, id, c)); err == nil {
		t.Fatal("ciphertext opened for another tenant")
	}
	if _, err := box.Open(j.sealed, aad(tenant.ID, id+1, c)); err == nil {
		t.Fatal("ciphertext opened for another device")
	}
	if err := s.Rotate(ctx, tenant.ID, id, cred); err != nil {
		t.Fatal(err)
	}
	snap := Snapshot{Interfaces: []Interface{{Index: 4, At: time.Now().UnixMilli(), In: &Counter{math.MaxUint64, 64}}}}
	if err := s.save(ctx, j, snap, "available"); err != nil || callbacks != 0 {
		t.Fatal("stale poll wrote or alerted", err)
	}
	j, err = s.claim(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.save(ctx, j, snap, "available"); err != nil || callbacks != 1 {
		t.Fatal("valid poll failed", err)
	}
	history, err := s.History(ctx, tenant.ID, id, 4, 10, math.MaxInt64)
	if err != nil || len(history) != 1 || history[0].In.Value != math.MaxUint64 {
		t.Fatal("exact Counter64 lost", err)
	}
	// Replaying the same completed lease cannot append another sample or notify.
	if err := s.save(ctx, j, snap, "available"); err != nil || callbacks != 1 {
		t.Fatal("completed lease replayed")
	}
	end := time.Now().UTC().Truncate(time.Hour).Add(time.Hour).UnixMilli()
	hours, err := s.Hours(ctx, tenant.ID, id, 4, end)
	if err != nil || len(hours) != 1 || hours[0].Samples != 1 || hours[0].InCount != 0 || hours[0].InAvg != nil {
		t.Fatal("missing rates became measured", hours, err)
	}
	// Exercise a measured zero and two independent directions in the same hour.
	h := hours[0].Bucket
	for _, v := range []float64{0, 12} {
		if _, err := st.DB.Exec(addHourly, tenant.ID, id, 4, h, "", "", v, nil); err != nil {
			t.Fatal(err)
		}
	}
	hours, err = s.Hours(ctx, tenant.ID, id, 4, end)
	if err != nil || len(hours) != 1 || hours[0].Samples != 3 || hours[0].InCount != 2 || hours[0].OutCount != 0 || hours[0].InAvg == nil || *hours[0].InAvg != 6 || *hours[0].InPeak != 12 || hours[0].OutAvg != nil {
		t.Fatal("wrong hourly result", hours, err)
	}
	if _, err := s.Hours(ctx, other.ID, id, 4, end); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("hourly history crossed tenants")
	}
	if _, err := s.History(ctx, other.ID, id, 4, 1, math.MaxInt64); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("history crossed tenants")
	}
	if err := s.Delete(ctx, tenant.ID, id); err != nil {
		t.Fatal(err)
	}
	var rows int
	if err := st.DB.QueryRow("SELECT count(*) FROM snmp_interface_samples").Scan(&rows); err != nil || rows != 0 {
		t.Fatal("orphan samples")
	}
	if err := s.save(ctx, j, snap, "available"); err != nil || callbacks != 1 {
		t.Fatal("deleted enrollment reappeared", err)
	}
}
