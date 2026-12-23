package api

import (
	"bufio"
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/auth"
)

// An MSP admin's live stream inside a customer must stop soon after the MSP loses that customer, not a minute later.
func TestMSPStreamStopsWhenCustomerLeaves(t *testing.T) {
	f := newMSPFixture(t)
	f.e.api.liveRecheckSwitched = 50 * time.Millisecond
	enableMFA(t, f.m1)
	code, b, _ := f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "GET", f.e.srv.URL+"/api/v1/events", nil)
	resp, err := f.m1.hc.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("stream: %d", resp.StatusCode)
	}
	lines := make(chan string, 64)
	go func() {
		defer close(lines)
		sc := bufio.NewScanner(resp.Body)
		for sc.Scan() {
			lines <- sc.Text()
		}
	}()
	// The customer still streams to its MSP.
	noteIn(t, f, "before-the-move")
	if !waitLine(lines, "before-the-move", 2*time.Second) {
		t.Fatal("stream did not carry the customer's event while the MSP managed it")
	}

	// The super admin moves the customer away from the MSP.
	start := time.Now()
	code, b, _ = f.owner.do("PUT", "/api/v1/tenants/"+f.c1+"/hierarchy", map[string]any{"msp": false, "parent_tenant_id": nil})
	must(t, code, 200, b)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				if d := time.Since(start); d > 2*time.Second {
					t.Fatalf("stream stopped only after %v", d)
				}
				// Closed: nothing the customer does now can reach the former MSP.
				noteIn(t, f, "after-the-move")
				return
			}
			if strings.Contains(l, "after-the-move") {
				t.Fatal("former MSP received a customer event after the move")
			}
		case <-ctx.Done():
			t.Fatal("stream into a former customer kept running")
		}
	}
}

// noteIn opens an incident titled title in customer one and notes it, which publishes a live event.
func noteIn(t *testing.T, f *mspFixture, title string) {
	t.Helper()
	m := monitorIn(t, f.c1admin, title+" monitor")
	res, err := f.e.st.DB.Exec("INSERT INTO incidents(tenant_id,monitor_id,fingerprint,title,severity,status,opened_at) VALUES(?,?,?,?,'critical','open',?)",
		atoi(f.c1), atoi(m), title, title, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	id, _ := res.LastInsertId()
	code, b, _ := f.c1admin.do("POST", "/api/v1/incidents/"+strconv.FormatInt(id, 10)+"/note", map[string]string{"message": "x"})
	must(t, code, 200, b)
}

func waitLine(lines <-chan string, want string, d time.Duration) bool {
	timeout := time.After(d)
	for {
		select {
		case l, ok := <-lines:
			if !ok {
				return false
			}
			if strings.Contains(l, want) {
				return true
			}
		case <-timeout:
			return false
		}
	}
}

// Turning two-factor authentication off ends both the saved switch and the per-request header.
func TestMSPSwitchEndsWhenMFADisabled(t *testing.T) {
	f := newMSPFixture(t)
	code, b, _ := f.m1.do("POST", "/api/v1/auth/mfa/setup", map[string]any{})
	must(t, code, 200, b)
	secret := b["secret"].(string)
	prev, _ := auth.TOTPCode(secret, time.Now().Unix()/30-1)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/mfa/enable", map[string]string{"code": prev})
	must(t, code, 200, b)
	monitorIn(t, f.c1admin, "c1-secret-monitor")

	code, b, _ = f.m1.do("POST", "/api/v1/auth/tenant", map[string]any{"tenant_id": atoi(f.c1)})
	must(t, code, 200, b)
	code, b, _ = f.m1.do("GET", "/api/v1/monitors", nil)
	must(t, code, 200, b)
	if !strings.Contains(names(b), "c1-secret-monitor") {
		t.Fatalf("switch not applied: %v", b)
	}

	now, _ := auth.TOTPCode(secret, time.Now().Unix()/30)
	code, b, _ = f.m1.do("POST", "/api/v1/auth/mfa/disable", map[string]string{"password": testPassword, "code": now})
	if code != 204 {
		t.Fatalf("mfa disable: %d %v", code, b)
	}
	code, b, _ = f.m1.do("GET", "/api/v1/auth/me", nil)
	must(t, code, 200, b)
	if b["switched"] != false || b["tenant"].(map[string]any)["id"] != float64(atoi(f.msp1)) {
		t.Fatalf("switch survived turning MFA off: %v", b)
	}
	code, b, _ = f.m1.do("GET", "/api/v1/monitors", nil)
	must(t, code, 200, b)
	if strings.Contains(names(b), "c1-secret-monitor") {
		t.Fatal("customer data after MFA was turned off")
	}
	if code, b, _ := f.m1.do("GET", "/api/v1/monitors", nil, TenantHeader, f.c1); code != 404 {
		t.Fatalf("header into a customer without MFA: %d %v", code, b)
	}
	if code, b, _ := f.m1.do("GET", "/api/v1/msp/customers", nil); code != 403 {
		t.Fatalf("MSP view without MFA: %d %v", code, b)
	}
}
