package store

import (
	"context"
	"testing"
)

// Channel ids were reused once the newest channel was deleted (no sequence,
// unlike monitors and rules), so rules that still named a deleted channel
// silently notified whichever channel was created next with that id, say an
// email to someone else instead of the pager that was removed.
func TestDeletedChannelIDNotReused(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	tn, _ := st.CreateTenant(ctx, "A", "a")
	ch := func(name string) int64 {
		c := Channel{TenantID: tn.ID, Name: name, Kind: "webhook", Enabled: true}
		if err := st.CreateChannel(ctx, &c); err != nil {
			t.Fatal(err)
		}
		return c.ID
	}
	keep, pager := ch("keep"), ch("pager")
	r := Rule{TenantID: tn.ID, Name: "r", Metric: "down", Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{keep, pager}, Enabled: true}
	if err := st.CreateRule(ctx, &r); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteChannel(ctx, tn.ID, pager); err != nil {
		t.Fatal(err)
	}
	if next := ch("ceo email"); next == pager {
		t.Fatalf("deleted channel id %d given to a new channel", pager)
	}
	// The rule still names the deleted channel, which must stay unknown.
	if _, err := st.GetChannel(ctx, tn.ID, pager); err == nil {
		t.Fatal("the rule's deleted channel resolves to another channel")
	}
}

// A database from before the channel sequence: a rule names a channel id
// above every channel that still exists. The sequence starts above it.
func TestChannelSequenceStartsAboveReferencedIDs(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	tn, _ := st.CreateTenant(ctx, "A", "a")
	r := Rule{TenantID: tn.ID, Name: "r", Metric: "down", Op: ">=", Threshold: 1, Window: 1, ForCount: 1, Severity: "critical", ChannelIDs: []int64{7}, Enabled: true}
	if err := st.CreateRule(ctx, &r); err != nil {
		t.Fatal(err)
	}
	c := Channel{TenantID: tn.ID, Name: "new", Kind: "webhook", Enabled: true}
	if err := st.CreateChannel(ctx, &c); err != nil {
		t.Fatal(err)
	}
	if c.ID <= 7 {
		t.Fatalf("new channel got id %d, which a rule still names", c.ID)
	}
}
