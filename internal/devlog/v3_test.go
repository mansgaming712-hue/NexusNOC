package devlog

import (
	"context"
	"net/netip"
	"strings"
	"testing"

	"github.com/gosnmp/gosnmp"

	"github.com/mansgaming712-hue/noctower/internal/snmp"
)

func buildV3Trap(t *testing.T, cred snmp.Credential, flags gosnmp.SnmpV3MsgFlags, trapOID string, extra ...gosnmp.SnmpPDU) []byte {
	t.Helper()
	vars := append([]gosnmp.SnmpPDU{
		{Name: ".1.3.6.1.2.1.1.3.0", Type: gosnmp.TimeTicks, Value: uint32(1234)},
		{Name: snmpTrapOID, Type: gosnmp.ObjectIdentifier, Value: trapOID},
	}, extra...)
	sp := &gosnmp.UsmSecurityParameters{
		AuthoritativeEngineID:    "80001f8880123456",
		AuthoritativeEngineBoots: 1,
		AuthoritativeEngineTime:  100,
		UserName:                 cred.User,
		AuthenticationProtocol:   gosnmp.SHA256,
		AuthenticationPassphrase: cred.Auth,
		PrivacyProtocol:          gosnmp.AES,
		PrivacyPassphrase:        cred.Privacy,
	}
	if err := sp.InitSecurityKeys(); err != nil {
		t.Fatalf("InitSecurityKeys: %v", err)
	}
	pkt := &gosnmp.SnmpPacket{
		Version:            gosnmp.Version3,
		MsgID:              42,
		MsgMaxSize:         65507,
		MsgFlags:           flags,
		SecurityModel:      gosnmp.UserSecurityModel,
		ContextEngineID:    "80001f8880123456",
		ContextName:        "",
		PDUType:            gosnmp.SNMPv2Trap,
		RequestID:          7,
		Variables:          vars,
		SecurityParameters: sp,
	}
	if err := sp.InitPacket(pkt); err != nil {
		t.Fatalf("InitPacket: %v", err)
	}
	b, err := pkt.MarshalMsg()
	if err != nil {
		t.Fatalf("MarshalMsg v3 trap: %v", err)
	}
	return b
}

func TestParseTrapV3AuthPriv(t *testing.T) {
	cred := snmp.Credential{
		Version: "3",
		User:    "noc-trap-user",
		Auth:    "auth-passphrase-1234",
		Privacy: "priv-passphrase-5678",
	}
	pkt := buildV3Trap(t, cred, gosnmp.AuthPriv, ".1.3.6.1.6.3.1.1.5.3",
		gosnmp.SnmpPDU{Name: ".1.3.6.1.2.1.2.2.1.1.1", Type: gosnmp.Integer, Value: 1},
	)
	tr, err := ParseTrapV3(pkt, cred)
	if err != nil {
		t.Fatalf("ParseTrapV3 valid: %v", err)
	}
	if !strings.HasPrefix(tr.Message, "linkDown") || tr.Severity != 3 {
		t.Fatalf("unexpected trap: %+v", tr)
	}
	if len(tr.Varbinds) != 3 {
		t.Fatalf("expected 3 varbinds, got %d", len(tr.Varbinds))
	}

	// Wrong auth passphrase must fail.
	badAuth := cred
	badAuth.Auth = "wrong-auth-passphrase"
	if _, err := ParseTrapV3(pkt, badAuth); err == nil {
		t.Fatal("expected wrong auth passphrase to fail")
	}

	// Wrong privacy passphrase must fail.
	badPriv := cred
	badPriv.Privacy = "wrong-priv-passphrase"
	if _, err := ParseTrapV3(pkt, badPriv); err == nil {
		t.Fatal("expected wrong privacy passphrase to fail")
	}

	// Downgraded authNoPriv packet must fail.
	downgraded := buildV3Trap(t, cred, gosnmp.AuthNoPriv, ".1.3.6.1.6.3.1.1.5.3")
	if _, err := ParseTrapV3(downgraded, cred); err == nil {
		t.Fatal("expected authNoPriv trap to be refused")
	}
}

func TestReceiverAcceptsEnrolledV3Trap(t *testing.T) {
	f := setup(t)
	cred := snmp.Credential{
		Version: "3",
		User:    "trap-v3",
		Auth:    "auth-secret-pass-1",
		Privacy: "priv-secret-pass-2",
	}
	f.sources[1].Version = "3"
	f.sources[1].Community = ""
	f.sources[1].V3 = &cred

	r := f.receiver()
	r.Reload(context.Background())

	pkt := buildV3Trap(t, cred, gosnmp.AuthPriv, ".1.3.6.1.6.3.1.1.5.3")
	if !r.Handle(KindTrap, netip.MustParseAddr("10.0.0.2"), pkt) {
		t.Fatalf("enrolled v3 trap rejected (bad=%d, unsupported=%d)", r.M.BadCommunity.Load(), r.M.Unsupported.Load())
	}

	// Wrong credentials must be rejected and counted.
	wrongCred := cred
	wrongCred.Auth = "completely-wrong-auth"
	badPkt := buildV3Trap(t, wrongCred, gosnmp.AuthPriv, ".1.3.6.1.6.3.1.1.5.3")
	if r.Handle(KindTrap, netip.MustParseAddr("10.0.0.2"), badPkt) {
		t.Fatal("v3 trap with wrong auth accepted")
	}
	if r.M.BadCommunity.Load() != 1 {
		t.Fatalf("expected BadCommunity=1, got %d", r.M.BadCommunity.Load())
	}

	// Unenrolled IP must be dropped.
	if r.Handle(KindTrap, netip.MustParseAddr("10.0.0.99"), pkt) {
		t.Fatal("v3 trap from unenrolled IP accepted")
	}
}
