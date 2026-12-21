package sso_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/mansgaming712-hue/nexusnoc/internal/sso"
	"github.com/mansgaming712-hue/nexusnoc/internal/sso/ssotest"
)

type memReplay struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (m *memReplay) Consume(id string, exp time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.seen == nil {
		m.seen = map[string]time.Time{}
	}
	if _, ok := m.seen[id]; ok {
		return sso.ErrReplayed
	}
	m.seen[id] = exp
	return nil
}

type samlFixture struct {
	idp   *ssotest.IdP
	p     *sso.SAMLProvider
	reqID string
}

const idpEntity = "https://idp.example.test/metadata"

var (
	spOnce          sync.Once
	spKey, spCert   string
	errSPGeneration error
)

// spKeys generates the service provider's key pair once; RSA-3072 is slow.
func spKeys(t *testing.T) (string, string) {
	t.Helper()
	spOnce.Do(func() { spKey, spCert, errSPGeneration = sso.GenerateSPKeyPair("test-sp") })
	if errSPGeneration != nil {
		t.Fatal(errSPGeneration)
	}
	return spKey, spCert
}

func newSAML(t *testing.T, st sso.SAMLSettings) *samlFixture {
	t.Helper()
	idp, err := ssotest.NewIdP(idpEntity)
	if err != nil {
		t.Fatal(err)
	}
	key, cert := spKeys(t)
	st.IdPEntityID, st.IdPSSOURL, st.IdPCertsPEM = idp.EntityID, idp.SSOURL, idp.Keys.CertPEM
	p, err := sso.NewSAMLProvider(st, key, cert, "https://noc.example.test/", 7, &memReplay{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	u, reqID, err := p.AuthnRequest()
	if err != nil {
		t.Fatal(err)
	}
	if u.Host != "idp.example.test" || u.Query().Get("SAMLRequest") == "" || reqID == "" {
		t.Fatalf("authn request %s id %q", u, reqID)
	}
	return &samlFixture{idp: idp, p: p, reqID: reqID}
}

func (f *samlFixture) good() ssotest.Assertion {
	return ssotest.Assertion{
		ACS: f.p.ACSURL(), Audience: f.p.EntityID(), InResponseTo: f.reqID, NameID: "Alice@Example.com",
		Attributes:    map[string][]string{"groups": {"NOC Admins", "Everyone"}, "displayName": {"Alice A"}},
		SignAssertion: true,
	}
}

func (f *samlFixture) resp(t *testing.T, a ssotest.Assertion) string {
	t.Helper()
	r, err := f.idp.Response(a)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func reason(err error) string {
	var se *sso.SAMLError
	if errors.As(err, &se) {
		return se.Reason
	}
	return "not a SAMLError: " + err.Error()
}

func TestSAMLPathsAndMetadata(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	if f.p.EntityID() != "https://noc.example.test/api/v1/sso/saml/7/metadata" || f.p.ACSURL() != "https://noc.example.test/api/v1/sso/saml/7/acs" {
		t.Fatalf("paths %s %s", f.p.EntityID(), f.p.ACSURL())
	}
	md, err := f.p.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`entityID="https://noc.example.test/api/v1/sso/saml/7/metadata"`, `Location="https://noc.example.test/api/v1/sso/saml/7/acs"`, "HTTP-POST", "X509Certificate"} {
		if !bytes.Contains(md, []byte(want)) {
			t.Errorf("metadata lacks %s", want)
		}
	}
	if bytes.Contains(md, []byte("PRIVATE KEY")) {
		t.Fatal("metadata leaks the private key")
	}
	key, cert := spKeys(t)
	alone, err := sso.ServiceProviderMetadata(key, cert, "https://noc.example.test/", 7)
	if err != nil {
		t.Fatal(err)
	}
	noValid := regexp.MustCompile(`validUntil="[^"]*"`)
	if !bytes.Equal(noValid.ReplaceAll(alone, nil), noValid.ReplaceAll(md, nil)) {
		t.Fatalf("metadata differs without IdP settings:\n%s\n%s", alone, md)
	}
	if _, err := sso.ServiceProviderMetadata("", cert, "https://noc.example.test/", 7); err == nil {
		t.Fatal("metadata without a key")
	}
}

func TestSAMLAuthnRequestIsUniqueAndRedirect(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	u, id2, err := f.p.AuthnRequest()
	if err != nil {
		t.Fatal(err)
	}
	if id2 == f.reqID {
		t.Fatal("request IDs repeat")
	}
	if u.Scheme != "https" || u.Path != "/sso" {
		t.Fatalf("redirect %s", u)
	}
	if _, err := url.ParseQuery(u.RawQuery); err != nil {
		t.Fatal(err)
	}
}

func TestSAMLSignedAssertionAccepted(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	id, err := f.p.ParseResponse(f.resp(t, f.good()), f.reqID)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "alice@example.com" || id.Subject != "Alice@Example.com" || id.Name != "Alice A" {
		t.Fatalf("identity %+v", id)
	}
	if len(id.Groups) != 2 || id.Groups[0] != "NOC Admins" {
		t.Fatalf("groups %v", id.Groups)
	}
}

func TestSAMLSignedResponseAccepted(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	a := f.good()
	a.SignAssertion, a.SignResponse = false, true
	if _, err := f.p.ParseResponse(f.resp(t, a), f.reqID); err != nil {
		t.Fatal(err)
	}
	a.SignAssertion = true
	a.ID = ""
	if _, err := f.p.ParseResponse(f.resp(t, a), f.reqID); err != nil {
		t.Fatalf("both signed: %v", err)
	}
}

func TestSAMLConfiguredAttributes(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{EmailAttr: "workEmail", NameAttr: "fullName", GroupsAttr: "teams"})
	a := f.good()
	a.NameID = "opaque-id-123"
	a.Attributes = map[string][]string{"workEmail": {"Bob@Corp.example"}, "fullName": {"Bob B"}, "teams": {"noc", "noc", ""}, "groups": {"ignored"}}
	id, err := f.p.ParseResponse(f.resp(t, a), f.reqID)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "bob@corp.example" || id.Name != "Bob B" || len(id.Groups) != 1 || id.Groups[0] != "noc" || id.Subject != "opaque-id-123" {
		t.Fatalf("identity %+v", id)
	}
	// With an email attribute configured, a missing attribute does not fall back to the NameID.
	a.ID = ""
	a.NameID = "carol@corp.example"
	a.Attributes = nil
	u, req, _ := f.p.AuthnRequest()
	_ = u
	a.InResponseTo = req
	id, err = f.p.ParseResponse(f.resp(t, a), req)
	if err != nil {
		t.Fatal(err)
	}
	if id.Email != "" {
		t.Fatalf("email fell back to NameID: %q", id.Email)
	}
}

func TestSAMLRejections(t *testing.T) {
	other, err := ssotest.NewKeyPair("attacker")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	cases := []struct {
		name   string
		mod    func(f *samlFixture, a *ssotest.Assertion)
		reqID  func(f *samlFixture) string
		reason string
	}{
		{"unsigned", func(_ *samlFixture, a *ssotest.Assertion) { a.SignAssertion, a.SignResponse = false, false }, nil, "unsigned"},
		{"signed by another key", func(_ *samlFixture, a *ssotest.Assertion) { a.SignWith = other }, nil, "bad_signature"},
		{"wrong audience", func(_ *samlFixture, a *ssotest.Assertion) { a.Audience = "https://other-sp.example.test/metadata" }, nil, "wrong_audience"},
		{"wrong destination", func(_ *samlFixture, a *ssotest.Assertion) {
			a.ACS = "https://noc.example.test/api/v1/sso/saml/8/acs"
		}, nil, "wrong_destination"},
		{"expired", func(_ *samlFixture, a *ssotest.Assertion) {
			a.IssueInstant, a.NotBefore, a.NotOnOrAfter = now.Add(-2*time.Hour), now.Add(-2*time.Hour), now.Add(-time.Hour)
		}, nil, "expired"},
		{"not yet valid", func(_ *samlFixture, a *ssotest.Assertion) {
			a.NotBefore, a.NotOnOrAfter = now.Add(time.Hour), now.Add(2*time.Hour)
		}, nil, "not_yet_valid"},
		{"wrong issuer", func(_ *samlFixture, a *ssotest.Assertion) { a.Issuer = "https://evil.example.test/" }, nil, "wrong_issuer"},
		{"InResponseTo mismatch", func(_ *samlFixture, a *ssotest.Assertion) { a.InResponseTo = "id-somebody-elses-request" }, nil, "wrong_request"},
		{"no pending request", nil, func(*samlFixture) string { return "" }, "no_request"},
		{"answer to another browser's request", nil, func(f *samlFixture) string {
			_, other, _ := f.p.AuthnRequest()
			return other
		}, "wrong_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newSAML(t, sso.SAMLSettings{})
			a := f.good()
			if c.mod != nil {
				c.mod(f, &a)
			}
			req := f.reqID
			if c.reqID != nil {
				req = c.reqID(f)
			}
			id, err := f.p.ParseResponse(f.resp(t, a), req)
			if err == nil {
				t.Fatalf("accepted: %+v", id)
			}
			if got := reason(err); got != c.reason {
				t.Fatalf("reason %q, want %q (%v)", got, c.reason, errors.Unwrap(err))
			}
		})
	}
}

func TestSAMLReplayRejected(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	r := f.resp(t, f.good())
	if _, err := f.p.ParseResponse(r, f.reqID); err != nil {
		t.Fatal(err)
	}
	_, err := f.p.ParseResponse(r, f.reqID)
	if err == nil || reason(err) != "replayed" || !errors.Is(err, sso.ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
}

func TestSAMLMalformedInput(t *testing.T) {
	f := newSAML(t, sso.SAMLSettings{})
	for name, v := range map[string]string{
		"empty":      "",
		"not base64": "%%%",
		"not xml":    base64.StdEncoding.EncodeToString([]byte("hello")),
		"oversized":  strings.Repeat("A", sso.MaxSAMLResponse+4),
		"doctype": base64.StdEncoding.EncodeToString([]byte(`<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]>` +
			`<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol">&a;</samlp:Response>`)),
	} {
		if _, err := f.p.ParseResponse(v, f.reqID); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// tamper parses a signed response, lets fn change it and re-encodes it.
func tamper(t *testing.T, f *samlFixture, a ssotest.Assertion, fn func(doc *etree.Document)) string {
	t.Helper()
	raw, err := f.idp.ResponseXML(a)
	if err != nil {
		t.Fatal(err)
	}
	doc := etree.NewDocument()
	if err := doc.ReadFromBytes(raw); err != nil {
		t.Fatal(err)
	}
	fn(doc)
	out, err := doc.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(out)
}

func setNameID(el *etree.Element, v string) {
	for _, n := range el.FindElements(".//NameID") {
		n.SetText(v)
	}
}

func TestSAMLTamperedAndWrapping(t *testing.T) {
	cases := map[string]func(doc *etree.Document){
		// Changing a signed value breaks the digest.
		"tampered NameID": func(doc *etree.Document) {
			setNameID(doc.FindElement("//Assertion"), "mallory@example.com")
		},
		"tampered group": func(doc *etree.Document) {
			for _, v := range doc.FindElements("//AttributeValue") {
				if v.Text() == "Everyone" {
					v.SetText("Super Admins")
				}
			}
		},
		// XSW: an unsigned forged assertion first, the genuine signed one after it.
		"wrapping: forged assertion before signed one": func(doc *etree.Document) {
			resp := doc.Root()
			orig := doc.FindElement("//Assertion")
			evil := orig.Copy()
			evil.RemoveChild(evil.FindElement("Signature"))
			evil.CreateAttr("ID", "id-evil")
			setNameID(evil, "mallory@example.com")
			resp.InsertChildAt(orig.Index(), evil)
		},
		// XSW: the forged assertion keeps the genuine ID and signature, and
		// the genuine assertion hides inside the signature's ds:Object.
		"wrapping: genuine assertion hidden in signature object": func(doc *etree.Document) {
			resp := doc.Root()
			orig := doc.FindElement("//Assertion")
			evil := orig.Copy()
			setNameID(evil, "mallory@example.com")
			sig := evil.FindElement("Signature")
			obj := sig.CreateElement("ds:Object")
			obj.AddChild(orig.Copy())
			resp.RemoveChild(orig)
			resp.AddChild(evil)
		},
		// XSW: the genuine assertion is moved into Extensions and a forged one takes its place.
		"wrapping: genuine assertion moved to extensions": func(doc *etree.Document) {
			resp := doc.Root()
			orig := doc.FindElement("//Assertion")
			ext := etree.NewElement("samlp:Extensions")
			ext.AddChild(orig.Copy())
			evil := orig.Copy()
			evil.RemoveChild(evil.FindElement("Signature"))
			setNameID(evil, "mallory@example.com")
			resp.RemoveChild(orig)
			resp.InsertChildAt(1, ext)
			resp.AddChild(evil)
		},
		// Comment injection in the NameID (CVE-2017-11427 class): must not truncate to the attacker's value.
		"comment in NameID": func(doc *etree.Document) {
			n := doc.FindElement("//Assertion/Subject/NameID")
			v := n.Text()
			n.SetText("")
			n.CreateText("mallory@example.com")
			n.CreateComment("x")
			n.CreateText(".evil" + v)
		},
	}
	for name, fn := range cases {
		t.Run(name, func(t *testing.T) {
			f := newSAML(t, sso.SAMLSettings{})
			id, err := f.p.ParseResponse(tamper(t, f, f.good(), fn), f.reqID)
			if err == nil {
				t.Fatalf("accepted %+v", id)
			}
		})
	}
	// The same tampering on a response whose outer Response is signed.
	t.Run("signed response, assertion swapped", func(t *testing.T) {
		f := newSAML(t, sso.SAMLSettings{})
		a := f.good()
		a.SignAssertion, a.SignResponse = false, true
		id, err := f.p.ParseResponse(tamper(t, f, a, func(doc *etree.Document) {
			setNameID(doc.FindElement("//Assertion"), "mallory@example.com")
		}), f.reqID)
		if err == nil {
			t.Fatalf("accepted %+v", id)
		}
	})
}

func TestParseIdPMetadata(t *testing.T) {
	idp, err := ssotest.NewIdP(idpEntity)
	if err != nil {
		t.Fatal(err)
	}
	md, err := sso.ParseIdPMetadata([]byte(idp.Metadata()))
	if err != nil {
		t.Fatal(err)
	}
	if md.EntityID != idpEntity || md.SSOURL != idp.SSOURL || md.CertsPEM != idp.Keys.CertPEM {
		t.Fatalf("metadata %+v", md)
	}
	wrapped := `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` +
		strings.TrimPrefix(idp.Metadata(), `<?xml version="1.0"?>`) + `</md:EntitiesDescriptor>`
	if md, err := sso.ParseIdPMetadata([]byte(wrapped)); err != nil || md.EntityID != idpEntity {
		t.Fatalf("entities descriptor: %v %+v", err, md)
	}
	for name, doc := range map[string]string{
		"empty":       "",
		"not xml":     "nope",
		"doctype":     `<!DOCTYPE x [<!ENTITY e SYSTEM "file:///etc/passwd">]>` + idp.Metadata(),
		"no redirect": strings.Replace(idp.Metadata(), "HTTP-Redirect", "HTTP-Artifact", 1),
		"no cert":     strings.Replace(idp.Metadata(), `use="signing"`, `use="encryption"`, 1),
		"two idps": `<md:EntitiesDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata">` +
			strings.Repeat(strings.TrimPrefix(idp.Metadata(), `<?xml version="1.0"?>`), 2) + `</md:EntitiesDescriptor>`,
	} {
		if _, err := sso.ParseIdPMetadata([]byte(doc)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNewSAMLProviderValidation(t *testing.T) {
	idp, _ := ssotest.NewIdP(idpEntity)
	key, cert := spKeys(t)
	good := sso.SAMLSettings{IdPEntityID: idpEntity, IdPSSOURL: idp.SSOURL, IdPCertsPEM: idp.Keys.CertPEM}
	for name, mod := range map[string]func(s *sso.SAMLSettings){
		"http sign-on URL":   func(s *sso.SAMLSettings) { s.IdPSSOURL = "http://idp.example.test/sso" },
		"relative URL":       func(s *sso.SAMLSettings) { s.IdPSSOURL = "/sso" },
		"credentials in URL": func(s *sso.SAMLSettings) { s.IdPSSOURL = "https://u:p@idp.example.test/sso" },
		"no entity ID":       func(s *sso.SAMLSettings) { s.IdPEntityID = " " },
		"no certificate":     func(s *sso.SAMLSettings) { s.IdPCertsPEM = "" },
		"garbage cert": func(s *sso.SAMLSettings) {
			s.IdPCertsPEM = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
		},
		"key instead of cert": func(s *sso.SAMLSettings) {
			s.IdPCertsPEM = key
		},
	} {
		s := good
		mod(&s)
		if _, err := sso.NewSAMLProvider(s, key, cert, "https://noc.example.test", 1, &memReplay{}, nil); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := sso.NewSAMLProvider(good, key, cert, "https://noc.example.test", 1, nil, nil); err == nil {
		t.Error("no replay cache accepted")
	}
	if _, err := sso.NewSAMLProvider(good, "", cert, "https://noc.example.test", 1, &memReplay{}, nil); err == nil {
		t.Error("no SP key accepted")
	}
	if _, err := sso.NewSAMLProvider(good, key, cert, "https://noc.example.test", 1, &memReplay{}, nil); err != nil {
		t.Fatal(err)
	}
}

// The metadata document describes what the service provider can do: identity providers that read an encryption key from
// it (AD FS, Shibboleth) encrypt their assertions, which NexusNOC doesn't support, and those that keep an uploaded copy
// (SimpleSAMLphp, Shibboleth) stop trusting it at validUntil.
func TestSAMLMetadataOffersNoEncryptionAndNeverExpires(t *testing.T) {
	key, cert := spKeys(t)
	md, err := sso.ServiceProviderMetadata(key, cert, "https://noc.example.com", 7)
	if err != nil {
		t.Fatal(err)
	}
	f := newSAML(t, sso.SAMLSettings{})
	md2, err := f.p.Metadata()
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range []string{string(md), string(md2)} {
		if strings.Contains(doc, `use="encryption"`) || strings.Contains(doc, "EncryptionMethod") {
			t.Errorf("metadata offers an encryption key:\n%s", doc)
		}
		if strings.Contains(doc, "validUntil") {
			t.Errorf("metadata expires:\n%s", doc)
		}
		if !strings.Contains(doc, `use="signing"`) {
			t.Errorf("metadata lacks the signing key:\n%s", doc)
		}
	}
}
