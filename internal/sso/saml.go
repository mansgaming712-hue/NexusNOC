package sso

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// SAMLSettings is a tenant's identity-provider configuration.
type SAMLSettings struct {
	IdPEntityID string
	IdPSSOURL   string // HTTP-Redirect single sign-on endpoint
	IdPCertsPEM string // the IdP's signing certificates, PEM
	EmailAttr   string // attribute holding the email; empty tries common names, then the NameID
	NameAttr    string
	GroupsAttr  string
}

// ErrReplayed is what a ReplayCache returns for an assertion it has already recorded.
var ErrReplayed = saml.ErrAssertionReplayed

// MaxSAMLResponse caps the size of a base64 SAMLResponse form value.
const MaxSAMLResponse = 256 << 10

// Attribute names IdPs commonly use, tried in order when none is configured.
var (
	emailAttrs = []string{"email", "mail", "emailaddress", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress",
		"urn:oid:0.9.2342.19200300.100.1.3", "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"}
	nameAttrs = []string{"name", "displayname", "displayName", "http://schemas.microsoft.com/identity/claims/displayname",
		"http://schemas.xmlsoap.org/ws/2005/05/identity/claims/name", "urn:oid:2.16.840.1.113730.3.1.241", "cn"}
	groupAttrs = []string{"groups", "group", "memberOf", "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups",
		"http://schemas.microsoft.com/ws/2008/06/identity/claims/role", "urn:oid:1.3.6.1.4.1.5923.1.5.1.1"}
)

// SAMLProvider is the service provider for one tenant.
type SAMLProvider struct {
	sp       *saml.ServiceProvider
	settings SAMLSettings
}

// SAMLPaths returns the service-provider URLs for a tenant under the public base URL.
func SAMLPaths(base string, tenantID int64) (entityID, acs string) {
	p := strings.TrimRight(base, "/") + "/api/v1/sso/saml/" + strconv.FormatInt(tenantID, 10)
	return p + "/metadata", p + "/acs"
}

// ReplayCache records accepted assertion IDs (see saml.AssertionReplayCache).
type ReplayCache interface {
	Consume(assertionID string, expiresAt time.Time) error
}

// NewSAMLProvider builds the service provider. keyPEM and certPEM are the
// service provider's own signing key and certificate; base is the public URL
// of this NocTower server. clock may be nil for the real clock.
func NewSAMLProvider(st SAMLSettings, keyPEM, certPEM, base string, tenantID int64, replay ReplayCache, clock *dsig.Clock) (*SAMLProvider, error) {
	if replay == nil {
		return nil, errors.New("a replay cache is required")
	}
	idpCerts, err := ParseCertificates(st.IdPCertsPEM)
	if err != nil {
		return nil, fmt.Errorf("IdP certificate: %w", err)
	}
	if err := CheckIdPURL(st.IdPSSOURL); err != nil {
		return nil, fmt.Errorf("IdP sign-on URL: %w", err)
	}
	if strings.TrimSpace(st.IdPEntityID) == "" {
		return nil, errors.New("IdP entity ID is required")
	}
	key, cert, err := parseKeyPair(keyPEM, certPEM)
	if err != nil {
		return nil, err
	}
	entityID, acs := SAMLPaths(base, tenantID)
	acsURL, err := url.Parse(acs)
	if err != nil {
		return nil, err
	}
	metaURL, err := url.Parse(entityID)
	if err != nil {
		return nil, err
	}
	var kds []saml.KeyDescriptor
	for _, c := range idpCerts {
		kds = append(kds, saml.KeyDescriptor{Use: "signing", KeyInfo: saml.KeyInfo{X509Data: saml.X509Data{
			X509Certificates: []saml.X509Certificate{{Data: base64.StdEncoding.EncodeToString(c.Raw)}}}}})
	}
	idp := &saml.EntityDescriptor{
		EntityID: st.IdPEntityID,
		IDPSSODescriptors: []saml.IDPSSODescriptor{{
			SSODescriptor: saml.SSODescriptor{RoleDescriptor: saml.RoleDescriptor{
				ProtocolSupportEnumeration: "urn:oasis:names:tc:SAML:2.0:protocol",
				KeyDescriptors:             kds,
			}},
			SingleSignOnServices: []saml.Endpoint{{Binding: saml.HTTPRedirectBinding, Location: st.IdPSSOURL}},
		}},
	}
	sp := &saml.ServiceProvider{
		EntityID:                         entityID,
		Key:                              key,
		Certificate:                      cert,
		MetadataURL:                      *metaURL,
		AcsURL:                           *acsURL,
		IDPMetadata:                      idp,
		AuthnNameIDFormat:                saml.UnspecifiedNameIDFormat,
		SignatureMethod:                  dsig.RSASHA256SignatureMethod,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding},
		AllowIDPInitiated:                false,
		RejectUnknownConditions:          true,
		RejectSHA1Signatures:             true,
		RequireSignedResponseForCBC:      true,
		LimitRelayStateLength:            true,
		ReplayCache:                      replay,
		Clock:                            clock,
	}
	return &SAMLProvider{sp: sp, settings: st}, nil
}

// ServiceProviderMetadata returns the metadata document for a tenant's
// service provider. It needs only the service provider's own key pair, so an
// administrator can register NocTower with the IdP before entering the IdP's
// details.
func ServiceProviderMetadata(keyPEM, certPEM, base string, tenantID int64) ([]byte, error) {
	key, cert, err := parseKeyPair(keyPEM, certPEM)
	if err != nil {
		return nil, err
	}
	entityID, acs := SAMLPaths(base, tenantID)
	acsURL, err := url.Parse(acs)
	if err != nil {
		return nil, err
	}
	metaURL, err := url.Parse(entityID)
	if err != nil {
		return nil, err
	}
	sp := &saml.ServiceProvider{EntityID: entityID, Key: key, Certificate: cert, MetadataURL: *metaURL, AcsURL: *acsURL,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, SignatureMethod: dsig.RSASHA256SignatureMethod,
		AssertionConsumerServiceBindings: []string{saml.HTTPPostBinding}}
	return marshalMetadata(sp)
}

func marshalMetadata(sp *saml.ServiceProvider) ([]byte, error) {
	// The key pair lives as long as the configuration, so the document has no expiry: an identity provider that keeps
	// an uploaded copy would refuse sign-ins once validUntil (two days by default) had passed.
	sp.MetadataOmitValidUntil = true
	md := sp.Metadata()
	// The library offers an RSA signing key for encryption too. Identity providers that find one (AD FS, Shibboleth)
	// encrypt their assertions, which NocTower doesn't support, so only the signing key is published.
	for i := range md.SPSSODescriptors {
		d := &md.SPSSODescriptors[i]
		d.KeyDescriptors = slices.DeleteFunc(d.KeyDescriptors, func(k saml.KeyDescriptor) bool { return k.Use == "encryption" })
	}
	b, err := xml.MarshalIndent(md, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

// EntityID is the service provider's entity ID (also its metadata URL).
func (p *SAMLProvider) EntityID() string { return p.sp.EntityID }

// ACSURL is the assertion consumer service URL.
func (p *SAMLProvider) ACSURL() string { return p.sp.AcsURL.String() }

// Metadata returns the service provider's metadata document.
func (p *SAMLProvider) Metadata() ([]byte, error) { return marshalMetadata(p.sp) }

// AuthnRequest returns the IdP URL to send the browser to and the ID of the
// request, which the response must answer (InResponseTo).
func (p *SAMLProvider) AuthnRequest() (*url.URL, string, error) {
	req, err := p.sp.MakeAuthenticationRequest(p.sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		return nil, "", err
	}
	u, err := req.Redirect("", p.sp)
	if err != nil {
		return nil, "", err
	}
	return u, req.ID, nil
}

// SAMLError explains why a response was refused. Reason is a short code safe
// to show and log; Err holds the detail for the server log.
type SAMLError struct {
	Reason string
	Err    error
}

func (e *SAMLError) Error() string { return "saml: " + e.Reason }
func (e *SAMLError) Unwrap() error { return e.Err }

func samlReason(err error) string {
	switch {
	case errors.Is(err, saml.ErrAssertionReplayed):
		return "replayed"
	case errors.Is(err, saml.ErrExpired):
		return "expired"
	case errors.Is(err, saml.ErrNotYetValid):
		return "not_yet_valid"
	case errors.Is(err, saml.ErrAudienceMismatch):
		return "wrong_audience"
	case errors.Is(err, saml.ErrDestinationMismatch):
		return "wrong_destination"
	case errors.Is(err, saml.ErrRequestIDMismatch):
		return "wrong_request"
	case errors.Is(err, saml.ErrIssuerMismatch):
		return "wrong_issuer"
	case errors.Is(err, saml.ErrInvalidSignature):
		return "bad_signature"
	case errors.Is(err, saml.ErrMalformedMessage):
		return "malformed"
	case errors.Is(err, saml.ErrMissingElement):
		return "incomplete"
	}
	var bs saml.ErrBadStatus
	if errors.As(err, &bs) {
		return "idp_refused"
	}
	// The library reports a response with no signature at all with an
	// unexported error; neither the Response nor the Assertion was signed.
	for e := err; e != nil; e = errors.Unwrap(e) {
		if strings.Contains(e.Error(), "signature element not present") {
			return "unsigned"
		}
	}
	return "invalid"
}

// ParseResponse verifies a base64 SAMLResponse posted to the assertion
// consumer service. requestID is the ID of the AuthnRequest this browser
// started; any other InResponseTo is refused. The signature, issuer,
// audience, destination, recipient, validity window and replay cache are all
// checked by the SAML library before an identity is returned.
func (p *SAMLProvider) ParseResponse(samlResponse, requestID string) (*Identity, error) {
	if requestID == "" {
		return nil, &SAMLError{Reason: "no_request", Err: errors.New("no pending sign-in for this browser")}
	}
	if samlResponse == "" || len(samlResponse) > MaxSAMLResponse {
		return nil, &SAMLError{Reason: "malformed", Err: errors.New("missing or oversized SAMLResponse")}
	}
	raw, err := base64.StdEncoding.DecodeString(strings.Map(func(r rune) rune {
		if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, samlResponse))
	if err != nil {
		return nil, &SAMLError{Reason: "malformed", Err: err}
	}
	a, err := p.sp.ParseXMLResponse(raw, []string{requestID}, p.sp.AcsURL)
	if err != nil {
		return nil, &SAMLError{Reason: samlReason(err), Err: err}
	}
	return p.identity(a)
}

func (p *SAMLProvider) identity(a *saml.Assertion) (*Identity, error) {
	if a.Subject == nil || a.Subject.NameID == nil || strings.TrimSpace(a.Subject.NameID.Value) == "" {
		return nil, &SAMLError{Reason: "incomplete", Err: errors.New("assertion has no NameID")}
	}
	attrs := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			for _, v := range at.Values {
				val := strings.TrimSpace(v.Value)
				if val == "" {
					continue
				}
				for _, k := range []string{at.Name, at.FriendlyName} {
					if k != "" {
						attrs[strings.ToLower(k)] = append(attrs[strings.ToLower(k)], val)
					}
				}
			}
		}
	}
	first := func(configured string, defaults []string) string {
		names := defaults
		if configured != "" {
			names = []string{configured}
		}
		for _, n := range names {
			if v := attrs[strings.ToLower(n)]; len(v) > 0 {
				return v[0]
			}
		}
		return ""
	}
	id := &Identity{Subject: strings.TrimSpace(a.Subject.NameID.Value)}
	id.Email = first(p.settings.EmailAttr, emailAttrs)
	if id.Email == "" && p.settings.EmailAttr == "" && strings.Contains(id.Subject, "@") {
		id.Email = id.Subject
	}
	id.Email = strings.ToLower(strings.TrimSpace(id.Email))
	id.Name = first(p.settings.NameAttr, nameAttrs)
	names := groupAttrs
	if p.settings.GroupsAttr != "" {
		names = []string{p.settings.GroupsAttr}
	}
	seen := map[string]bool{}
	for _, n := range names {
		for _, g := range attrs[strings.ToLower(n)] {
			if len(id.Groups) >= MaxGroups {
				break
			}
			if !seen[g] && len(g) <= MaxGroupLen {
				seen[g] = true
				id.Groups = append(id.Groups, g)
			}
		}
	}
	return id, nil
}

// IdPMetadata is what NocTower needs from an identity provider's metadata.
type IdPMetadata struct {
	EntityID string
	SSOURL   string
	CertsPEM string
}

// ParseIdPMetadata reads an IdP's metadata document (an EntityDescriptor, or
// an EntitiesDescriptor holding exactly one IdP) and returns its entity ID,
// HTTP-Redirect sign-on URL and signing certificates.
func ParseIdPMetadata(doc []byte) (*IdPMetadata, error) {
	if len(doc) == 0 || len(doc) > 1<<20 {
		return nil, errors.New("metadata is empty or larger than 1 MiB")
	}
	if bytes.Contains(doc, []byte("<!DOCTYPE")) || bytes.Contains(doc, []byte("<!ENTITY")) {
		return nil, errors.New("metadata must not contain a DOCTYPE")
	}
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(doc, &ed); err != nil || len(ed.IDPSSODescriptors) == 0 {
		var all saml.EntitiesDescriptor
		if err2 := xml.Unmarshal(doc, &all); err2 != nil {
			return nil, errors.New("not SAML metadata: " + firstErr(err, err2).Error())
		}
		var found []saml.EntityDescriptor
		for _, e := range all.EntityDescriptors {
			if len(e.IDPSSODescriptors) > 0 {
				found = append(found, e)
			}
		}
		if len(found) != 1 {
			return nil, fmt.Errorf("metadata must describe exactly one identity provider, found %d", len(found))
		}
		ed = found[0]
	}
	out := &IdPMetadata{EntityID: strings.TrimSpace(ed.EntityID)}
	var pems []string
	for _, d := range ed.IDPSSODescriptors {
		for _, s := range d.SingleSignOnServices {
			if s.Binding == saml.HTTPRedirectBinding && out.SSOURL == "" {
				out.SSOURL = strings.TrimSpace(s.Location)
			}
		}
		for _, k := range d.KeyDescriptors {
			if k.Use != "" && k.Use != "signing" {
				continue
			}
			for _, c := range k.KeyInfo.X509Data.X509Certificates {
				der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(c.Data), ""))
				if err != nil {
					return nil, errors.New("metadata holds a malformed certificate")
				}
				if _, err := x509.ParseCertificate(der); err != nil {
					return nil, errors.New("metadata holds a malformed certificate")
				}
				pems = append(pems, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})))
			}
		}
	}
	out.CertsPEM = strings.Join(pems, "")
	if out.EntityID == "" || out.SSOURL == "" || out.CertsPEM == "" {
		return nil, errors.New("metadata needs an entity ID, an HTTP-Redirect SingleSignOnService and a signing certificate")
	}
	return out, nil
}

func firstErr(errs ...error) error {
	for _, e := range errs {
		if e != nil {
			return e
		}
	}
	return errors.New("no identity provider descriptor")
}

// MaxCerts caps how many certificates a configuration may hold.
const MaxCerts = 8

// ParseCertificates reads one or more PEM certificates.
func ParseCertificates(p string) ([]*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(p))
	var out []*x509.Certificate
	for len(rest) > 0 {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return nil, errors.New("expected PEM certificates")
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, errors.New("malformed certificate")
		}
		out = append(out, c)
		rest = bytes.TrimSpace(rest)
		if len(out) > MaxCerts {
			return nil, fmt.Errorf("at most %d certificates", MaxCerts)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("at least one certificate is required")
	}
	return out, nil
}

// CheckIdPURL requires an absolute https URL with no credentials or fragment.
func CheckIdPURL(s string) error {
	u, err := url.Parse(strings.TrimSpace(s))
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" || len(s) > 2048 {
		return errors.New("must be an absolute URL")
	}
	if u.Scheme != "https" {
		return errors.New("must use https")
	}
	return nil
}

// GenerateSPKeyPair creates the service provider's RSA signing key and a
// self-signed certificate valid for ten years, both PEM encoded.
func GenerateSPKeyPair(commonName string) (keyPEM, certPEM string, err error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return "", "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return "", "", err
	}
	if len(commonName) > 64 {
		commonName = commonName[:64]
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName, Organization: []string{"NocTower"}},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "", "", err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func parseKeyPair(keyPEM, certPEM string) (*rsa.PrivateKey, *x509.Certificate, error) {
	kb, _ := pem.Decode([]byte(keyPEM))
	if kb == nil {
		return nil, nil, errors.New("service provider key is missing")
	}
	k, err := x509.ParsePKCS8PrivateKey(kb.Bytes)
	if err != nil {
		return nil, nil, errors.New("service provider key is malformed")
	}
	key, ok := k.(*rsa.PrivateKey)
	if !ok {
		return nil, nil, errors.New("service provider key must be RSA")
	}
	certs, err := ParseCertificates(certPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("service provider certificate: %w", err)
	}
	return key, certs[0], nil
}
