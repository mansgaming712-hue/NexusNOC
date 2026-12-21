package ssotest

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	dsig "github.com/russellhaering/goxmldsig"
)

// KeyPair is an RSA key with a self-signed certificate.
type KeyPair struct {
	Key     *rsa.PrivateKey
	Cert    *x509.Certificate
	CertPEM string
	TLS     tls.Certificate
}

// NewKeyPair makes a 2048-bit RSA key and a certificate for the given host
// names and IP addresses, valid from an hour ago for a day. It is its own CA.
func NewKeyPair(cn string, hosts ...string) (*KeyPair, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	for _, h := range hosts {
		if ip := net.ParseIP(h); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, h)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &KeyPair{Key: key, Cert: cert, CertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		TLS: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}}, nil
}

// IdP is a SAML identity provider that signs responses with its own key.
type IdP struct {
	EntityID string
	SSOURL   string
	Keys     *KeyPair
}

// NewIdP creates an identity provider with a fresh signing key.
func NewIdP(entityID string) (*IdP, error) {
	kp, err := NewKeyPair("test-idp")
	if err != nil {
		return nil, err
	}
	return &IdP{EntityID: entityID, SSOURL: "https://idp.example.test/sso", Keys: kp}, nil
}

// Metadata returns the IdP's metadata document.
func (p *IdP) Metadata() string {
	return fmt.Sprintf(`<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="%s">
  <md:IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="signing"><ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#"><ds:X509Data><ds:X509Certificate>%s</ds:X509Certificate></ds:X509Data></ds:KeyInfo></md:KeyDescriptor>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="%s"/>
    <md:SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="%s/post"/>
  </md:IDPSSODescriptor>
</md:EntityDescriptor>`, p.EntityID, base64.StdEncoding.EncodeToString(p.Keys.Cert.Raw), p.SSOURL, p.SSOURL)
}

// Assertion describes the response to build. Zero times default to now.
type Assertion struct {
	ACS          string // Destination and Recipient
	Audience     string // the SP entity ID
	InResponseTo string
	NameID       string
	Attributes   map[string][]string
	Issuer       string // default: the IdP's entity ID
	ID           string // assertion ID; random when empty
	IssueInstant time.Time
	NotBefore    time.Time
	NotOnOrAfter time.Time
	SignAssertion,
	SignResponse bool
	SignWith *KeyPair // default: the IdP's key
}

func randomID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return fmt.Sprintf("id-%x", b)
}

// ResponseXML builds the Response document.
func (p *IdP) ResponseXML(a Assertion) ([]byte, error) {
	now := time.Now().UTC()
	if a.IssueInstant.IsZero() {
		a.IssueInstant = now
	}
	if a.NotBefore.IsZero() {
		a.NotBefore = now.Add(-time.Minute)
	}
	if a.NotOnOrAfter.IsZero() {
		a.NotOnOrAfter = now.Add(5 * time.Minute)
	}
	if a.Issuer == "" {
		a.Issuer = p.EntityID
	}
	if a.ID == "" {
		a.ID = randomID()
	}
	keys := a.SignWith
	if keys == nil {
		keys = p.Keys
	}
	var attrs []saml.Attribute
	for k, vs := range a.Attributes {
		at := saml.Attribute{Name: k, NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic"}
		for _, v := range vs {
			at.Values = append(at.Values, saml.AttributeValue{Type: "xs:string", Value: v})
		}
		attrs = append(attrs, at)
	}
	as := &saml.Assertion{
		ID: a.ID, IssueInstant: a.IssueInstant, Version: "2.0",
		Issuer: saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: a.Issuer},
		Subject: &saml.Subject{
			NameID: &saml.NameID{Format: string(saml.EmailAddressNameIDFormat), Value: a.NameID},
			SubjectConfirmations: []saml.SubjectConfirmation{{
				Method: "urn:oasis:names:tc:SAML:2.0:cm:bearer",
				SubjectConfirmationData: &saml.SubjectConfirmationData{
					InResponseTo: a.InResponseTo, NotOnOrAfter: a.NotOnOrAfter, Recipient: a.ACS,
				},
			}},
		},
		Conditions: &saml.Conditions{
			NotBefore: a.NotBefore, NotOnOrAfter: a.NotOnOrAfter,
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: a.Audience}}},
		},
		AuthnStatements: []saml.AuthnStatement{{
			AuthnInstant: a.IssueInstant, SessionIndex: randomID(),
			AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: "urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport"}},
		}},
	}
	if len(attrs) > 0 {
		as.AttributeStatements = []saml.AttributeStatement{{Attributes: attrs}}
	}
	ctx, err := dsig.NewSigningContext(keys.Key, [][]byte{keys.Cert.Raw})
	if err != nil {
		return nil, err
	}
	ctx.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := ctx.SetSignatureMethod(dsig.RSASHA256SignatureMethod); err != nil {
		return nil, err
	}
	if a.SignAssertion {
		signed, err := ctx.SignEnveloped(as.Element())
		if err != nil {
			return nil, err
		}
		as.Signature = signed.Child[len(signed.Child)-1].(*etree.Element)
	}
	resp := &saml.Response{
		ID: randomID(), InResponseTo: a.InResponseTo, Version: "2.0", IssueInstant: a.IssueInstant, Destination: a.ACS,
		Issuer:    &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: a.Issuer},
		Status:    saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}},
		Assertion: as,
	}
	if a.SignResponse {
		signed, err := ctx.SignEnveloped(resp.Element())
		if err != nil {
			return nil, err
		}
		resp.Signature = signed.Child[len(signed.Child)-1].(*etree.Element)
	}
	doc := etree.NewDocument()
	doc.SetRoot(resp.Element())
	return doc.WriteToBytes()
}

// Response builds a base64 SAMLResponse form value.
func (p *IdP) Response(a Assertion) (string, error) {
	b, err := p.ResponseXML(a)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}
