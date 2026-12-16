// Package ssotest provides an in-process LDAP directory and SAML identity
// provider for tests. Nothing here is used by the server binary.
package ssotest

import (
	"bufio"
	"crypto/tls"
	"net"
	"strings"
	"sync"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// Entry is one directory object.
type Entry struct {
	DN       string
	Password string
	Attrs    map[string][]string
}

// LDAPServer is a minimal LDAPv3 server: simple bind, subtree search with
// AND/OR/NOT/equality/presence/substring filters, StartTLS and unbind. Like
// many real directories it treats a simple bind with an empty password as a
// successful anonymous bind, so tests can prove the client never sends one.
type LDAPServer struct {
	Addr    string
	ln      net.Listener
	tls     *tls.Config // for StartTLS
	mu      sync.Mutex
	entries []Entry
	filters []string
	binds   []string
	conns   map[net.Conn]bool
	wg      sync.WaitGroup
}

// NewLDAPServer listens on loopback. With implicitTLS the listener speaks TLS
// from the first byte (ldaps); cert is used for that and for StartTLS.
func NewLDAPServer(cert *tls.Certificate, implicitTLS bool, entries ...Entry) (*LDAPServer, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	s := &LDAPServer{entries: entries, ln: ln, conns: map[net.Conn]bool{}}
	if cert != nil {
		s.tls = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
		if implicitTLS {
			s.ln = tls.NewListener(ln, s.tls)
		}
	}
	s.Addr = ln.Addr().String()
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// Close stops the server.
func (s *LDAPServer) Close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
}

// Filters returns the raw search filters received, in order.
func (s *LDAPServer) Filters() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.filters...)
}

// Binds returns "dn|password-was-empty" for every bind received.
func (s *LDAPServer) Binds() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.binds...)
}

func (s *LDAPServer) serve() {
	defer s.wg.Done()
	for {
		c, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.mu.Lock()
		s.conns[c] = true
		s.mu.Unlock()
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			s.handle(c)
			s.mu.Lock()
			delete(s.conns, c)
			s.mu.Unlock()
		}()
	}
}

const (
	appBindRequest     = 0
	appBindResponse    = 1
	appUnbindRequest   = 2
	appSearchRequest   = 3
	appSearchEntry     = 4
	appSearchDone      = 5
	appExtendedRequest = 23
	appExtendedResp    = 24
	startTLSOID        = "1.3.6.1.4.1.1466.20037"
)

func result(app ber.Tag, code int64, msg string) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, app, nil, "result")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, code, "resultCode"))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, msg, "diagnosticMessage"))
	return p
}

func envelope(id int64, op *ber.Packet) []byte {
	p := ber.NewSequence("LDAPMessage")
	p.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "messageID"))
	p.AppendChild(op)
	return p.Bytes()
}

func (s *LDAPServer) handle(c net.Conn) {
	defer c.Close()
	var r = bufio.NewReader(c)
	bound := ""
	for {
		pkt, err := ber.ReadPacket(r)
		if err != nil || len(pkt.Children) < 2 {
			return
		}
		id, _ := pkt.Children[0].Value.(int64)
		op := pkt.Children[1]
		switch op.Tag {
		case appBindRequest:
			if len(op.Children) < 3 {
				return
			}
			dn := ber.DecodeString(op.Children[1].Data.Bytes())
			pw := op.Children[2].Data.String()
			s.mu.Lock()
			s.binds = append(s.binds, dn+"|"+map[bool]string{true: "empty", false: "set"}[pw == ""])
			s.mu.Unlock()
			code := int64(49)
			if pw == "" {
				code = 0 // unauthenticated bind: the bypass a client must never trigger
				bound = ""
			} else if e := s.find(dn); e != nil && e.Password == pw {
				code = 0
				bound = e.DN
			}
			if _, err := c.Write(envelope(id, result(appBindResponse, code, ""))); err != nil {
				return
			}
		case appUnbindRequest:
			return
		case appExtendedRequest:
			name := ""
			if len(op.Children) > 0 {
				name = op.Children[0].Data.String()
			}
			if name != startTLSOID || s.tls == nil {
				_, _ = c.Write(envelope(id, result(appExtendedResp, 2, "unsupported")))
				continue
			}
			if _, err := c.Write(envelope(id, result(appExtendedResp, 0, ""))); err != nil {
				return
			}
			tc := tls.Server(c, s.tls)
			if err := tc.Handshake(); err != nil {
				return
			}
			c, r = tc, bufio.NewReader(tc)
		case appSearchRequest:
			if len(op.Children) < 8 {
				return
			}
			base := strings.ToLower(ber.DecodeString(op.Children[0].Data.Bytes()))
			limit, _ := op.Children[3].Value.(int64)
			filter := op.Children[6]
			s.mu.Lock()
			s.filters = append(s.filters, describe(filter))
			s.mu.Unlock()
			if bound == "" {
				_, _ = c.Write(envelope(id, result(appSearchDone, 50, "bind first")))
				continue
			}
			sent, code := 0, int64(0)
			for _, e := range s.snapshot() {
				if !strings.HasSuffix(strings.ToLower(e.DN), base) || !match(filter, e) {
					continue
				}
				if limit > 0 && int64(sent) >= limit {
					code = 4 // sizeLimitExceeded
					break
				}
				if _, err := c.Write(envelope(id, entryPacket(e))); err != nil {
					return
				}
				sent++
			}
			if _, err := c.Write(envelope(id, result(appSearchDone, code, ""))); err != nil {
				return
			}
		default:
			return
		}
	}
}

func (s *LDAPServer) snapshot() []Entry {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Entry(nil), s.entries...)
}

func (s *LDAPServer) find(dn string) *Entry {
	for _, e := range s.snapshot() {
		if strings.EqualFold(e.DN, dn) {
			return &e
		}
	}
	return nil
}

func entryPacket(e Entry) *ber.Packet {
	p := ber.Encode(ber.ClassApplication, ber.TypeConstructed, appSearchEntry, nil, "SearchResultEntry")
	p.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.DN, "objectName"))
	attrs := ber.NewSequence("attributes")
	for k, vs := range e.Attrs {
		a := ber.NewSequence("attribute")
		a.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, k, "type"))
		set := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "vals")
		for _, v := range vs {
			set.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, v, "value"))
		}
		a.AppendChild(set)
		attrs.AppendChild(a)
	}
	p.AppendChild(attrs)
	return p
}

func values(e Entry, attr string) []string {
	if strings.EqualFold(attr, "dn") {
		return []string{e.DN}
	}
	for k, v := range e.Attrs {
		if strings.EqualFold(k, attr) {
			return v
		}
	}
	return nil
}

// match evaluates an RFC 4511 filter against an entry.
func match(f *ber.Packet, e Entry) bool {
	switch f.Tag {
	case 0: // and
		for _, c := range f.Children {
			if !match(c, e) {
				return false
			}
		}
		return true
	case 1: // or
		for _, c := range f.Children {
			if match(c, e) {
				return true
			}
		}
		return false
	case 2: // not
		return len(f.Children) == 1 && !match(f.Children[0], e)
	case 3: // equalityMatch
		if len(f.Children) != 2 {
			return false
		}
		want := f.Children[1].Data.String()
		for _, v := range values(e, f.Children[0].Data.String()) {
			if strings.EqualFold(v, want) {
				return true
			}
		}
		return false
	case 4: // substrings
		if len(f.Children) != 2 {
			return false
		}
		for _, v := range values(e, f.Children[0].Data.String()) {
			if substrings(strings.ToLower(v), f.Children[1].Children) {
				return true
			}
		}
		return false
	case 7: // present
		return len(values(e, f.Data.String())) > 0
	}
	return false
}

func substrings(v string, parts []*ber.Packet) bool {
	for _, p := range parts {
		s := strings.ToLower(p.Data.String())
		switch p.Tag {
		case 0:
			if !strings.HasPrefix(v, s) {
				return false
			}
			v = v[len(s):]
		case 1:
			i := strings.Index(v, s)
			if i < 0 {
				return false
			}
			v = v[i+len(s):]
		case 2:
			if !strings.HasSuffix(v, s) {
				return false
			}
		}
	}
	return true
}

// describe renders a filter packet in RFC 4515 text, e.g.
// (&(objectClass=user)(uid=x)). Assertion values are escaped, so a literal
// "*" received in an equality match shows as \2a and can't be mistaken for a
// presence or substring filter.
func describe(f *ber.Packet) string {
	switch f.Tag {
	case 0, 1:
		op := map[ber.Tag]string{0: "&", 1: "|"}[f.Tag]
		var b strings.Builder
		b.WriteString("(" + op)
		for _, c := range f.Children {
			b.WriteString(describe(c))
		}
		return b.String() + ")"
	case 2:
		if len(f.Children) == 1 {
			return "(!" + describe(f.Children[0]) + ")"
		}
	case 3:
		if len(f.Children) == 2 {
			return "(" + f.Children[0].Data.String() + "=" + ldap.EscapeFilter(f.Children[1].Data.String()) + ")"
		}
	case 4:
		if len(f.Children) == 2 {
			var b strings.Builder
			b.WriteString("(" + f.Children[0].Data.String() + "=")
			for i, p := range f.Children[1].Children {
				if p.Tag != 0 || i > 0 {
					b.WriteString("*")
				}
				b.WriteString(ldap.EscapeFilter(p.Data.String()))
			}
			if n := len(f.Children[1].Children); n > 0 && f.Children[1].Children[n-1].Tag != 2 {
				b.WriteString("*")
			}
			return b.String() + ")"
		}
	case 7:
		return "(" + f.Data.String() + "=*)"
	}
	return "(?)"
}
