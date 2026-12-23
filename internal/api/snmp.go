package api

import (
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strings"
	"time"

	"github.com/mansgaming712-hue/noctower/internal/snmp"
)

// A decoder error can contain an untrusted field name. Keep credential errors generic.
func readSNMPSecret(w http.ResponseWriter, r *http.Request, v any) bool {
	if ct := r.Header.Get("Content-Type"); ct != "" && !strings.HasPrefix(ct, "application/json") {
		fail(w, 415, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		bad(w, "invalid SNMP credential request")
		return false
	}
	if err := dec.Decode(new(any)); err != io.EOF {
		bad(w, "invalid SNMP credential request")
		return false
	}
	return true
}
func (s *Server) snmpMutation(w http.ResponseWriter, r *http.Request) bool {
	if s.snmpRate.allow(idStr(getP(r).TenantID)) {
		return true
	}
	w.Header().Set("Retry-After", "60")
	fail(w, 429, "rate_limited", "SNMP enrollment changes are rate limited")
	return false
}
func (s *Server) snmpError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, snmp.ErrDenied):
		fail(w, 403, "destination_denied", "SNMP requires an explicitly allowed numeric destination inside the tenant scope")
	case errors.Is(err, snmp.ErrCapacity):
		fail(w, 409, "device_limit", "SNMP device limit reached")
	default:
		storeErr(w, s, err)
	}
}
func (s *Server) snmpList(w http.ResponseWriter, r *http.Request) {
	d, err := s.SNMP.List(r.Context(), getP(r).TenantID, queryInt(r, "limit", 50, 1, 128), queryInt(r, "offset", 0, 0, 2048))
	if err != nil {
		s.snmpError(w, err)
		return
	}
	writeJSON(w, 200, d)
}
func (s *Server) validTenantSite(r *http.Request, siteID *int64) bool {
	if siteID == nil {
		return true
	}
	if *siteID <= 0 {
		return false
	}
	var exists int
	return s.Store.DB.QueryRowContext(r.Context(), `SELECT 1 FROM sites WHERE id=? AND tenant_id=?`, *siteID, getP(r).TenantID).Scan(&exists) == nil
}
func (s *Server) snmpEnroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		snmp.Config
		SiteID     *int64          `json:"site_id"`
		Credential snmp.Credential `json:"credential"`
	}
	if !s.snmpMutation(w, r) || !readSNMPSecret(w, r, &in) {
		return
	}
	if err := in.Config.Validate(); err != nil {
		bad(w, err.Error())
		return
	}
	if err := in.Credential.Validate(); err != nil {
		bad(w, err.Error())
		return
	}
	if !s.validTenantSite(r, in.SiteID) {
		bad(w, "site not found")
		return
	}
	id, err := s.SNMP.Enroll(r.Context(), getP(r).TenantID, in.Config, in.Credential)
	if err != nil {
		s.snmpError(w, err)
		return
	}
	if in.SiteID != nil {
		_ = s.SNMP.SetSite(r.Context(), getP(r).TenantID, id, in.SiteID)
	}
	s.invalidateCorrelation(getP(r).TenantID)
	s.audit(r, "snmp.enroll", idStr(id), "success")
	s.reloadDeviceSources(r)
	writeJSON(w, 201, map[string]int64{"id": id})
}
func (s *Server) snmpSetSite(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if !s.snmpMutation(w, r) {
		return
	}
	if _, err := s.SNMP.Device(r.Context(), getP(r).TenantID, id); err != nil {
		s.snmpError(w, err)
		return
	}
	var in struct {
		SiteID *int64 `json:"site_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	if !s.validTenantSite(r, in.SiteID) {
		bad(w, "site not found")
		return
	}
	if err := s.SNMP.SetSite(r.Context(), getP(r).TenantID, id, in.SiteID); err != nil {
		s.snmpError(w, err)
		return
	}
	s.audit(r, "snmp.site", idStr(id), "success")
	w.WriteHeader(204)
}
func (s *Server) snmpDevice(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	d, err := s.SNMP.Device(r.Context(), getP(r).TenantID, id)
	if err != nil {
		s.snmpError(w, err)
		return
	}
	writeJSON(w, 200, d)
}
func (s *Server) snmpRotate(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	var c snmp.Credential
	if !s.snmpMutation(w, r) || !readSNMPSecret(w, r, &c) {
		return
	}
	if err := c.Validate(); err != nil {
		bad(w, err.Error())
		return
	}
	if err := s.SNMP.Rotate(r.Context(), getP(r).TenantID, id, c); err != nil {
		s.snmpError(w, err)
		return
	}
	s.audit(r, "snmp.rotate", idStr(id), "success")
	s.reloadDeviceSources(r)
	w.WriteHeader(204)
}
func (s *Server) snmpDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if !s.snmpMutation(w, r) {
		return
	}
	if err := s.SNMP.Delete(r.Context(), getP(r).TenantID, id); err != nil {
		s.snmpError(w, err)
		return
	}
	s.invalidateCorrelation(getP(r).TenantID)
	s.audit(r, "snmp.delete", idStr(id), "success")
	s.reloadDeviceSources(r)
	w.WriteHeader(204)
}
func (s *Server) snmpHistory(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	idx, valid := pathID(r, "index")
	if !ok || !valid {
		notFound(w)
		return
	}
	rows, err := s.SNMP.History(r.Context(), getP(r).TenantID, id, idx, queryInt(r, "limit", 100, 1, 500), queryInt(r, "before_ms", math.MaxInt64, 1, math.MaxInt64))
	if err != nil {
		s.snmpError(w, err)
		return
	}
	writeJSON(w, 200, rows)
}

func (s *Server) snmpHourly(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	idx, valid := pathID(r, "index")
	if !ok || !valid {
		notFound(w)
		return
	}
	end := time.Now().Truncate(time.Hour).Add(time.Hour).UnixMilli()
	rows, err := s.SNMP.Hours(r.Context(), getP(r).TenantID, id, idx, queryInt(r, "end_ms", end, 1, end))
	if errors.Is(err, snmp.ErrLimit) {
		fail(w, 422, "identity_changes", "too many interface identities in this period")
		return
	}
	if err != nil {
		s.snmpError(w, err)
		return
	}
	writeJSON(w, 200, rows)
}

// reloadDeviceSources applies an enrolment change to the syslog and trap
// receiver now instead of at its next periodic reload.
func (s *Server) reloadDeviceSources(r *http.Request) {
	if s.DevLog != nil {
		s.DevLog.Reload(r.Context())
	}
}
