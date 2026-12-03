package api

import (
	"errors"
	"math"
	"net/http"

	"github.com/mansgaming712-hue/nexusnoc/internal/snmp"
)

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
func (s *Server) snmpEnroll(w http.ResponseWriter, r *http.Request) {
	var in struct {
		snmp.Config
		Credential snmp.Credential `json:"credential"`
	}
	if !decode(w, r, &in) {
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
	id, err := s.SNMP.Enroll(r.Context(), getP(r).TenantID, in.Config, in.Credential)
	if err != nil {
		s.snmpError(w, err)
		return
	}
	s.audit(r, "snmp.enroll", idStr(id), "success")
	writeJSON(w, 201, map[string]int64{"id": id})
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
	if !decode(w, r, &c) {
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
	w.WriteHeader(204)
}
func (s *Server) snmpDelete(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		notFound(w)
		return
	}
	if err := s.SNMP.Delete(r.Context(), getP(r).TenantID, id); err != nil {
		s.snmpError(w, err)
		return
	}
	s.audit(r, "snmp.delete", idStr(id), "success")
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
