// Package snmp polls explicitly enrolled devices using standard read-only MIB objects.
package snmp

import (
	"errors"
	"math"
	"net/netip"
	"strings"
	"unicode/utf8"
)

type Config struct {
	Name     string `json:"name"`
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	Interval int    `json:"interval_seconds"`
	Timeout  int    `json:"timeout_seconds"`
	Retries  int    `json:"retries"`
	WalkMode string `json:"walk_mode"`
}

func (c *Config) Validate() error {
	c.Name = strings.TrimSpace(c.Name)
	ip, err := netip.ParseAddr(c.Address)
	if err != nil || ip.Zone() != "" {
		return errors.New("enter a numeric IPv4 or IPv6 address without a zone")
	}
	c.Address = ip.Unmap().String()
	// Characters, not bytes, like every other name: the form allows 128 of them in any script.
	if c.Name == "" || !utf8.ValidString(c.Name) || utf8.RuneCountInString(c.Name) > 128 || strings.ContainsAny(c.Name, "\x00\r\n") {
		return errors.New("device name must be 1–128 characters, without line breaks")
	}
	return c.validatePolling()
}

// validatePolling checks the address and polling settings, not the name. Poll uses it on stored devices, whose
// names may predate the name rules.
func (c *Config) validatePolling() error {
	ip, err := netip.ParseAddr(c.Address)
	if err != nil || ip.Zone() != "" {
		return errors.New("enter a numeric IPv4 or IPv6 address without a zone")
	}
	c.Address = ip.Unmap().String()
	if c.Port == 0 {
		c.Port = 161
	}
	if c.Interval == 0 {
		c.Interval = 60
	}
	if c.Timeout == 0 {
		c.Timeout = 2
	}
	if c.WalkMode == "" {
		c.WalkMode = "bulk"
	}
	if c.Interval < 15 || c.Interval > 86400 || c.Timeout < 1 || c.Timeout > 10 || c.Retries < 0 || c.Retries > 2 {
		return errors.New("interval must be 15–86400 seconds, timeout 1–10 seconds and retries 0–2")
	}
	if c.WalkMode != "next" && c.WalkMode != "bulk" {
		return errors.New("walk mode must be next or bulk")
	}
	return nil
}

// Credential is input-only. It is never embedded in device records or observations.
type Credential struct {
	Version   string `json:"version"`
	Community string `json:"community,omitempty"`
	User      string `json:"username,omitempty"`
	Auth      string `json:"auth_password,omitempty"`
	Privacy   string `json:"privacy_password,omitempty"`
}

func (c Credential) Validate() error {
	switch c.Version {
	case "2c":
		if len(c.Community) < 1 || len(c.Community) > 255 || c.User != "" || c.Auth != "" || c.Privacy != "" {
			return errors.New("v2c requires a community of 1–255 bytes only")
		}
	case "3":
		if c.Community != "" || len(c.User) < 1 || len(c.User) > 32 || len(c.Auth) < 8 || len(c.Auth) > 255 || len(c.Privacy) < 8 || len(c.Privacy) > 255 {
			return errors.New("v3 requires a USM user of 1–32 bytes and two passphrases of 8–255 bytes")
		}
	default:
		return errors.New("supported SNMP versions are 2c and 3")
	}
	return nil
}

type Counter struct {
	Value uint64 `json:"value,string"`
	Width int    `json:"width"`
}
type Interface struct {
	Addresses         []string `json:"ip_addresses,omitempty"`
	ErrorsPerSecond   *float64 `json:"errors_per_second"`
	DiscardsPerSecond *float64 `json:"discards_per_second"`
	Index             int      `json:"index"`
	Name              string   `json:"name,omitempty"`
	Description       string   `json:"description,omitempty"`
	At                int64    `json:"observed_ms"`
	Uptime            *uint32  `json:"uptime_ticks"`
	Discontinuity     *uint32  `json:"discontinuity_ticks"`
	Admin             *uint32  `json:"admin_status"`
	Oper              *uint32  `json:"oper_status"`
	Speed             *uint64  `json:"speed_bps,string"`
	In                *Counter `json:"in_octets"`
	Out               *Counter `json:"out_octets"`
	InErrors          *uint32  `json:"in_errors"`
	OutErrors         *uint32  `json:"out_errors"`
	InDiscards        *uint32  `json:"in_discards"`
	OutDiscards       *uint32  `json:"out_discards"`
	InBps             *float64 `json:"in_bps"`
	OutBps            *float64 `json:"out_bps"`
	InUtil            *float64 `json:"in_utilization_pct"`
	OutUtil           *float64 `json:"out_utilization_pct"`
}

type Snapshot struct {
	CDP         []CDPNeighbor `json:"cdp_neighbors,omitempty"`
	Neighbors   []Neighbor    `json:"lldp_neighbors,omitempty"`
	Enterprise  string        `json:"agent_enterprise,omitempty"`
	Health      *Health       `json:"health,omitempty"`
	Name        string        `json:"system_name,omitempty"`
	Description string        `json:"system_description,omitempty"`
	ObjectID    string        `json:"system_object_id,omitempty"`
	Uptime      *uint32       `json:"uptime_ticks"`
	Interfaces  []Interface   `json:"interfaces"`
}

// Rates conservatively starts a new baseline when continuity cannot be established.
func Rates(prev Interface, next *Interface) {
	next.InBps, next.OutBps, next.InUtil, next.OutUtil = nil, nil, nil, nil
	next.ErrorsPerSecond, next.DiscardsPerSecond = nil, nil
	elapsed := float64(next.At-prev.At) / 1000
	if elapsed <= 0 || prev.Index != next.Index || prev.Name != next.Name || prev.Description != next.Description || (next.Name == "" && next.Description == "") {
		return
	}
	if prev.Uptime == nil || next.Uptime == nil || *next.Uptime < *prev.Uptime || prev.Discontinuity == nil || next.Discontinuity == nil || *prev.Discontinuity != *next.Discontinuity {
		return
	}
	// A reboot can leave a larger uptime than the previous sample after a long outage.
	if math.Abs(float64(*next.Uptime-*prev.Uptime)/100-elapsed) > math.Max(2, elapsed*0.01) {
		return
	}
	if prev.Speed == nil || next.Speed == nil || *next.Speed == 0 || *next.Speed != *prev.Speed {
		return
	}
	speed := float64(*next.Speed)
	events := func(a, b, c, d *uint32) *float64 {
		if a == nil || b == nil || c == nil || d == nil || speed*elapsed/8 >= math.Exp2(32) {
			return nil
		}
		total := float64(uint64(*b-*a) + uint64(*d-*c))
		if total > 2*speed*elapsed/8 {
			return nil
		}
		v := total / elapsed
		return &v
	}
	next.ErrorsPerSecond = events(prev.InErrors, next.InErrors, prev.OutErrors, next.OutErrors)
	next.DiscardsPerSecond = events(prev.InDiscards, next.InDiscards, prev.OutDiscards, next.OutDiscards)
	rate := func(a, b *Counter) (*float64, *float64) {
		if a == nil || b == nil || a.Width != b.Width || (b.Width != 32 && b.Width != 64) {
			return nil, nil
		}
		maximum := speed * elapsed / 8
		modulus := math.Ldexp(1, b.Width)
		delta := b.Value - a.Value
		if b.Width == 32 {
			if a.Value > math.MaxUint32 || b.Value > math.MaxUint32 {
				return nil, nil
			}
			delta = uint64(uint32(delta))
		}
		if float64(delta) > maximum || maximum >= modulus+float64(delta) {
			return nil, nil
		}
		bits := float64(delta) * 8 / elapsed
		utilization := bits / speed * 100
		return &bits, &utilization
	}
	next.InBps, next.InUtil = rate(prev.In, next.In)
	next.OutBps, next.OutUtil = rate(prev.Out, next.Out)
}
