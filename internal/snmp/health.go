package snmp

import (
	"math"
	"strconv"
	"time"

	g "github.com/gosnmp/gosnmp"
)

const (
	hr      = mib + ".25."
	storage = hr + "2.3.1."
	entity  = mib + ".47.1.1.1.1."
	sensors = mib + ".99.1.1.1."
)

type MemoryPool struct {
	Index int    `json:"index"`
	Name  string `json:"name"`
	Used  uint64 `json:"used_bytes,string"`
	Total uint64 `json:"total_bytes,string"`
}
type Chassis struct {
	Index        int    `json:"index"`
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
}
type Sensor struct {
	Index  int      `json:"index"`
	Name   string   `json:"name"`
	Status uint32   `json:"status"`
	Unit   string   `json:"unit,omitempty"`
	Value  *float64 `json:"value"`
}
type Health struct {
	Observed   int64        `json:"observed_ms"`
	CPU        *float64     `json:"cpu_pct"`
	Processors int          `json:"processor_count"`
	RAM        []MemoryPool `json:"ram_pools"`
	Disks      []MemoryPool `json:"disk_pools,omitempty"`
	Chassis    []Chassis    `json:"chassis"`
	Sensors    []Sensor     `json:"sensors"`
}

func column(root string, col, index int) string {
	return root + strconv.Itoa(col) + "." + strconv.Itoa(index)
}

func readHealth(client *g.GoSNMP, mode string) *Health {
	h := &Health{}
	if rows, err := walkColumn(client, mode, hr+"3.3.1.2", 256); err == nil && len(rows) > 0 {
		var sum uint64
		for _, row := range rows {
			n := num(row.pdu, g.Integer)
			if n == nil || *n > 100 {
				break
			}
			sum += uint64(*n)
			h.Processors++
		}
		if h.Processors == len(rows) {
			mean := float64(sum) / float64(len(rows))
			h.CPU = &mean
		} else {
			h.Processors = 0
		}
	}
	h.RAM = readStorage(client, mode, hr+"2.1.2")
	h.Disks = readStorage(client, mode, hr+"2.1.4")
	h.Chassis = readChassis(client, mode)
	h.Sensors = readSensors(client, mode)
	if h.CPU == nil && len(h.RAM)+len(h.Disks)+len(h.Chassis)+len(h.Sensors) == 0 {
		return nil
	}
	h.Observed = time.Now().UnixMilli()
	return h
}
func readStorage(client *g.GoSNMP, mode, typeOID string) []MemoryPool {
	rows, err := walkColumn(client, mode, storage+"2", 128)
	if err != nil {
		return nil
	}
	var out []MemoryPool
	for _, r := range rows {
		if r.pdu.Type != g.ObjectIdentifier || r.pdu.Value != typeOID {
			continue
		}
		if len(out) >= 16 {
			return out
		}
		oids := []string{column(storage, 3, r.index), column(storage, 4, r.index), column(storage, 5, r.index), column(storage, 6, r.index)}
		p, err := get(client, oids)
		if err != nil {
			return nil
		}
		units, size, used := num(p[oids[1]], g.Integer), num(p[oids[2]], g.Integer), num(p[oids[3]], g.Integer)
		if units == nil || size == nil || used == nil || *units == 0 || *size == 0 || *used > *size {
			continue
		}
		out = append(out, MemoryPool{r.index, str(p[oids[0]]), uint64(*units) * uint64(*used), uint64(*units) * uint64(*size)})
	}
	return out
}
func readChassis(client *g.GoSNMP, mode string) []Chassis {
	rows, err := walkColumn(client, mode, entity+"5", 256)
	if err != nil {
		return nil
	}
	var out []Chassis
	for _, r := range rows {
		class := num(r.pdu, g.Integer)
		if class == nil || *class != 3 {
			continue
		}
		if len(out) >= 16 {
			return nil
		}
		maker, model := column(entity, 12, r.index), column(entity, 13, r.index)
		p, err := get(client, []string{maker, model})
		if err != nil {
			return nil
		}
		c := Chassis{r.index, str(p[maker]), str(p[model])}
		if c.Manufacturer != "" || c.Model != "" {
			out = append(out, c)
		}
	}
	return out
}

// RFC 3433 gives relative humidity and RPM integer encodings of their own.
func sensorValue(kind, scale uint32, precision, raw int) (string, *float64) {
	if precision < -8 || precision > 9 || scale < 1 || scale > 17 {
		return "", nil
	}
	switch kind {
	case 9:
		if raw < 0 || raw > 100 {
			return "% RH", nil
		}
		v := float64(raw)
		return "% RH", &v
	case 10:
		if raw <= -1000000000 || raw >= 1000000000 {
			return "rpm", nil
		}
		v := float64(raw)
		return "rpm", &v
	}
	units := map[uint32]string{3: "V AC", 4: "V DC", 5: "A", 6: "W", 7: "Hz", 8: "°C", 11: "m³/min"}
	unit, ok := units[kind]
	if !ok {
		return "", nil
	}
	if raw <= -1000000000 || raw >= 1000000000 {
		return unit, nil
	}
	v := float64(raw) * math.Pow10((int(scale)-9)*3-max(precision, 0))
	return unit, &v
}
func readSensors(client *g.GoSNMP, mode string) []Sensor {
	rows, err := walkColumn(client, mode, sensors+"1", 64)
	if err != nil {
		return nil
	}
	var out []Sensor
	for _, r := range rows {
		kind := num(r.pdu, g.Integer)
		if kind == nil {
			continue
		}
		oids := []string{column(sensors, 2, r.index), column(sensors, 3, r.index), column(sensors, 4, r.index), column(sensors, 5, r.index), column(entity, 7, r.index)}
		p, err := get(client, oids)
		if err != nil {
			return nil
		}
		status := num(p[oids[3]], g.Integer)
		if status == nil || *status < 1 || *status > 3 {
			continue
		}
		s := Sensor{Index: r.index, Name: str(p[oids[4]]), Status: *status}
		sc := num(p[oids[0]], g.Integer)
		prec, validPrec := p[oids[1]].Value.(int)
		raw, validRaw := p[oids[2]].Value.(int)
		if *status == 1 && sc != nil && validPrec && validRaw && p[oids[1]].Type == g.Integer && p[oids[2]].Type == g.Integer {
			s.Unit, s.Value = sensorValue(*kind, *sc, prec, raw)
		}
		out = append(out, s)
	}
	return out
}
