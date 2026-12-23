package pdf

import (
	"bytes"
	"fmt"
	"strconv"
	"strings"
	"testing"
)

func TestPDFMultiPageAndXref(t *testing.T) {
	d := New("SLA Availability Report", "Tenant: Acme (UTC)\nRange: 2026-12-01 -> 2026-12-08")
	d.Heading("Summary")
	d.KeyValue("Measured checks", "100 / 100")
	d.Paragraph("Availability includes (gaps) as unavailable \\ escaped properly.")
	var rows [][]string
	for i := 1; i <= 80; i++ {
		rows = append(rows, []string{fmt.Sprintf("monitor-%02d", i), "99.95%", "100.00%", "OK"})
	}
	d.Heading("Monitors")
	d.Table([]string{"Monitor", "Availability", "Coverage", "Note"}, rows, []float64{3, 1.5, 1.5, 2})

	out := d.Bytes()
	if !bytes.HasPrefix(out, []byte("%PDF-1.4\n")) {
		t.Fatal("missing PDF-1.4 header")
	}
	if !bytes.HasSuffix(out, []byte("%%EOF\n")) {
		t.Fatal("missing EOF trailer")
	}
	if !bytes.Contains(out, []byte("Page 2 of 2")) {
		t.Fatalf("expected 2-page PDF, output missing Page 2 of 2")
	}
	if !bytes.Contains(out, []byte(`\(gaps\)`)) || !bytes.Contains(out, []byte(`\\ escaped`)) {
		t.Fatal("special PDF characters were not escaped")
	}
	// Verify xref start offset actually points to "xref\n".
	idx := bytes.LastIndex(out, []byte("startxref\n"))
	if idx < 0 {
		t.Fatal("missing startxref")
	}
	rest := strings.TrimSpace(strings.Split(string(out[idx+len("startxref\n"):]), "\n")[0])
	xrefOff, err := strconv.Atoi(rest)
	if err != nil || xrefOff <= 0 || !bytes.HasPrefix(out[xrefOff:], []byte("xref\n")) {
		t.Fatalf("invalid xref offset %q", rest)
	}
}

func TestPDFEmptyTable(t *testing.T) {
	d := New("Empty", "")
	d.Table([]string{"A", "B"}, nil, nil)
	out := d.Bytes()
	if !bytes.Contains(out, []byte(`\(no data\)`)) {
		t.Fatal("expected (no data) placeholder for empty table")
	}
}
