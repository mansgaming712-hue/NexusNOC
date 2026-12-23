// Package pdf generates simple, standards-compliant PDF 1.4 reports using
// built-in Type 1 fonts (Helvetica / Helvetica-Bold) with zero external
// dependencies.
package pdf

import (
	"bytes"
	"fmt"
	"strings"
)

const (
	pageW      = 595.0 // A4 width in points
	pageH      = 842.0 // A4 height in points
	marginL    = 40.0
	marginR    = 40.0
	marginT    = 44.0
	marginB    = 48.0
	contentW   = pageW - marginL - marginR
	bottomLine = marginB + 8.0
)

// Document builds a multi-page PDF report.
type Document struct {
	Title    string
	Subtitle string
	pages    []*bytes.Buffer
	y        float64
}

// New creates a new PDF document with an initial page.
func New(title, subtitle string) *Document {
	d := &Document{Title: title, Subtitle: subtitle}
	d.newPage()
	if title != "" {
		d.writeText("F2", 18, marginL, d.y, title)
		d.y -= 20
	}
	if subtitle != "" {
		for _, line := range wrap(subtitle, 96) {
			d.writeText("F1", 9.5, marginL, d.y, line)
			d.y -= 13
		}
		d.y -= 4
	}
	d.rule()
	d.y -= 10
	return d
}

func (d *Document) newPage() {
	d.pages = append(d.pages, &bytes.Buffer{})
	d.y = pageH - marginT
}

func (d *Document) ensure(h float64) {
	if d.y-h < bottomLine {
		d.newPage()
	}
}

func (d *Document) cur() *bytes.Buffer { return d.pages[len(d.pages)-1] }

func (d *Document) rule() {
	d.ensure(6)
	fmt.Fprintf(d.cur(), "0.75 G 0.6 w %.1f %.1f m %.1f %.1f l S 0 G\n", marginL, d.y, pageW-marginR, d.y)
	d.y -= 8
}

func (d *Document) writeText(font string, size, x, y float64, s string) {
	fmt.Fprintf(d.cur(), "BT /%s %.1f Tf %.1f %.1f Td (%s) Tj ET\n", font, size, x, y, escape(s))
}

// Heading prints a section heading.
func (d *Document) Heading(text string) {
	d.y -= 6
	d.ensure(24)
	d.writeText("F2", 12, marginL, d.y, text)
	d.y -= 16
}

// Paragraph wraps and prints body text.
func (d *Document) Paragraph(text string) {
	for _, line := range wrap(text, 98) {
		d.ensure(13)
		d.writeText("F1", 9.5, marginL, d.y, line)
		d.y -= 12.5
	}
	d.y -= 4
}

// KeyValue prints a compact label: value line.
func (d *Document) KeyValue(label, value string) {
	d.ensure(14)
	d.writeText("F2", 9.5, marginL, d.y, label+":")
	d.writeText("F1", 9.5, marginL+140, d.y, value)
	d.y -= 13
}

// Table prints a simple table with equal-ratio or explicit column widths.
// widths are weights (normalized to contentW); nil means equal columns.
func (d *Document) Table(headers []string, rows [][]string, widths []float64) {
	if len(headers) == 0 {
		return
	}
	cols := len(headers)
	colW := make([]float64, cols)
	var sum float64
	if len(widths) == cols {
		for _, w := range widths {
			sum += w
		}
	}
	if sum <= 0 {
		for i := range colW {
			colW[i] = contentW / float64(cols)
		}
	} else {
		for i, w := range widths {
			colW[i] = contentW * (w / sum)
		}
	}
	drawRow := func(cells []string, header bool) {
		d.ensure(16)
		if header {
			fmt.Fprintf(d.cur(), "0.92 g %.1f %.1f %.1f 15 re f 0 g\n", marginL, d.y-4, contentW)
		}
		x := marginL
		font := "F1"
		if header {
			font = "F2"
		}
		for i := 0; i < cols; i++ {
			txt := ""
			if i < len(cells) {
				txt = cells[i]
			}
			maxChars := max(4, int((colW[i]-6)/4.6))
			if len(txt) > maxChars {
				txt = txt[:maxChars-3] + "..."
			}
			d.writeText(font, 8.2, x+3, d.y, txt)
			x += colW[i]
		}
		fmt.Fprintf(d.cur(), "0.85 G 0.3 w %.1f %.1f m %.1f %.1f l S 0 G\n", marginL, d.y-4, pageW-marginR, d.y-4)
		d.y -= 15
	}
	d.ensure(32)
	drawRow(headers, true)
	if len(rows) == 0 {
		d.ensure(16)
		d.writeText("F1", 8.5, marginL+3, d.y, "(no data)")
		d.y -= 16
		return
	}
	for _, r := range rows {
		drawRow(r, false)
	}
	d.y -= 6
}

// Bytes renders the complete PDF 1.4 file with an exact xref table.
func (d *Document) Bytes() []byte {
	total := len(d.pages)
	for i, p := range d.pages {
		fmt.Fprintf(p, "BT /F1 8 Tf %.1f 26 Td (%s) Tj ET\n", marginL, escape(fmt.Sprintf("NocTower - Page %d of %d", i+1, total)))
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	offsets := make([]int, 1) // index 0 is unused free object

	addObj := func(body string) int {
		id := len(offsets)
		offsets = append(offsets, out.Len())
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", id, body)
		return id
	}

	catalogID := 1
	pagesID := 2
	font1ID := 3
	font2ID := 4

	offsets = append(offsets, 0, 0, 0, 0) // placeholders for 1..4
	pageIDs := make([]int, 0, total)

	// Build objects 5.. in order: stream + page per page.
	var pageObjs []struct {
		id   int
		body string
	}
	nextID := 5
	for _, p := range d.pages {
		streamID := nextID
		nextID++
		pageID := nextID
		nextID++
		pageIDs = append(pageIDs, pageID)
		data := p.Bytes()
		pageObjs = append(pageObjs,
			struct {
				id   int
				body string
			}{streamID, fmt.Sprintf("<< /Length %d >>\nstream\n%sendstream", len(data), data)},
			struct {
				id   int
				body string
			}{pageID, fmt.Sprintf("<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R >> >> /Contents %d 0 R >>",
				pagesID, pageW, pageH, font1ID, font2ID, streamID)},
		)
	}

	// Write fixed objects 1..4 cleanly.
	var kids strings.Builder
	for i, pid := range pageIDs {
		if i > 0 {
			kids.WriteByte(' ')
		}
		fmt.Fprintf(&kids, "%d 0 R", pid)
	}
	writeAt := func(id int, body string) {
		offsets[id] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", id, body)
	}
	writeAt(catalogID, fmt.Sprintf("<< /Type /Catalog /Pages %d 0 R >>", pagesID))
	writeAt(pagesID, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", kids.String(), len(pageIDs)))
	writeAt(font1ID, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
	writeAt(font2ID, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
	for _, po := range pageObjs {
		_ = addObj(po.body)
	}

	xrefStart := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n", len(offsets))
	out.WriteString("0000000000 65535 f \n")
	for i := 1; i < len(offsets); i++ {
		fmt.Fprintf(&out, "%010d 00000 n \n", offsets[i])
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n", len(offsets), catalogID, xrefStart)
	return out.Bytes()
}

// escape sanitizes text to printable ASCII and escapes PDF string literals.
func escape(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\\' || r == '(' || r == ')':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r == '\t' || r == '\n' || r == '\r':
			b.WriteByte(' ')
		case r == '→':
			b.WriteString("->")
		case r == '–' || r == '—':
			b.WriteByte('-')
		case r == '…':
			b.WriteString("...")
		default:
			b.WriteByte('?')
		}
	}
	return b.String()
}

func wrap(s string, maxChars int) []string {
	var out []string
	for _, para := range strings.Split(s, "\n") {
		words := strings.Fields(para)
		if len(words) == 0 {
			out = append(out, "")
			continue
		}
		line := words[0]
		for _, w := range words[1:] {
			if len(line)+1+len(w) <= maxChars {
				line += " " + w
			} else {
				out = append(out, line)
				line = w
			}
		}
		out = append(out, line)
	}
	return out
}
