package ticket

import (
	"context"
	"net/url"
	"regexp"
	"strings"
)

// ServiceNow field limits on the incident table.
const (
	snowShortMax = 160
	snowTextMax  = 30000
)

var (
	snowSysIDRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	snowNumberRe = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,40}$`)
	// [code]…[/code] can switch a journal entry to HTML rendering.
	snowCodeRe = regexp.MustCompile(`(?i)\[/?code\]`)
)

// serviceNow files incidents through the Table API.
type serviceNow struct {
	c *client
	s Settings
}

const snowTable = "/api/now/table/incident"

func snowText(s string) string {
	s = Truncate(Clean(s), snowTextMax)
	// Repeat until stable: "[co[code]de]" would otherwise become "[code]".
	for snowCodeRe.MatchString(s) {
		s = snowCodeRe.ReplaceAllString(s, "")
	}
	return s
}

func (n *serviceNow) ref(sysID, number string) (Ref, error) {
	if !snowSysIDRe.MatchString(sysID) || !snowNumberRe.MatchString(number) {
		return Ref{}, permanentf("servicenow returned an unexpected record id")
	}
	return Ref{Key: number, ID: sysID, URL: n.c.base + "/nav_to.do?uri=" + url.QueryEscape("incident.do?sys_id="+sysID)}, nil
}

type snowRecord struct {
	SysID  string `json:"sys_id"`
	Number string `json:"number"`
}

func (n *serviceNow) Find(ctx context.Context, correlation string) (Ref, bool, error) {
	if !correlationRe.MatchString(correlation) {
		return Ref{}, false, permanentf("invalid correlation key")
	}
	q := url.Values{
		"sysparm_query":  {"correlation_id=" + correlation + "^ORDERBYsys_created_on"},
		"sysparm_fields": {"sys_id,number"},
		"sysparm_limit":  {"1"},
	}
	var out struct {
		Result []snowRecord `json:"result"`
	}
	if err := n.c.do(ctx, "GET", snowTable, q, nil, &out); err != nil {
		return Ref{}, false, err
	}
	if len(out.Result) == 0 {
		return Ref{}, false, nil
	}
	r, err := n.ref(out.Result[0].SysID, out.Result[0].Number)
	return r, err == nil, err
}

func (n *serviceNow) Create(ctx context.Context, is Issue) (Ref, error) {
	if !correlationRe.MatchString(is.Correlation) {
		return Ref{}, permanentf("invalid correlation key")
	}
	body := map[string]string{
		"short_description":   Truncate(OneLine(is.Summary), snowShortMax),
		"description":         snowText(is.Description),
		"correlation_id":      is.Correlation,
		"correlation_display": "NocTower",
	}
	if p := n.s.Priority[is.Severity]; p != "" {
		body["impact"], body["urgency"] = p, p
	}
	if g := strings.TrimSpace(n.s.AssignmentGroup); g != "" {
		body["assignment_group"] = g
	}
	q := url.Values{"sysparm_fields": {"sys_id,number"}, "sysparm_exclude_reference_link": {"true"}}
	var out struct {
		Result snowRecord `json:"result"`
	}
	if err := n.c.do(ctx, "POST", snowTable, q, body, &out); err != nil {
		return Ref{}, err
	}
	return n.ref(out.Result.SysID, out.Result.Number)
}

func (n *serviceNow) patch(ctx context.Context, ref Ref, body map[string]string) error {
	if !snowSysIDRe.MatchString(ref.ID) {
		return permanentf("invalid servicenow sys_id")
	}
	q := url.Values{"sysparm_fields": {"sys_id"}}
	return n.c.do(ctx, "PATCH", snowTable+"/"+ref.ID, q, body, &struct{}{})
}

// Comment adds a work note (visible to the fulfiller, not the caller).
func (n *serviceNow) Comment(ctx context.Context, ref Ref, text string) error {
	return n.patch(ctx, ref, map[string]string{"work_notes": snowText(text)})
}

func (n *serviceNow) Resolve(ctx context.Context, ref Ref, text string) error {
	return n.patch(ctx, ref, map[string]string{
		"state":       n.s.ResolvedState,
		"close_code":  n.s.CloseCode,
		"close_notes": snowText(text),
	})
}

// Test reads one incident record, which needs working credentials and read
// access to the incident table.
func (n *serviceNow) Test(ctx context.Context) error {
	q := url.Values{"sysparm_limit": {"1"}, "sysparm_fields": {"sys_id"}}
	var out struct {
		Result []snowRecord `json:"result"`
	}
	return n.c.do(ctx, "GET", snowTable, q, nil, &out)
}
