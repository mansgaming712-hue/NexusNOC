package ticket

import (
	"context"
	"net/url"
	"regexp"
	"strings"
)

// Jira field limits: summary 255 characters, text fields 32,767.
const (
	jiraSummaryMax = 250
	jiraTextMax    = 30000
)

var (
	jiraKeyRe = regexp.MustCompile(`^[A-Z][A-Z0-9_]*-[1-9][0-9]{0,11}$`)
	jiraIDRe  = regexp.MustCompile(`^[0-9]{1,18}$`)
)

// jira talks to Jira Cloud (REST v3, Atlassian Document Format) or Jira
// Server / Data Center (REST v2, wiki markup kept inert in {noformat}).
type jira struct {
	c *client
	s Settings
}

func (j *jira) cloud() bool { return j.s.Auth == AuthJiraCloud }

func (j *jira) api() string {
	if j.cloud() {
		return "/rest/api/3"
	}
	return "/rest/api/2"
}

// text renders plain text for the API version in use. Cloud takes an ADF
// document whose text nodes are literal; v2 renders wiki markup, so the text
// goes inside {noformat} with any embedded {noformat} removed.
func (j *jira) text(s string) any {
	s = Truncate(Clean(s), jiraTextMax)
	if !j.cloud() {
		return "{noformat}\n" + stripNoformat(s) + "\n{noformat}"
	}
	var paras []any
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		paras = append(paras, map[string]any{"type": "paragraph", "content": []any{map[string]any{"type": "text", "text": line}}})
	}
	if paras == nil {
		paras = []any{map[string]any{"type": "paragraph", "content": []any{}}}
	}
	return map[string]any{"type": "doc", "version": 1, "content": paras}
}

var noformatRe = regexp.MustCompile(`(?i)\{noformat[^}]*\}`)

// stripNoformat removes every {noformat} macro, repeating until none is
// left: one pass over "{no{noformat}format}" would join the halves into a
// new macro that closes the block and lets wiki markup render.
func stripNoformat(s string) string {
	for noformatRe.MatchString(s) {
		s = noformatRe.ReplaceAllString(s, "")
	}
	return s
}

func (j *jira) ref(key, id string) (Ref, error) {
	if !jiraKeyRe.MatchString(key) || (id != "" && !jiraIDRe.MatchString(id)) {
		return Ref{}, permanentf("jira returned an unexpected issue key")
	}
	return Ref{Key: key, ID: id, URL: j.c.base + "/browse/" + key}, nil
}

func (j *jira) Find(ctx context.Context, correlation string) (Ref, bool, error) {
	if !correlationRe.MatchString(correlation) {
		return Ref{}, false, permanentf("invalid correlation key")
	}
	q := url.Values{
		"jql":        {`project = "` + j.s.ProjectKey + `" AND labels = "` + correlation + `" ORDER BY created ASC`},
		"fields":     {"key"},
		"maxResults": {"1"},
	}
	path := j.api() + "/search"
	if j.cloud() {
		path = j.api() + "/search/jql" // the classic search endpoint is retired on Cloud
	}
	var out struct {
		Issues []struct {
			ID  string `json:"id"`
			Key string `json:"key"`
		} `json:"issues"`
	}
	if err := j.c.do(ctx, "GET", path, q, nil, &out); err != nil {
		return Ref{}, false, err
	}
	if len(out.Issues) == 0 {
		return Ref{}, false, nil
	}
	r, err := j.ref(out.Issues[0].Key, out.Issues[0].ID)
	return r, err == nil, err
}

func (j *jira) Create(ctx context.Context, is Issue) (Ref, error) {
	if !correlationRe.MatchString(is.Correlation) {
		return Ref{}, permanentf("invalid correlation key")
	}
	fields := map[string]any{
		"project":     map[string]string{"key": j.s.ProjectKey},
		"issuetype":   map[string]string{"name": j.s.IssueType},
		"summary":     Truncate(OneLine(is.Summary), jiraSummaryMax),
		"description": j.text(is.Description),
		"labels":      []string{"nexusnoc", is.Correlation},
	}
	if p := j.s.Priority[is.Severity]; p != "" {
		fields["priority"] = map[string]string{"name": p}
	}
	var out struct {
		ID  string `json:"id"`
		Key string `json:"key"`
	}
	if err := j.c.do(ctx, "POST", j.api()+"/issue", nil, map[string]any{"fields": fields}, &out); err != nil {
		return Ref{}, err
	}
	return j.ref(out.Key, out.ID)
}

func (j *jira) issuePath(ref Ref) (string, error) {
	if !jiraKeyRe.MatchString(ref.Key) {
		return "", permanentf("invalid jira issue key")
	}
	return j.api() + "/issue/" + url.PathEscape(ref.Key), nil
}

func (j *jira) Comment(ctx context.Context, ref Ref, text string) error {
	p, err := j.issuePath(ref)
	if err != nil {
		return err
	}
	return j.c.do(ctx, "POST", p+"/comment", nil, map[string]any{"body": j.text(text)}, nil)
}

// Resolve applies the configured transition, then adds the resolution note
// as a comment. An issue already in a done status counts as resolved. The
// transition comes first so that a retry after a failed transition does not
// post the note again: once the issue is done, a retry only adds the comment.
func (j *jira) Resolve(ctx context.Context, ref Ref, text string) error {
	p, err := j.issuePath(ref)
	if err != nil {
		return err
	}
	if err := j.transitionDone(ctx, ref, p); err != nil {
		return err
	}
	return j.c.do(ctx, "POST", p+"/comment", nil, map[string]any{"body": j.text(text)}, nil)
}

// transitionDone moves the issue through the configured resolve transition,
// or accepts it as it is when no transition is configured or it is done.
func (j *jira) transitionDone(ctx context.Context, ref Ref, p string) error {
	want := strings.TrimSpace(j.s.ResolveTransition)
	if want == "" {
		return nil
	}
	var tr struct {
		Transitions []struct {
			ID   string `json:"id"`
			Name string `json:"name"`
			To   struct {
				Name string `json:"name"`
			} `json:"to"`
		} `json:"transitions"`
	}
	if err := j.c.do(ctx, "GET", p+"/transitions", nil, nil, &tr); err != nil {
		return err
	}
	for _, t := range tr.Transitions {
		if t.ID == want || strings.EqualFold(t.Name, want) || strings.EqualFold(t.To.Name, want) {
			if !jiraIDRe.MatchString(t.ID) {
				return permanentf("jira returned an unexpected transition id")
			}
			return j.c.do(ctx, "POST", p+"/transitions", nil, map[string]any{"transition": map[string]string{"id": t.ID}}, nil)
		}
	}
	var st struct {
		Fields struct {
			Status struct {
				StatusCategory struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
		} `json:"fields"`
	}
	if err := j.c.do(ctx, "GET", p, url.Values{"fields": {"status"}}, nil, &st); err != nil {
		return err
	}
	if st.Fields.Status.StatusCategory.Key == "done" {
		return nil
	}
	return permanentf("transition %q is not available for %s; check resolve_transition", Truncate(want, 60), ref.Key)
}

// Test checks the credentials (myself) and that the project exists and is visible.
func (j *jira) Test(ctx context.Context) error {
	if err := j.c.do(ctx, "GET", j.api()+"/myself", nil, nil, &struct{}{}); err != nil {
		return err
	}
	var pr struct {
		Key string `json:"key"`
	}
	if err := j.c.do(ctx, "GET", j.api()+"/project/"+url.PathEscape(j.s.ProjectKey), nil, nil, &pr); err != nil {
		return err
	}
	if pr.Key != j.s.ProjectKey {
		return permanentf("project %s was not found", j.s.ProjectKey)
	}
	return nil
}
