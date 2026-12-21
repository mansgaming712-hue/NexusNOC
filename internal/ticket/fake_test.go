package ticket

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// fakeJira imitates the parts of the Jira REST API (v2 and v3) NexusNOC uses.
type fakeJira struct {
	t   *testing.T
	srv *httptest.Server

	mu          sync.Mutex
	auth        []string // Authorization header of every request
	issues      map[string]*fakeIssue
	order       []string
	next        int
	failCreate  int  // answer this many creates with 503 before succeeding
	loseCreate  int  // create the issue but answer 502 this many times
	createCalls int  // POST /issue requests
	searchCalls int  // search requests
	badCreate   bool // answer creates with 400 and an error body that echoes the auth header
	noDone      bool // offer no Done transition
	failTrans   int  // answer this many transition requests with 503
}

type fakeIssue struct {
	Key, ID     string
	Fields      map[string]any
	Comments    []any
	Transitions []string
	Status      string
}

func newFakeJira(t *testing.T) *fakeJira {
	f := &fakeJira{t: t, issues: map[string]*fakeIssue{}, next: 10000}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeJira) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	var api string
	switch {
	case strings.HasPrefix(r.URL.Path, "/rest/api/3/"):
		api = "/rest/api/3"
	case strings.HasPrefix(r.URL.Path, "/rest/api/2/"):
		api = "/rest/api/2"
	default:
		http.NotFound(w, r)
		return
	}
	p := strings.TrimPrefix(r.URL.Path, api)
	body := map[string]any{}
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		if len(b) > 0 {
			if err := json.Unmarshal(b, &body); err != nil {
				http.Error(w, "bad json", 400)
				return
			}
		}
	}
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	switch {
	case r.Method == "GET" && p == "/myself":
		reply(200, map[string]any{"accountId": "x"})
	case r.Method == "GET" && strings.HasPrefix(p, "/project/"):
		key := strings.TrimPrefix(p, "/project/")
		if key != "OPS" {
			reply(404, map[string]any{"errorMessages": []string{"No project could be found with key '" + key + "'."}})
			return
		}
		reply(200, map[string]any{"key": "OPS"})
	case r.Method == "POST" && p == "/issue":
		f.createCalls++
		if f.badCreate {
			reply(400, map[string]any{"errorMessages": []string{"rejected " + r.Header.Get("Authorization")}, "errors": map[string]string{"priority": "Field 'priority' cannot be set."}})
			return
		}
		if f.failCreate > 0 {
			f.failCreate--
			reply(503, map[string]any{"errorMessages": []string{"try later"}})
			return
		}
		fields, _ := body["fields"].(map[string]any)
		f.next++
		key := fmt.Sprintf("OPS-%d", len(f.order)+1)
		f.issues[key] = &fakeIssue{Key: key, ID: fmt.Sprint(f.next), Fields: fields, Status: "new"}
		f.order = append(f.order, key)
		if f.loseCreate > 0 {
			f.loseCreate--
			reply(502, map[string]any{})
			return
		}
		reply(201, map[string]any{"id": fmt.Sprint(f.next), "key": key, "self": "x"})
	case r.Method == "GET" && (p == "/search" || p == "/search/jql"):
		f.searchCalls++
		if (api == "/rest/api/3") != (p == "/search/jql") {
			reply(410, map[string]any{"errorMessages": []string{"wrong search endpoint"}})
			return
		}
		jql := r.URL.Query().Get("jql")
		var found []any
		for _, k := range f.order {
			is := f.issues[k]
			labels, _ := is.Fields["labels"].([]any)
			for _, l := range labels {
				if strings.Contains(jql, `labels = "`+fmt.Sprint(l)+`"`) && strings.HasPrefix(fmt.Sprint(l), "nexusnoc-") {
					found = append(found, map[string]any{"id": is.ID, "key": is.Key})
				}
			}
		}
		reply(200, map[string]any{"issues": found})
	case strings.HasPrefix(p, "/issue/"):
		rest := strings.TrimPrefix(p, "/issue/")
		key, sub, _ := strings.Cut(rest, "/")
		is := f.issues[key]
		if is == nil {
			reply(404, map[string]any{"errorMessages": []string{"Issue does not exist"}})
			return
		}
		switch {
		case r.Method == "POST" && sub == "comment":
			is.Comments = append(is.Comments, body["body"])
			reply(201, map[string]any{"id": "1"})
		case r.Method == "GET" && sub == "transitions":
			tr := []any{map[string]any{"id": "11", "name": "Start progress", "to": map[string]any{"name": "In Progress"}}}
			if !f.noDone && is.Status != "done" {
				tr = append(tr, map[string]any{"id": "31", "name": "Done", "to": map[string]any{"name": "Done"}})
			}
			reply(200, map[string]any{"transitions": tr})
		case r.Method == "POST" && sub == "transitions":
			if f.failTrans > 0 {
				f.failTrans--
				reply(503, map[string]any{"errorMessages": []string{"try later"}})
				return
			}
			t, _ := body["transition"].(map[string]any)
			id := fmt.Sprint(t["id"])
			is.Transitions = append(is.Transitions, id)
			if id == "31" {
				is.Status = "done"
			}
			w.WriteHeader(204)
		case r.Method == "GET" && sub == "":
			cat := "new"
			if is.Status == "done" {
				cat = "done"
			}
			reply(200, map[string]any{"fields": map[string]any{"status": map[string]any{"statusCategory": map[string]any{"key": cat}}}})
		default:
			http.NotFound(w, r)
		}
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeJira) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.order)
}

func (f *fakeJira) issue(key string) fakeIssue {
	f.mu.Lock()
	defer f.mu.Unlock()
	if is := f.issues[key]; is != nil {
		return *is
	}
	return fakeIssue{}
}

func (f *fakeJira) authHeaders() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.auth...)
}

// fakeSNOW imitates the ServiceNow Table API for the incident table.
type fakeSNOW struct {
	srv *httptest.Server

	mu      sync.Mutex
	auth    []string
	records map[string]map[string]string // sys_id -> fields
	order   []string
	patches []map[string]string
	queries []string
}

func newFakeSNOW(t *testing.T) *fakeSNOW {
	f := &fakeSNOW{records: map[string]map[string]string{}}
	f.srv = httptest.NewServer(http.HandlerFunc(f.serve))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeSNOW) serve(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.auth = append(f.auth, r.Header.Get("Authorization"))
	reply := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json;charset=UTF-8")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if !strings.HasPrefix(r.URL.Path, "/api/now/table/incident") {
		reply(400, map[string]any{"error": map[string]string{"message": "Invalid table", "detail": ""}, "status": "failure"})
		return
	}
	body := map[string]string{}
	if b, _ := io.ReadAll(r.Body); len(b) > 0 {
		if err := json.Unmarshal(b, &body); err != nil {
			reply(400, map[string]any{"error": map[string]string{"message": "bad json"}})
			return
		}
	}
	id := strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/api/now/table/incident"), "/")
	switch {
	case r.Method == "GET" && id == "":
		q := r.URL.Query().Get("sysparm_query")
		f.queries = append(f.queries, q)
		var out []any
		for _, sid := range f.order {
			rec := f.records[sid]
			if q == "" || strings.HasPrefix(q, "correlation_id="+rec["correlation_id"]+"^") {
				out = append(out, map[string]string{"sys_id": sid, "number": rec["number"]})
			}
		}
		reply(200, map[string]any{"result": out})
	case r.Method == "POST" && id == "":
		sid := fmt.Sprintf("%032x", len(f.order)+1)
		body["number"] = fmt.Sprintf("INC%07d", len(f.order)+1)
		f.records[sid] = body
		f.order = append(f.order, sid)
		reply(201, map[string]any{"result": map[string]string{"sys_id": sid, "number": body["number"]}})
	case r.Method == "PATCH" && id != "":
		rec := f.records[id]
		if rec == nil {
			reply(404, map[string]any{"error": map[string]string{"message": "No Record found"}})
			return
		}
		f.patches = append(f.patches, body)
		for k, v := range body {
			rec[k] = v
		}
		reply(200, map[string]any{"result": map[string]string{"sys_id": id}})
	default:
		reply(405, map[string]any{"error": map[string]string{"message": "method"}})
	}
}

func (f *fakeSNOW) snapshot() ([]map[string]string, []map[string]string, []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var recs []map[string]string
	for _, sid := range f.order {
		c := map[string]string{}
		for k, v := range f.records[sid] {
			c[k] = v
		}
		recs = append(recs, c)
	}
	return recs, append([]map[string]string(nil), f.patches...), append([]string(nil), f.auth...)
}
