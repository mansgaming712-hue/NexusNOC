package probe

import "testing"

// A HEAD request has no body, so a keyword could never be found: the check would be down on every attempt with
// "keyword not found". The combination is refused when the check is saved.
func TestHTTPKeywordNeedsGET(t *testing.T) {
	if _, err := NewHTTP("http://192.0.2.1/", 1e9, map[string]string{"method": "head", "keyword": "ok"}, nil); err == nil {
		t.Fatal("HEAD with a keyword accepted")
	}
	if _, err := NewHTTP("http://192.0.2.1/", 1e9, map[string]string{"method": "HEAD"}, nil); err != nil {
		t.Fatalf("HEAD without keyword: %v", err)
	}
}
