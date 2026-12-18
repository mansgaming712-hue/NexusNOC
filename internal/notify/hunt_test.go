package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

// Slack reads <...> in message text as mentions and links, so text taken
// from devices (interface and sensor names) or monitor names could ping a
// whole channel or show a disguised link. Like Discord's, Slack messages are
// sent inert: &, < and > are escaped as Slack documents.
func TestSlackTextIsEscaped(t *testing.T) {
	var body []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ = io.ReadAll(r.Body)
	}))
	defer srv.Close()
	m := Message{Title: "sw1 · interface <!channel> & <https://evil.example|login>", Severity: "critical", Body: "<@U123>",
		Correlated: []CorrelatedAlert{{Incident: 2, Title: "<!here>"}}}
	if err := sender(t).Send(context.Background(), KindSlack, Config{URL: srv.URL}, m); err != nil {
		t.Fatal(err)
	}
	var got struct{ Text string }
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	want := "[CRITICAL] sw1 · interface &lt;!channel&gt; &amp; &lt;https://evil.example|login&gt;\n&lt;@U123&gt;\nCorrelated alerts (1): &lt;!here&gt;"
	if got.Text != want {
		t.Fatalf("slack text:\n%s\nwant:\n%s", got.Text, want)
	}
}
