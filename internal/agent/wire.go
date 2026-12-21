// Package agent is the remote probe agent (`nexusnoc agent`) and the wire
// format it shares with the server. See docs/agent-deployment.md.
package agent

// Token prefixes. An enrolment token is single-use and short-lived; the
// credential it is exchanged for is long-lived and revocable. Both are
// stored on the server as SHA-256 hashes only.
const (
	EnrollPrefix     = "nne_"
	CredentialPrefix = "nna_"
)

// Server limits on what an agent may send.
const (
	MaxBatch       = 500  // results per POST
	MaxErrorLen    = 512  // bytes of a result's error text
	MaxDetailKeys  = 16   // keys in a result's detail map
	MaxDetailValue = 256  // bytes of one string detail value
	MaxVersionLen  = 40   // bytes of the reported agent version
	MaxRTTus       = 60e6 // a round trip can't exceed the longest timeout
)

// EnrollRequest exchanges an enrolment token for a credential.
type EnrollRequest struct {
	Token   string `json:"token"`
	Version string `json:"version"`
}

// EnrollResponse carries the credential, shown once.
type EnrollResponse struct {
	AgentID    int64  `json:"agent_id"`
	Name       string `json:"name"`
	Credential string `json:"credential"`
}

// Check is one assigned check.
type Check struct {
	ID        int64             `json:"id"`
	Kind      string            `json:"kind"`
	Target    string            `json:"target"`
	Port      int               `json:"port"`
	IntervalS int               `json:"interval_s"`
	TimeoutMS int               `json:"timeout_ms"`
	Options   map[string]string `json:"options"`
}

// Assignments is what the server wants the agent to run.
type Assignments struct {
	AgentID int64 `json:"agent_id"`
	// Scope is the tenant's target scope (CIDRs). When non-empty the agent
	// must refuse any destination outside it, on top of its own local policy.
	Scope  []string `json:"scope"`
	Checks []Check  `json:"checks"`
	PollS  int      `json:"poll_s"`
}

// Result is one measurement. TS is Unix milliseconds when the attempt
// started. RTTus is set only when OK.
type Result struct {
	MonitorID int64          `json:"monitor_id"`
	TS        int64          `json:"ts"`
	OK        bool           `json:"ok"`
	RTTus     *int64         `json:"rtt_us,omitempty"`
	Error     string         `json:"error,omitempty"`
	Detail    map[string]any `json:"detail,omitempty"`
}

// ResultBatch is the body of a results upload; results are in time order.
type ResultBatch struct {
	Version string   `json:"version"`
	Results []Result `json:"results"`
}

// Rejected names one result the server refused and why.
type Rejected struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

// ResultsResponse reports what happened to a batch. Duplicates are results
// not newer than the newest already stored (a resend); they are safe to drop.
type ResultsResponse struct {
	Accepted  int        `json:"accepted"`
	Duplicate int        `json:"duplicate"`
	Rejected  []Rejected `json:"rejected"`
}
