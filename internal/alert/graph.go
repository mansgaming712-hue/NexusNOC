package alert

import (
	"sort"
	"strconv"
)

// Node statuses used by correlation.
const (
	StatusUp      = "up"      // measured reachable
	StatusDown    = "down"    // failed at least twice in a row
	StatusSuspect = "suspect" // failed once; may be going down
	StatusUnknown = "unknown" // not measured (new, paused, or not pollable)
)

// Edge sources.
const (
	EdgeExplicit    = "explicit"    // a monitor's depends_on option
	EdgeAssociation = "association" // a monitor whose target is an enrolled SNMP device's address
	EdgeTopology    = "topology"    // an LLDP or CDP link oriented away from an anchor device
)

// Bounds that keep one correlation pass cheap whatever the configuration.
const (
	MaxGraphNodes  = 10000
	MaxNodeParents = 32
	MaxDependsOn   = 16
)

// MonitorKey and DeviceKey name graph nodes.
func MonitorKey(id int64) string { return "m:" + strconv.FormatInt(id, 10) }
func DeviceKey(id int64) string  { return "d:" + strconv.FormatInt(id, 10) }

// GraphNode is one monitor or SNMP device.
type GraphNode struct {
	Key     string   `json:"key"`
	Kind    string   `json:"kind"` // "monitor" or "snmp_device"
	ID      int64    `json:"id"`
	Name    string   `json:"name"`
	Status  string   `json:"status"`
	Parents []string `json:"parents"`

	children []string
	// awaiting: an enabled monitor not checked since this server started, so
	// its status says nothing yet about an outage it was part of.
	awaiting bool
}

// GraphEdge says Child depends on Parent: Parent is upstream, closer to this server.
type GraphEdge struct {
	Child  string `json:"child"`
	Parent string `json:"parent"`
	Source string `json:"source"`
}

// GraphLink is an LLDP or CDP link that correlation could not orient, because
// neither end is connected to an anchor device or both ends are equally far from one.
type GraphLink struct {
	A string `json:"a"`
	B string `json:"b"`
}

// Graph is a tenant's dependency graph with the status of each node.
type Graph struct {
	nodes     map[string]*GraphNode
	order     []string
	edges     []GraphEdge
	links     []GraphLink
	edgeSet   map[[2]string]bool
	Truncated bool
}

// NewGraph returns an empty graph.
func NewGraph() *Graph {
	return &Graph{nodes: map[string]*GraphNode{}, edgeSet: map[[2]string]bool{}}
}

// AddNode adds a node. It reports false when the graph is full or the key exists.
func (g *Graph) AddNode(n GraphNode) bool {
	if _, ok := g.nodes[n.Key]; ok {
		return false
	}
	if len(g.nodes) >= MaxGraphNodes {
		g.Truncated = true
		return false
	}
	if n.Status == "" {
		n.Status = StatusUnknown
	}
	n.Parents, n.children = nil, nil
	g.nodes[n.Key] = &n
	g.order = append(g.order, n.Key)
	return true
}

// AddEdge records that child depends on parent. Self-loops, unknown nodes and
// duplicates are ignored; a node keeps at most MaxNodeParents parents.
func (g *Graph) AddEdge(child, parent, source string) bool {
	c, p := g.nodes[child], g.nodes[parent]
	if c == nil || p == nil || child == parent || g.edgeSet[[2]string{child, parent}] {
		return false
	}
	if len(c.Parents) >= MaxNodeParents {
		g.Truncated = true
		return false
	}
	g.edgeSet[[2]string{child, parent}] = true
	c.Parents = append(c.Parents, parent)
	p.children = append(p.children, child)
	g.edges = append(g.edges, GraphEdge{Child: child, Parent: parent, Source: source})
	return true
}

// Node returns a node or nil.
func (g *Graph) Node(key string) *GraphNode { return g.nodes[key] }

// SetStatus changes a node's status.
func (g *Graph) SetStatus(key, status string) {
	if n := g.nodes[key]; n != nil {
		n.Status = status
	}
}

// Nodes lists nodes in insertion order.
func (g *Graph) Nodes() []GraphNode {
	out := make([]GraphNode, 0, len(g.order))
	for _, k := range g.order {
		n := *g.nodes[k]
		n.Parents = append([]string{}, n.Parents...)
		out = append(out, n)
	}
	return out
}

// Edges lists edges in insertion order.
func (g *Graph) Edges() []GraphEdge { return append([]GraphEdge{}, g.edges...) }

// Links lists unoriented topology links.
func (g *Graph) Links() []GraphLink { return append([]GraphLink{}, g.links...) }

// Analysis is the correlation verdict for one node.
type Analysis struct {
	// Blocked is true when every path from the node towards this server runs
	// through a node that is down, and at least one such node is a root cause.
	Blocked bool
	// Roots are the down nodes that explain the node's alerts, nearest first.
	Roots []string
}

// Analyzer answers correlation questions against one snapshot of statuses.
type Analyzer struct {
	g           *Graph
	suspectDown bool
	open        map[string]bool
}

// Analyzer computes which nodes this server can reach through nodes that are not down.
// With suspectDown, nodes that failed once count as down, to detect an outage early.
//
// A node is cut off when it is down, or when it is not measured up and every one
// of its parents is cut off. Every other node is reachable. Only outages cut
// nodes off: a group of unmeasured nodes that depend on each other in a cycle,
// with no down node above them, stays reachable, so the graph's shape alone
// never explains an alert. Each edge is followed at most once.
func (g *Graph) Analyzer(suspectDown bool) *Analyzer {
	a := &Analyzer{g: g, suspectDown: suspectDown, open: make(map[string]bool, len(g.nodes))}
	cut := make(map[string]bool, len(g.nodes))
	left := map[string]int{} // parents of a node not yet known to be cut off
	queue := make([]string, 0, len(g.nodes))
	for _, k := range g.order {
		if a.down(g.nodes[k]) {
			cut[k] = true
			queue = append(queue, k)
		}
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, c := range g.nodes[k].children {
			n := g.nodes[c]
			// A measured-up node is reachable whatever the graph says.
			if cut[c] || n.Status == StatusUp {
				continue
			}
			if _, ok := left[c]; !ok {
				left[c] = len(n.Parents)
			}
			left[c]--
			if left[c] == 0 {
				cut[c] = true
				queue = append(queue, c)
			}
		}
	}
	for _, k := range g.order {
		if !cut[k] {
			a.open[k] = true
		}
	}
	return a
}

func (a *Analyzer) down(n *GraphNode) bool {
	return n.Status == StatusDown || (a.suspectDown && n.Status == StatusSuspect)
}

// Reachable reports whether a node has a path to this server through nodes that are not down.
func (a *Analyzer) Reachable(key string) bool { return a.open[key] }

// IsRoot reports whether a down node is a root cause: it is down and is not
// explained by anything upstream of it.
func (a *Analyzer) IsRoot(key string) bool {
	n := a.g.nodes[key]
	return n != nil && a.down(n) && !a.Analyze(key).Blocked
}

// Analyze decides whether the node's alerts are explained by an upstream outage.
// A node that is measured up is never blocked.
// The walk visits each node at most once, so cycles end and the cost is
// bounded by the size of the graph.
func (a *Analyzer) Analyze(key string) Analysis {
	n := a.g.nodes[key]
	// A node that answers is reachable, so its alerts are its own.
	if n == nil || len(n.Parents) == 0 || n.Status == StatusUp {
		return Analysis{}
	}
	for _, p := range n.Parents {
		if a.open[p] {
			return Analysis{}
		}
	}
	visited := map[string]bool{key: true}
	queue := sortedCopy(n.Parents)
	var roots []string
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		if visited[k] {
			continue
		}
		visited[k] = true
		y := a.g.nodes[k]
		if a.open[k] {
			continue
		}
		if a.down(y) && (len(y.Parents) == 0 || a.anyOpenParent(y)) {
			roots = append(roots, k)
			continue
		}
		// A blocked down node, or a node of unknown status that is cut off:
		// the cause lies further upstream.
		queue = append(queue, sortedCopy(y.Parents)...)
	}
	return Analysis{Blocked: len(roots) > 0, Roots: roots}
}

func (a *Analyzer) anyOpenParent(n *GraphNode) bool {
	for _, p := range n.Parents {
		if a.open[p] {
			return true
		}
	}
	return false
}

func sortedCopy(s []string) []string {
	out := append([]string{}, s...)
	sort.Strings(out)
	return out
}

// orientLinks turns undirected device links into child→parent edges: a device
// depends on the neighbors that are one hop closer to an anchor. Links between
// devices at the same distance, or not connected to any anchor, stay unoriented.
func (g *Graph) orientLinks(links [][2]string, anchors []string) {
	adj := map[string][]string{}
	for _, l := range links {
		adj[l[0]] = append(adj[l[0]], l[1])
		adj[l[1]] = append(adj[l[1]], l[0])
	}
	dist := map[string]int{}
	var queue []string
	for _, a := range anchors {
		if g.nodes[a] != nil {
			if _, seen := dist[a]; !seen {
				dist[a] = 0
				queue = append(queue, a)
			}
		}
	}
	for len(queue) > 0 {
		k := queue[0]
		queue = queue[1:]
		for _, nb := range sortedCopy(adj[k]) {
			if _, seen := dist[nb]; !seen {
				dist[nb] = dist[k] + 1
				queue = append(queue, nb)
			}
		}
	}
	for _, l := range links {
		da, oka := dist[l[0]]
		db, okb := dist[l[1]]
		switch {
		case oka && okb && da == db+1:
			g.AddEdge(l[0], l[1], EdgeTopology)
		case oka && okb && db == da+1:
			g.AddEdge(l[1], l[0], EdgeTopology)
		default:
			g.links = append(g.links, GraphLink{A: l[0], B: l[1]})
		}
	}
}
