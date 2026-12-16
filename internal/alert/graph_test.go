package alert

import (
	"reflect"
	"strconv"
	"testing"
)

// build makes a graph from "child>parent" pairs and node statuses.
func build(t *testing.T, status map[string]string, edges ...string) *Graph {
	t.Helper()
	g := NewGraph()
	keys := []string{}
	for k := range status {
		keys = append(keys, k)
	}
	for _, k := range sortedCopy(keys) {
		g.AddNode(GraphNode{Key: k, Kind: "monitor", Name: k, Status: status[k]})
	}
	for _, e := range edges {
		for i := range e {
			if e[i] == '>' {
				if !g.AddEdge(e[:i], e[i+1:], EdgeExplicit) {
					t.Fatalf("edge %s refused", e)
				}
			}
		}
	}
	return g
}

func verdict(g *Graph, key string) Analysis { return g.Analyzer(false).Analyze(key) }

func TestChainRootCause(t *testing.T) {
	// A depends on B, B depends on C. C is the outage.
	g := build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusDown}, "A>B", "B>C")
	if a := verdict(g, "A"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"C"}) {
		t.Fatalf("A: %+v", a)
	}
	if a := verdict(g, "B"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"C"}) {
		t.Fatalf("B: %+v", a)
	}
	if a := verdict(g, "C"); a.Blocked {
		t.Fatalf("the root itself was suppressed: %+v", a)
	}
	if !g.Analyzer(false).IsRoot("C") || g.Analyzer(false).IsRoot("B") {
		t.Fatal("root identification")
	}
	// Only B is down: B is the root for A, C is reachable.
	g = build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusUp}, "A>B", "B>C")
	if a := verdict(g, "A"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"B"}) {
		t.Fatalf("A behind B: %+v", a)
	}
	if a := verdict(g, "B"); a.Blocked {
		t.Fatal("B has a reachable parent and is its own root")
	}
	// An unmeasured middle node is transparent.
	g = build(t, map[string]string{"A": StatusDown, "B": StatusUnknown, "C": StatusDown}, "A>B", "B>C")
	if a := verdict(g, "A"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"C"}) {
		t.Fatalf("A through unknown B: %+v", a)
	}
}

func TestDiamond(t *testing.T) {
	// A has two paths to D: through B and through C.
	edges := []string{"A>B", "A>C", "B>D", "C>D"}
	g := build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusDown, "D": StatusDown}, edges...)
	if a := verdict(g, "A"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"D"}) {
		t.Fatalf("D is on every path of A: %+v", a)
	}
	g = build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusUp, "D": StatusUp}, edges...)
	if a := verdict(g, "A"); a.Blocked {
		t.Fatalf("A still reachable through C: %+v", a)
	}
	g = build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusDown, "D": StatusUp}, edges...)
	if a := verdict(g, "A"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"B", "C"}) {
		t.Fatalf("both paths cut by different nodes: %+v", a)
	}
}

func TestMultipleParentsNeedAllDown(t *testing.T) {
	g := build(t, map[string]string{"X": StatusDown, "P1": StatusDown, "P2": StatusUp}, "X>P1", "X>P2")
	if a := verdict(g, "X"); a.Blocked {
		t.Fatal("suppressed while one parent answers")
	}
	g.SetStatus("P2", StatusUnknown)
	if a := verdict(g, "X"); a.Blocked {
		t.Fatal("an unmeasured top-level parent counts as reachable")
	}
	g.SetStatus("P2", StatusDown)
	if a := verdict(g, "X"); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"P1", "P2"}) {
		t.Fatalf("all parents down: %+v", a)
	}
	// A node that answers is never suppressed, whatever its parents.
	g.SetStatus("X", StatusUp)
	if a := verdict(g, "X"); a.Blocked {
		t.Fatal("a reachable node was suppressed")
	}
}

func TestCycleIsSafe(t *testing.T) {
	// A and B depend on each other and nothing else: no root, so nothing is suppressed.
	g := build(t, map[string]string{"A": StatusDown, "B": StatusDown}, "A>B", "B>A")
	if a := verdict(g, "A"); a.Blocked {
		t.Fatalf("cycle swallowed A: %+v", a)
	}
	if a := verdict(g, "B"); a.Blocked {
		t.Fatalf("cycle swallowed B: %+v", a)
	}
	// With a way out of the cycle, the real root is found.
	g = build(t, map[string]string{"A": StatusDown, "B": StatusDown, "C": StatusDown}, "A>B", "B>A", "B>C")
	for _, k := range []string{"A", "B"} {
		if a := verdict(g, k); !a.Blocked || !reflect.DeepEqual(a.Roots, []string{"C"}) {
			t.Fatalf("%s: %+v", k, a)
		}
	}
	// A child behind a dead cycle is not suppressed either.
	g = build(t, map[string]string{"A": StatusDown, "B": StatusDown, "X": StatusDown}, "A>B", "B>A", "X>A")
	if a := verdict(g, "X"); a.Blocked {
		t.Fatalf("child behind a rootless cycle: %+v", a)
	}
	if g.AddEdge("A", "A", EdgeExplicit) {
		t.Fatal("self-loop accepted")
	}
}

func TestSuspectHold(t *testing.T) {
	g := build(t, map[string]string{"A": StatusDown, "B": StatusSuspect}, "A>B")
	if a := g.Analyzer(false).Analyze("A"); a.Blocked {
		t.Fatal("a single failure is not an outage")
	}
	if a := g.Analyzer(true).Analyze("A"); !a.Blocked || a.Roots[0] != "B" {
		t.Fatalf("suspect upstream should hold: %+v", a)
	}
}

func TestGraphIsBounded(t *testing.T) {
	g := NewGraph()
	for i := 0; i < MaxGraphNodes+5; i++ {
		g.AddNode(GraphNode{Key: "n" + strconv.Itoa(i), Status: StatusDown})
	}
	if len(g.Nodes()) != MaxGraphNodes || !g.Truncated {
		t.Fatal("node bound not enforced")
	}
	for i := 1; i < MaxNodeParents+5; i++ {
		g.AddEdge("n0", "n"+strconv.Itoa(i), EdgeExplicit)
	}
	if len(g.Node("n0").Parents) != MaxNodeParents {
		t.Fatal("parent bound not enforced")
	}
	// A long chain is walked once per node.
	for i := 1; i < MaxGraphNodes-1; i++ {
		g.AddEdge("n"+strconv.Itoa(i), "n"+strconv.Itoa(i+1), EdgeExplicit)
	}
	if a := g.Analyzer(false).Analyze("n0"); !a.Blocked || a.Roots[len(a.Roots)-1] != "n"+strconv.Itoa(MaxGraphNodes-1) {
		t.Fatalf("long chain: %d roots", len(a.Roots))
	}
}

func TestOrientLinksFromAnchors(t *testing.T) {
	g := NewGraph()
	for _, k := range []string{"core", "dist1", "dist2", "acc", "island1", "island2"} {
		g.AddNode(GraphNode{Key: k, Status: StatusUp})
	}
	g.orientLinks([][2]string{{"acc", "dist1"}, {"acc", "dist2"}, {"core", "dist1"}, {"core", "dist2"}, {"dist1", "dist2"}, {"island1", "island2"}}, []string{"core"})
	if !reflect.DeepEqual(g.Node("acc").Parents, []string{"dist1", "dist2"}) {
		t.Fatalf("acc parents %v", g.Node("acc").Parents)
	}
	if !reflect.DeepEqual(g.Node("dist1").Parents, []string{"core"}) || len(g.Node("core").Parents) != 0 {
		t.Fatal("distribution layer orientation")
	}
	if len(g.Links()) != 2 {
		t.Fatalf("lateral and unanchored links should stay unoriented: %v", g.Links())
	}
}

func TestParseDependsOn(t *testing.T) {
	ids, err := ParseDependsOn(" 3, 7,3 ,")
	if err != nil || !reflect.DeepEqual(ids, []int64{3, 7}) {
		t.Fatal(ids, err)
	}
	for _, bad := range []string{"x", "-1", "0", "1;2", "1 OR 1=1"} {
		if _, err := ParseDependsOn(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	long := "1"
	for i := 2; i <= MaxDependsOn+1; i++ {
		long += "," + strconv.Itoa(i)
	}
	if _, err := ParseDependsOn(long); err == nil {
		t.Fatal("too many parents accepted")
	}
}

func TestTargetAddr(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.1": "192.0.2.1", "http://192.0.2.1:8080/x": "192.0.2.1", "[2001:db8::1]:443": "2001:db8::1", "192.0.2.5:22": "192.0.2.5", "::ffff:192.0.2.9": "192.0.2.9"} {
		if got := targetAddr(in); got.String() != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	if targetAddr("example.com").IsValid() {
		t.Fatal("host names are not resolved")
	}
}

func TestUnmeasuredCycleIsNotAnOutage(t *testing.T) {
	// P2 and Q depend on each other, are not measured and have nothing down
	// above them: they are not cut off, so X keeps a path through P2.
	g := build(t, map[string]string{"X": StatusDown, "P1": StatusDown, "P2": StatusUnknown, "Q": StatusUnknown}, "X>P1", "X>P2", "P2>Q", "Q>P2")
	an := g.Analyzer(false)
	if !an.Reachable("P2") || !an.Reachable("Q") {
		t.Fatal("an unmeasured cycle counted as an outage")
	}
	if a := an.Analyze("X"); a.Blocked {
		t.Fatalf("X suppressed by the graph's shape: %+v", a)
	}
	// A cycle is only cut off when every way out of it is down. Here Q still
	// lists P2, so correlation stays conservative and suppresses nothing.
	g = build(t, map[string]string{"X": StatusDown, "P1": StatusDown, "P2": StatusUnknown, "Q": StatusUnknown, "R": StatusDown},
		"X>P1", "X>P2", "P2>Q", "Q>P2", "Q>R")
	if a := g.Analyzer(false).Analyze("X"); a.Blocked {
		t.Fatalf("partly fed cycle swallowed X: %+v", a)
	}
}
