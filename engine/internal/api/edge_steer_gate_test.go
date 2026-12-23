package api

// The steering witness's gates: I5 on the brain. The brain only witnesses a
// node's steering — it has no write path to a verdict: no field of the zone
// document, no write route and no lever reaches one, and nothing that holds a
// steering claim acts, or leaves it in a Server field where something that
// acts could read it. A well-meant change can break that without a
// behavioural test noticing — the advice "helpfully" pausing a lever, a
// document field "for the console" — so the shape is pinned here, and each
// failure says which part of the rule broke.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/edge/edgedoc"
)

// gateI5 is the rule the failures quote.
const gateI5 = `I5: the brain has no write path to a node's steering. The brain witnesses —
the inventory, the steer_* events, the advice — and never steers: no zone
document field, write route or lever may depend on a steering claim, and
nothing that holds one (reads it, or gets it back from a call) may ban, route,
audit, reload the config or change the document, or leave it in a Server
field the witness does not read or keep. A change here is a design round
(edge-spec §8, E7), not a field.`

// TestGateEdgeDocNamesNoSteering: no field of the zone document — the one
// thing the brain sends a node — is named for steering, at any depth.
func TestGateEdgeDocNamesNoSteering(t *testing.T) {
	bad := []string{"steer", "vip", "announce", "withdraw", "drain", "verdict", "route", "prefix", "bgp",
		"advice", "speaker", "consumer", "requested"}
	seen := map[reflect.Type]bool{}
	var walk func(rt reflect.Type, path string)
	walk = func(rt reflect.Type, path string) {
		for {
			switch rt.Kind() {
			case reflect.Pointer, reflect.Slice, reflect.Array:
				rt = rt.Elem()
				continue
			case reflect.Map:
				walk(rt.Key(), path+"[key]")
				rt = rt.Elem()
				continue
			}
			break
		}
		if rt.Kind() != reflect.Struct || rt == reflect.TypeOf(time.Time{}) || seen[rt] {
			return
		}
		seen[rt] = true
		for i := range rt.NumField() {
			f := rt.Field(i)
			tag := strings.Split(f.Tag.Get("json"), ",")[0]
			for _, b := range bad {
				if strings.Contains(strings.ToLower(f.Name), b) || strings.Contains(strings.ToLower(tag), b) {
					t.Errorf("%s.%s (json %q) is named for steering (%q).\n%s", path, f.Name, tag, b, gateI5)
				}
			}
			walk(f.Type, path+"."+f.Name)
		}
	}
	walk(reflect.TypeOf(edgedoc.Doc{}), "edgedoc.Doc")
	if len(seen) < 8 {
		t.Fatalf("the walk saw %d struct types of edgedoc.Doc; the gate is reading the wrong type", len(seen))
	}
}

// gateRefs is package api's non-test code as a reference graph: every
// function and method (merged by name: the graph over-approximates, which a
// "never reaches" gate may) and the identifiers its declaration mentions.
type gateRefs struct {
	funcs   map[string]bool            // every func and method name
	refs    map[string]map[string]bool // name → identifiers it mentions
	returns map[string]bool            // the names declared with results
	// onServer maps a function to the names it selects on a Server — on its
	// receiver, or on a parameter of type Server or *Server — fields and
	// methods alike.
	onServer map[string]map[string]bool
	// serverMethods are the methods declared on Server. A method promoted
	// from a type Server embeds is not one: it works on Server state outside
	// the witness, as a field does.
	serverMethods map[string]bool
	handler       *ast.FuncDecl // Server.Handler
}

func gateParse(t *testing.T) gateRefs {
	t.Helper()
	g := gateRefs{funcs: map[string]bool{}, refs: map[string]map[string]bool{}, returns: map[string]bool{},
		onServer: map[string]map[string]bool{}, serverMethods: map[string]bool{}}
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	type decl struct {
		fd   *ast.FuncDecl
		pkgs map[string]bool // the file's import names
	}
	var decls []decl
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		pkgs := map[string]bool{}
		for _, imp := range f.Imports {
			pkgs[gateImportName(imp)] = true
		}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				decls = append(decls, decl{fd, pkgs})
				g.funcs[fd.Name.Name] = true
				if fd.Type.Results.NumFields() > 0 {
					g.returns[fd.Name.Name] = true
				}
				if fd.Recv != nil && gateTypeName(fd.Recv.List[0].Type) == "Server" {
					g.serverMethods[fd.Name.Name] = true
					if fd.Name.Name == "Handler" {
						g.handler = fd
					}
				}
			}
		}
	}
	for _, d := range decls {
		fd, pkgs := d.fd, d.pkgs
		ids := g.refs[fd.Name.Name]
		if ids == nil {
			ids = map[string]bool{}
			g.refs[fd.Name.Name] = ids
		}
		server := gateServerNames(fd)
		on := g.onServer[fd.Name.Name]
		if on == nil && len(server) > 0 {
			on = map[string]bool{}
			g.onServer[fd.Name.Name] = on
		}
		// Every identifier the declaration mentions — receiver, signature and
		// body — except a package's own names (http.Handler, time.Now): those
		// are another package's, never this one's functions.
		for _, n := range []ast.Node{fd.Recv, fd.Type, fd.Body} {
			if n == nil || reflect.ValueOf(n).IsNil() {
				continue
			}
			ast.Inspect(n, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.SelectorExpr:
					if p, ok := x.X.(*ast.Ident); ok {
						if pkgs[p.Name] {
							return false
						}
						if server[p.Name] {
							on[x.Sel.Name] = true
						}
					}
				case *ast.Ident:
					ids[x.Name] = true
				}
				return true
			})
		}
	}
	if g.handler == nil {
		t.Fatal("no Server.Handler in package api; the gate is reading the wrong files")
	}
	return g
}

// gateTypeName is the name of a named type, or of the one a pointer points
// to: "Server" for both Server and *Server; "" for any other type expression.
func gateTypeName(e ast.Expr) string {
	if p, ok := e.(*ast.StarExpr); ok {
		e = p.X
	}
	if id, ok := e.(*ast.Ident); ok {
		return id.Name
	}
	return ""
}

// gateServerNames are the names a declaration binds to a Server: its
// receiver, and its parameters of type Server or *Server.
func gateServerNames(fd *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	for _, list := range []*ast.FieldList{fd.Recv, fd.Type.Params} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			if gateTypeName(field.Type) != "Server" {
				continue
			}
			for _, n := range field.Names {
				out[n.Name] = true
			}
		}
	}
	return out
}

// gateImportName is the name a file uses for an import: its alias, else the
// path's last element — the one before a /vN major-version suffix, without a
// gopkg.in-style .vN.
func gateImportName(imp *ast.ImportSpec) string {
	if imp.Name != nil {
		return imp.Name.Name
	}
	path, _ := strconv.Unquote(imp.Path.Value)
	parts := strings.Split(path, "/")
	last := parts[len(parts)-1]
	if len(parts) > 1 && len(last) > 1 && last[0] == 'v' && strings.Trim(last[1:], "0123456789") == "" {
		last = parts[len(parts)-2]
	}
	if i := strings.Index(last, ".v"); i > 0 {
		last = last[:i]
	}
	return last
}

// tainted reports whether a function reads steering data: it mentions an
// identifier whose name contains "steer" (any case) that is not itself a
// function — a steering type, field, constant or variable.
func (g gateRefs) tainted(fn string) bool {
	for id := range g.refs[fn] {
		if strings.Contains(strings.ToLower(id), "steer") && !g.funcs[id] {
			return true
		}
	}
	return false
}

// holders is every function that holds steering data: each that reads it
// (tainted), and, until nothing changes, each that mentions a holder declared
// with results — the data may come back to it as a value. A holder that
// returns nothing hands its caller nothing this way.
func (g gateRefs) holders() map[string]bool {
	holds := map[string]bool{}
	for fn := range g.funcs {
		if g.tainted(fn) {
			holds[fn] = true
		}
	}
	for changed := true; changed; {
		changed = false
		for fn := range g.funcs {
			if holds[fn] {
				continue
			}
			for id := range g.refs[fn] {
				if holds[id] && g.returns[id] {
					holds[fn], changed = true, true
					break
				}
			}
		}
	}
	return holds
}

// path is the reference chain from root to the first function where stop
// holds, nil when none is reachable.
func (g gateRefs) path(root string, stop func(string) bool) []string {
	prev := map[string]string{root: ""}
	queue := []string{root}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		if stop(fn) {
			var chain []string
			for at := fn; at != ""; at = prev[at] {
				chain = append([]string{at}, chain...)
			}
			return chain
		}
		next := make([]string, 0, len(g.refs[fn]))
		for id := range g.refs[fn] {
			if g.funcs[id] {
				next = append(next, id)
			}
		}
		sort.Strings(next)
		for _, id := range next {
			if _, ok := prev[id]; !ok {
				prev[id] = fn
				queue = append(queue, id)
			}
		}
	}
	return nil
}

// writeRoutes are the handlers Handler registers on a POST, PUT, PATCH or
// DELETE pattern, by pattern: every function a write(…) or handle(…) call
// names in its arguments.
func (g gateRefs) writeRoutes() map[string][]string {
	out := map[string][]string{}
	ast.Inspect(g.handler.Body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || len(call.Args) < 2 {
			return true
		}
		fn, ok := call.Fun.(*ast.Ident)
		if !ok || (fn.Name != "write" && fn.Name != "handle") {
			return true
		}
		lit, ok := call.Args[0].(*ast.BasicLit)
		if !ok || lit.Kind != token.STRING {
			return true
		}
		pattern, err := strconv.Unquote(lit.Value)
		if err != nil {
			return true
		}
		method, _, _ := strings.Cut(pattern, " ")
		if method != "POST" && method != "PUT" && method != "PATCH" && method != "DELETE" {
			return true
		}
		for _, a := range call.Args[1:] {
			ast.Inspect(a, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && g.funcs[id.Name] {
					out[pattern] = append(out[pattern], id.Name)
				}
				return true
			})
		}
		return true
	})
	return out
}

// TestGateNoWriteRouteReachesSteering is I5's structural half on the brain:
//
//   - no write route but the node's own report (how a claim arrives), and
//     neither the zone document's builder nor the zones status (the one edge
//     read a tenant-scoped token gets) reaches a function that reads steering
//     data;
//   - no function that holds steering data (holders: one that reads it, or
//     gets it back from a call) reaches the document's builders or the state
//     the document carries (the lever, the issuance slots and challenges, the
//     clearance keys), the audit trail, the config reload, the detection
//     engine, or the mitigator.
func TestGateNoWriteRouteReachesSteering(t *testing.T) {
	g := gateParse(t)
	routes := g.writeRoutes()
	var handlers []string
	for _, fns := range routes {
		handlers = append(handlers, fns...)
	}
	for _, want := range []string{"handleBan", "handleUnban", "handleReload", "handleSourceBlock", "handleSourceUnblock",
		"handleNodeReport", "handleEdgeNodeReport", "handleEdgeACMESlot", "handleEdgeACMEChallenge", "handleEdgeChallengeLever"} {
		if !slices.Contains(handlers, want) {
			t.Fatalf("Handler's write routes do not name %s (found %v); the gate is reading the wrong shape", want, routes)
		}
	}
	for _, want := range []string{"edgeSteerStatusOf", "steerChanges", "steerAdviceOf", "edgeSteerEvaluate", "edgeSteerWrite", "advice", "diffReports", "handleEdgeNodes"} {
		if !g.tainted(want) {
			t.Fatalf("%s does not read steering data by this gate's rule; the rule no longer sees the witness", want)
		}
	}
	if g.path("handleEdgeNodeReport", g.tainted) == nil {
		t.Fatal("the report route reaches no steering reader: the witness is not wired, or the gate cannot follow it")
	}
	holds := g.holders()
	if !holds["observe"] {
		t.Fatal("observe does not hold steering data by this gate's rule, though it takes the steer_changed events diffReports returns; the rule no longer follows return values")
	}

	patterns := make([]string, 0, len(routes))
	for p := range routes {
		patterns = append(patterns, p)
	}
	sort.Strings(patterns)
	for _, p := range patterns {
		for _, root := range routes[p] {
			if root == "handleEdgeNodeReport" {
				continue // the claim's way in; the second half below holds it
			}
			if chain := g.path(root, g.tainted); chain != nil {
				t.Errorf("%s reaches steering data through %s.\n%s", p, strings.Join(chain, " → "), gateI5)
			}
		}
	}
	for _, root := range []string{"edgeSnapshotFor", "handleEdgeZones", "handleEdgeZonesStatus"} {
		if !g.funcs[root] {
			t.Fatalf("no function %s in package api; update the gate with the code", root)
		}
		if chain := g.path(root, g.tainted); chain != nil {
			t.Errorf("%s reaches steering data through %s.\n%s", root, strings.Join(chain, " → "), gateI5)
		}
	}

	// The actions, two ways. By function: the document's builders, the audit
	// trail, and notify — every change to the state the document carries
	// (the lever, the issuance slots and challenges, the clearance keys)
	// wakes the parked polls through it. By identifier: the Server fields
	// every other action goes through — the mitigator (bans, routes, source
	// blocks, scrub-node presence), the lever, the issuance and clearance
	// tables, the audit writer, the reload hook (it pushes a config into the
	// data plane's kernel maps), the detection engine (it takes the flows
	// bans are decided on) — the config reload, and the mitigator's calls by
	// name.
	actFuncs := []string{"edgeSnapshotFor", "buildEdgeDocServed", "buildEdgeDoc", "writeAudit", "notify", "publish", "sweepLocked", "ensureLocked", "saveLocked", "setPath"}
	actIdents := []string{"mit", "edgeLever", "edgeIssuance", "edgeClearance", "auditW", "reloadHook", "eng", "Reload",
		"ManualBan", "ManualUnban", "BlockSource", "BlockSourceFingerprint", "UnblockSource", "OnAttackStarted", "OnAttackEnded",
		"OnAttackOngoing", "SetDataplaneCounters", "SignalRestart", "NodePollStarted", "NodePollEnded", "WriteAudit"}
	for _, f := range actFuncs {
		if !g.funcs[f] {
			t.Fatalf("no function %s in package api; update the gate with the code", f)
		}
	}
	acts := func(fn string) bool {
		if slices.Contains(actFuncs, fn) {
			return true
		}
		for _, id := range actIdents {
			if g.refs[fn][id] {
				return true
			}
		}
		return false
	}
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		if chain := g.path(fn, acts); chain != nil {
			t.Errorf("%s holds steering data and reaches an action through %s.\n%s", fn, strings.Join(chain, " → "), gateI5)
		}
	}
}

// TestGateNoServerFieldCarriesSteering is I5's data half on the brain. The
// test above follows calls and return values, not state: a claim could leave
// the witness through a Server field — a flag a lever reads, a channel, a
// stored func such as the reload hook — and be acted on where that test does
// not look. So no function that holds steering data reaches a function that
// names, on a Server, any field but those the witness and the inventory read
// or keep: the witness's own state, the reports and the presence it judges,
// the history its events go to, the log and the config. State inside
// s.edgeSteer is the witness's to grow; a new Server field is a new way out.
func TestGateNoServerFieldCarriesSteering(t *testing.T) {
	g := gateParse(t)
	fields := []string{"edgeSteer", "edgeReports", "edgePresence", "edgeHist", "log", "store"}
	holds := g.holders()
	for _, want := range []string{"edgeSteerEvaluate", "handleEdgeNodes"} {
		if !holds[want] || !g.onServer[want]["edgeSteer"] {
			t.Fatalf("%s does not hold steering data and name s.edgeSteer by this gate's rule; the gate is reading the wrong shape", want)
		}
	}
	// outside is what fn names on a Server that is neither a method of
	// Server nor one of fields.
	outside := func(fn string) []string {
		var out []string
		for _, sel := range slices.Sorted(maps.Keys(g.onServer[fn])) {
			if !g.serverMethods[sel] && !slices.Contains(fields, sel) {
				out = append(out, sel)
			}
		}
		return out
	}
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		chain := g.path(fn, func(at string) bool { return len(outside(at)) > 0 })
		if chain == nil {
			continue
		}
		t.Errorf("%s holds steering data and reaches Server's %s through %s; steering data may reach no Server field but %s.\n%s",
			fn, strings.Join(outside(chain[len(chain)-1]), ", "), strings.Join(chain, " → "), strings.Join(fields, ", "), gateI5)
	}
}
