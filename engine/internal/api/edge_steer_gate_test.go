package api

// The steering witness's gates: I5 on the brain. The brain only witnesses a
// node's steering — it has no write path to a verdict. Read as syntax, over
// package api's non-test source, the gates pin:
//
//   - no field of the zone document is named for steering, at any depth;
//   - no write route but the node's report, and neither the document's
//     builder nor the zones status, reaches a function that reads a claim;
//   - a function holds a claim when it reads one, gets one back from a call
//     (a holder declared with results), or passes a holder a func value the
//     holder may call back with the claim — a func literal, a function or
//     method of the package, a composite literal (T{…}, &T{…}) carrying one
//     at any depth, or a local set to one — followed until nothing changes;
//     x.f is a method value only when f is a method of the package and no
//     struct field's name;
//   - no holder declares a parameter, its receiver included, of func, chan or
//     map type, and no holder reaches a function that writes through a
//     parameter (its receiver aside) — through the parameter, a variable set
//     from it, its address or what a call hands back of it
//     (configuredEdgeNode(cfg, n) hands back a node of cfg), or by handing it
//     to a function of the package, or calling a method of the package on
//     it, that writes through it: ways to hand a claim back without a
//     result, or to change what a caller passed in, such as the config in
//     force, which the rule above does not follow;
//   - no holder reaches the document's builders, the lever, the issuance or
//     clearance tables, the audit trail, the config reload or its hook, the
//     detection engine or the mitigator;
//   - no holder reaches a function that names a Server field other than the
//     witness's own state, the reports, the presence, the history, the log
//     and the config, and each of those is named by a function some holder
//     reaches;
//   - the presence and the reports are read-only to a holder, and the
//     history hands it its writer alone: no holder reaches a call of a
//     method of their types (by its name) but the read methods listed — each
//     declared on one of them, called by a function some holder reaches, and
//     writing neither through its receiver nor through a variable set from
//     it — nor a function that names one of the three fields other than to
//     call a method on it. A method of theirs that holds a claim itself
//     (observe, which the report route calls) answers for what it calls, not
//     for what it writes through its own receiver;
//   - package api keeps no mutable package-level state: no function but init
//     assigns to a package-level variable or through one (or through a
//     variable set from one), takes its address, hands it to a function of
//     the package that writes through it, or calls a method on it but the
//     read methods of regexp.Regexp and embed.FS it uses.
//
// The gates read names, not types: a name stands for every function and
// method of the package that goes by it, a bare name for no method, a name
// a declaration binds itself (its receiver, a parameter, a result, a local)
// for none of the package's functions there, and a variable set from what a
// parameter or a receiver holds for a pointer into it, even a copy — so
// advice, which sets the node list of its copy of each entry, counts as
// writing through its receiver, and calling it on a parameter as writing
// through that. They do not see reflection, a callback kept in a struct
// field or a package-level variable that a holder calls later, a goroutine
// fed through state they do not follow, a write through what a read method
// or the config store hands a holder, what observe, the history's own
// method on the report route, writes into the history, or another
// package's function writing through what it is handed. What only running
// the code shows, TestSteerWithdrawnFleetMovesNothing checks: it drives the
// report path and the presence tick over seeded state that must not move.
// A well-meant change can break the shape without a behavioural test
// noticing — the advice "helpfully" pausing a lever, a document field "for
// the console", the presence ticker acting on what the advice names — so the
// shape is pinned here, each failure says which part of the rule broke, and
// TestGateHolderRule checks each clause on a package written for it.

import (
	"go/ast"
	"go/parser"
	"go/token"
	"go/types"
	"maps"
	"os"
	"path/filepath"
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
nothing that holds one (reads it, gets it back from a call, or passes a holder
a function it may call back with it, alone or in a composite literal) may take
a func, chan or map parameter, write through a parameter, ban, route, audit,
reload the config or change the document, change the presence or the reports
it reads, take more of the history than its writer, or leave the claim in a
Server field the witness does not read or keep; and package api keeps no
mutable package-level state to leave it in. A change here is a design round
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

// gateRefs is a package's non-test code as a reference graph: every function
// and method (merged by name: the graph over-approximates, which a "never
// reaches" gate may) and the identifiers its declaration mentions — but a
// bare name it binds itself, or one only a method goes by (gateParseDir) —
// with what the holder rule, the read-only rule and the package-state rule
// need besides.
type gateRefs struct {
	funcs map[string]bool // every func and method name
	// plain are the funcs declared without a receiver, methodNames the
	// names declared as a method, and fieldNames every struct field name the
	// package declares, at any depth: what a func value may name (funcValue).
	plain, methodNames, fieldNames map[string]bool
	refs                           map[string]map[string]bool // name → identifiers it mentions
	returns                        map[string]bool            // the names declared with results
	// callbacks maps a function to the functions of the package it calls
	// (inPackage) with a func value (funcValue) as an argument, each of which
	// may call it back.
	callbacks map[string]map[string]bool
	// calls maps a function to the methods it calls, x.m(…) with x not a
	// package: unlike refs, never a variable or a field that shares a
	// method's name.
	calls map[string]map[string]bool
	// wayBack maps a function to its parameters, its receiver included, of
	// func, chan or map type — or a pointer, slice, array or variadic list of
	// one, or a type of the package declared as one — as "name type".
	wayBack map[string][]string
	// paramWrites maps a function to each write it makes through a parameter,
	// its receiver aside (writes, through), as "parameter: expression", and
	// writesAt to the positions of those it writes through, its receiver's
	// (-1) included.
	paramWrites map[string][]string
	writesAt    map[string]map[int]bool
	// hands maps a function to what of its own it may hand back — its
	// receiver (-1) or a parameter (its position) whose value, or a variable
	// set from it, reaches one of its returns (rootedAt, through) — and
	// variadic to the position of its variadic parameter, if it has one.
	hands    map[string]map[int]bool
	variadic map[string]int
	// onServer maps a function to the names it selects on a Server — on its
	// receiver, or on a parameter of type Server or *Server — fields and
	// methods alike; touches to those it names other than to call a method on
	// them (s.f.m(…)): an assignment through one, its address, a field of it,
	// a method value.
	onServer, touches map[string]map[string]bool
	// serverMethods are the methods declared on Server. A method promoted
	// from a type Server embeds is not one: it works on Server state outside
	// the witness, as a field does.
	serverMethods map[string]bool
	// fieldTypes maps each named field of Server to its type's name, a
	// pointer's included ("" for any other type expression).
	fieldTypes map[string]string
	// methods maps a type name to the methods declared on it; recvWrites to
	// those of them that write through their receiver (writes).
	methods, recvWrites map[string]map[string]bool
	// vars maps each package-level variable to the import its declared type
	// or its initialiser's call names (embed for embed.FS, regexp for
	// regexp.MustCompile(…), "" for neither); varUses maps a function, init
	// aside, to what it does to them other than read them.
	vars    map[string]string
	varUses map[string][]gateVarUse
	handler *ast.FuncDecl // Server.Handler; nil in a package without one
}

// gateVarUse is one thing a function does to a package-level variable other
// than read it: a write or its address (method ""), or a call of a method.
type gateVarUse struct{ name, method, text string }

// gateParse is package api's graph.
func gateParse(t *testing.T) gateRefs {
	t.Helper()
	g := gateParseDir(t, ".")
	if g.handler == nil {
		t.Fatal("no Server.Handler in package api; the gate is reading the wrong files")
	}
	return g
}

// gateDecl is a declaration with what reading its names takes: its file's
// import names, and the names it binds itself (gateBound).
type gateDecl struct {
	fd          *ast.FuncDecl
	pkgs, bound map[string]bool
}

// gateParseDir is the graph of the non-test Go files in dir.
func gateParseDir(t *testing.T, dir string) gateRefs {
	t.Helper()
	g := gateRefs{funcs: map[string]bool{}, plain: map[string]bool{}, methodNames: map[string]bool{},
		fieldNames: map[string]bool{}, refs: map[string]map[string]bool{}, returns: map[string]bool{},
		callbacks: map[string]map[string]bool{}, calls: map[string]map[string]bool{}, wayBack: map[string][]string{},
		paramWrites: map[string][]string{}, writesAt: map[string]map[int]bool{},
		hands: map[string]map[int]bool{}, variadic: map[string]int{},
		onServer: map[string]map[string]bool{}, touches: map[string]map[string]bool{},
		serverMethods: map[string]bool{}, fieldTypes: map[string]string{},
		methods: map[string]map[string]bool{}, recvWrites: map[string]map[string]bool{},
		vars: map[string]string{}, varUses: map[string][]gateVarUse{}}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var decls []gateDecl
	named := map[string]ast.Expr{} // the package's type declarations
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, name), nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		pkgs := map[string]bool{}
		for _, imp := range f.Imports {
			pkgs[gateImportName(imp)] = true
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if st, ok := n.(*ast.StructType); ok {
				for _, field := range st.Fields.List {
					for _, n := range field.Names {
						g.fieldNames[n.Name] = true
					}
				}
			}
			return true
		})
		for _, d := range f.Decls {
			switch d := d.(type) {
			case *ast.FuncDecl:
				decls = append(decls, gateDecl{d, pkgs, gateBound(d)})
				g.funcs[d.Name.Name] = true
				if d.Type.Results.NumFields() > 0 {
					g.returns[d.Name.Name] = true
				}
				if ps := d.Type.Params.List; len(ps) > 0 {
					if _, ok := ps[len(ps)-1].Type.(*ast.Ellipsis); ok {
						g.variadic[d.Name.Name] = d.Type.Params.NumFields() - 1
					}
				}
				if d.Recv == nil {
					g.plain[d.Name.Name] = true
					continue
				}
				g.methodNames[d.Name.Name] = true
				recv := gateTypeName(d.Recv.List[0].Type)
				gateAdd(g.methods, recv, d.Name.Name)
				if recv == "Server" {
					g.serverMethods[d.Name.Name] = true
					if d.Name.Name == "Handler" {
						g.handler = d
					}
				}
			case *ast.GenDecl:
				for _, sp := range d.Specs {
					switch sp := sp.(type) {
					case *ast.TypeSpec:
						named[sp.Name.Name] = sp.Type
						if st, ok := sp.Type.(*ast.StructType); ok && sp.Name.Name == "Server" {
							for _, field := range st.Fields.List {
								for _, n := range field.Names {
									g.fieldTypes[n.Name] = gateTypeName(field.Type)
								}
							}
						}
					case *ast.ValueSpec:
						if d.Tok != token.VAR {
							continue
						}
						for i, n := range sp.Names {
							if n.Name == "_" {
								continue
							}
							from := sp.Type
							if from == nil && i < len(sp.Values) {
								if call, ok := sp.Values[i].(*ast.CallExpr); ok {
									from = gateFun(call.Fun)
								}
							}
							g.vars[n.Name] = gateImportOf(from, pkgs)
						}
					}
				}
			}
		}
	}
	// What each function hands back, until nothing changes: it depends on
	// what the functions it calls hand back.
	for changed := true; changed; {
		changed = false
		for _, d := range decls {
			fn := d.fd.Name.Name
			if d.fd.Body == nil || d.fd.Type.Results.NumFields() == 0 {
				continue
			}
			returned := gateReturns(d.fd)
			for pos, p := range gateParams(d.fd) {
				if !g.hands[fn][pos] && slices.ContainsFunc(returned, g.rootedAt(d, p, true)) {
					if g.hands[fn] == nil {
						g.hands[fn] = map[int]bool{}
					}
					g.hands[fn][pos], changed = true, true
				}
			}
		}
	}
	// What each function writes through, by position, its receiver included,
	// until nothing changes: one that hands a parameter to a function of the
	// package that writes through it, or calls a method on it that writes
	// through its receiver, writes through it too (writes).
	for changed := true; changed; {
		changed = false
		for _, d := range decls {
			fn := d.fd.Name.Name
			if d.fd.Body == nil {
				continue
			}
			for pos, p := range gateParams(d.fd) {
				if !g.writesAt[fn][pos] && slices.ContainsFunc(g.writes(d, p, true), gateWrite.isWrite) {
					if g.writesAt[fn] == nil {
						g.writesAt[fn] = map[int]bool{}
					}
					g.writesAt[fn][pos], changed = true, true
				}
			}
		}
	}
	for _, d := range decls {
		fd, pkgs, bound := d.fd, d.pkgs, d.bound
		fn := fd.Name.Name
		ids := g.refs[fn]
		if ids == nil {
			ids = map[string]bool{}
			g.refs[fn] = ids
		}
		server := gateServerNames(fd)
		locals := g.funcLocals(fd, bound, pkgs)
		// methodOn marks each s.f that a method is called on: s.f.m(…); sels
		// each selector's name, a field's or a method's.
		methodOn, sels := map[*ast.SelectorExpr]bool{}, map[*ast.Ident]bool{}
		// isPkg reports whether e is an import's name the declaration does
		// not bind itself.
		isPkg := func(e ast.Expr) bool {
			p, ok := e.(*ast.Ident)
			return ok && pkgs[p.Name] && !bound[p.Name]
		}
		// Every identifier the declaration mentions — receiver, signature and
		// body — but a package's own names (http.Handler, time.Now), which are
		// another package's, and a bare name that is none of the package's
		// functions: one the declaration binds itself (a local named notify),
		// and one only a method goes by, since a bare name never calls a
		// method (the builtin clear, a composite literal's key advice). A
		// selector's name counts as it is.
		for _, n := range []ast.Node{fd.Recv, fd.Type, fd.Body} {
			if n == nil || reflect.ValueOf(n).IsNil() {
				continue
			}
			ast.Inspect(n, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.CallExpr:
					if sel, ok := gateFun(x.Fun).(*ast.SelectorExpr); ok {
						if !isPkg(sel.X) {
							gateAdd(g.calls, fn, sel.Sel.Name)
						}
						if on, ok := sel.X.(*ast.SelectorExpr); ok {
							if p, ok := on.X.(*ast.Ident); ok && server[p.Name] {
								methodOn[on] = true
							}
						}
					}
					if callee := g.inPackage(d, x); callee != "" {
						for _, a := range x.Args {
							if g.funcValue(a, bound, locals, pkgs) {
								gateAdd(g.callbacks, fn, callee)
							}
						}
					}
				case *ast.SelectorExpr:
					if isPkg(x.X) {
						return false
					}
					sels[x.Sel] = true
					if p, ok := x.X.(*ast.Ident); ok && server[p.Name] {
						gateAdd(g.onServer, fn, x.Sel.Name)
						if !methodOn[x] {
							gateAdd(g.touches, fn, x.Sel.Name)
						}
					}
				case *ast.Ident:
					_, isVar := g.vars[x.Name]
					if sels[x] || !bound[x.Name] && (g.plain[x.Name] || isVar || !g.methodNames[x.Name]) {
						ids[x.Name] = true
					}
				}
				return true
			})
		}
		for _, list := range []*ast.FieldList{fd.Recv, fd.Type.Params} {
			if list == nil {
				continue
			}
			for _, field := range list.List {
				if !gateWayBackType(field.Type, named, map[string]bool{}) {
					continue
				}
				names := []string{"_"}
				if len(field.Names) > 0 {
					names = names[:0]
					for _, n := range field.Names {
						names = append(names, n.Name)
					}
				}
				for _, n := range names {
					g.wayBack[fn] = append(g.wayBack[fn], n+" "+types.ExprString(field.Type))
				}
			}
		}
		if fd.Body == nil {
			continue
		}
		params := gateParams(fd)
		for _, pos := range slices.Sorted(maps.Keys(params)) {
			p := params[pos]
			if pos < 0 {
				if slices.ContainsFunc(g.writes(d, p, false), gateWrite.isWrite) {
					gateAdd(g.recvWrites, gateTypeName(fd.Recv.List[0].Type), fn)
				}
				continue
			}
			for _, w := range g.writes(d, p, true) {
				if w.isWrite() {
					g.paramWrites[fn] = append(g.paramWrites[fn], p+": "+w.text)
				}
			}
		}
		if fd.Recv == nil && fn == "init" {
			continue // an initialiser
		}
		for _, v := range slices.Sorted(maps.Keys(g.vars)) {
			if !ids[v] || bound[v] {
				continue
			}
			for _, w := range g.writes(d, v, false) {
				g.varUses[fn] = append(g.varUses[fn], gateVarUse{v, w.method, w.text})
			}
		}
	}
	return g
}

// gateParams are a declaration's named parameters by position, its receiver
// at -1, "_" aside.
func gateParams(fd *ast.FuncDecl) map[int]string {
	out := map[int]string{}
	if fd.Recv != nil && len(fd.Recv.List[0].Names) > 0 {
		if r := fd.Recv.List[0].Names[0].Name; r != "_" {
			out[-1] = r
		}
	}
	pos := 0
	for _, field := range fd.Type.Params.List {
		if len(field.Names) == 0 {
			pos++
		}
		for _, n := range field.Names {
			if n.Name != "_" {
				out[pos] = n.Name
			}
			pos++
		}
	}
	return out
}

// gateReturns is what a declaration may return: each expression a return
// statement of its own (a func literal's aside) returns, and its named
// results.
func gateReturns(fd *ast.FuncDecl) []ast.Expr {
	var out []ast.Expr
	for _, field := range fd.Type.Results.List {
		for _, n := range field.Names {
			out = append(out, n)
		}
	}
	ast.Inspect(fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.FuncLit:
			return false
		case *ast.ReturnStmt:
			out = append(out, x.Results...)
		}
		return true
	})
	return out
}

// gateAdd adds v to the set m[k].
func gateAdd(m map[string]map[string]bool, k, v string) {
	if m[k] == nil {
		m[k] = map[string]bool{}
	}
	m[k][v] = true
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

// gateImportOf is the import a type or a function expression names —
// "regexp" for *regexp.Regexp and regexp.MustCompile — or "" for none.
func gateImportOf(e ast.Expr, pkgs map[string]bool) string {
	if p, ok := e.(*ast.StarExpr); ok {
		e = p.X
	}
	if sel, ok := e.(*ast.SelectorExpr); ok {
		if p, ok := sel.X.(*ast.Ident); ok && pkgs[p.Name] {
			return p.Name
		}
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

// gateBound is every name a declaration binds itself, wherever in it: its
// receiver, type parameters, parameters and results; and in its body each
// := and var name, range variable, and func literal's parameter and result.
// Scope-aware enough for a gate that reads names: a name bound anywhere in
// the declaration is taken for the declaration's own throughout it.
func gateBound(fd *ast.FuncDecl) map[string]bool {
	out := map[string]bool{}
	fields := func(lists ...*ast.FieldList) {
		for _, list := range lists {
			if list == nil {
				continue
			}
			for _, field := range list.List {
				for _, n := range field.Names {
					out[n.Name] = true
				}
			}
		}
	}
	fields(fd.Recv, fd.Type.TypeParams, fd.Type.Params, fd.Type.Results)
	if fd.Body != nil {
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			var names []ast.Expr
			switch x := n.(type) {
			case *ast.AssignStmt:
				if x.Tok == token.DEFINE {
					names = x.Lhs
				}
			case *ast.ValueSpec:
				for _, id := range x.Names {
					names = append(names, id)
				}
			case *ast.RangeStmt:
				if x.Tok == token.DEFINE {
					names = []ast.Expr{x.Key, x.Value}
				}
			case *ast.FuncLit:
				fields(x.Type.Params, x.Type.Results)
			}
			for _, e := range names {
				if id, ok := e.(*ast.Ident); ok {
					out[id.Name] = true
				}
			}
			return true
		})
	}
	delete(out, "_")
	return out
}

// funcLocals are the names a declaration binds to a func value (funcValue):
// f := func(…) {…}, v := T{f: act}, var f = x.act — followed until nothing
// changes, so a func value moved through locals still counts.
func (g gateRefs) funcLocals(fd *ast.FuncDecl, bound, pkgs map[string]bool) map[string]bool {
	out := map[string]bool{}
	if fd.Body == nil {
		return out
	}
	for grew := true; grew; {
		grew = false
		ast.Inspect(fd.Body, func(n ast.Node) bool {
			var lhs, rhs []ast.Expr
			switch x := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = x.Lhs, x.Rhs
			case *ast.ValueSpec:
				for _, id := range x.Names {
					lhs = append(lhs, id)
				}
				rhs = x.Values
			}
			if len(lhs) != len(rhs) {
				return true
			}
			for i, l := range lhs {
				if id, ok := l.(*ast.Ident); ok && bound[id.Name] && !out[id.Name] && g.funcValue(rhs[i], bound, out, pkgs) {
					out[id.Name], grew = true, true
				}
			}
			return true
		})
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

// gateFun is a call's function without its parentheses and its type
// arguments: f for (f)(…) and f[T](…).
func gateFun(e ast.Expr) ast.Expr {
	for {
		switch x := e.(type) {
		case *ast.ParenExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.IndexListExpr:
			e = x.X
		default:
			return e
		}
	}
}

// funcValue reports whether e, an argument of a call, is a func value the
// callee may call back: a func literal; a function of the package named
// without being called, unless the declaration binds that name itself
// (bound) — then only a local it set to a func value (locals) is one; x.m,
// with m a method of the package and no struct field's name; or a composite
// literal, T{…} or &T{…}, with one among its elements, at any depth.
func (g gateRefs) funcValue(e ast.Expr, bound, locals, pkgs map[string]bool) bool {
	switch x := ast.Unparen(e).(type) {
	case *ast.FuncLit:
		return true
	case *ast.Ident:
		if bound[x.Name] {
			return locals[x.Name]
		}
		return g.plain[x.Name]
	case *ast.SelectorExpr:
		if p, ok := x.X.(*ast.Ident); ok && pkgs[p.Name] && !bound[p.Name] {
			return false
		}
		return g.methodNames[x.Sel.Name] && !g.fieldNames[x.Sel.Name]
	case *ast.UnaryExpr:
		return x.Op == token.AND && g.funcValue(x.X, bound, locals, pkgs)
	case *ast.CompositeLit:
		for _, el := range x.Elts {
			if kv, ok := el.(*ast.KeyValueExpr); ok {
				el = kv.Value
			}
			if g.funcValue(el, bound, locals, pkgs) {
				return true
			}
		}
	}
	return false
}

// gateWayBackType reports whether a parameter's type can carry a value back
// to the caller without a result: a func, chan or map type, a pointer, slice,
// array or variadic list of one, or a type of the package declared as one.
func gateWayBackType(e ast.Expr, named map[string]ast.Expr, seen map[string]bool) bool {
	switch x := e.(type) {
	case *ast.FuncType, *ast.ChanType, *ast.MapType:
		return true
	case *ast.ParenExpr:
		return gateWayBackType(x.X, named, seen)
	case *ast.StarExpr:
		return gateWayBackType(x.X, named, seen)
	case *ast.ArrayType:
		return gateWayBackType(x.Elt, named, seen)
	case *ast.Ellipsis:
		return gateWayBackType(x.Elt, named, seen)
	case *ast.Ident:
		if decl, ok := named[x.Name]; ok && !seen[x.Name] {
			seen[x.Name] = true
			return gateWayBackType(decl, named, seen)
		}
	}
	return false
}

// gateWrite is one thing writes found: a call of a method (method set), or
// a write; text is the expression called, written, sent on, cleared, copied
// into or taken the address of.
type gateWrite struct{ method, text string }

// isWrite reports whether w is a write rather than a call of a method.
func (w gateWrite) isWrite() bool { return w.method == "" }

// rootedAt is whether an expression of d's body is rooted at the variable r:
// r itself; a selector, index, slice or dereference of an expression rooted
// at r; a call that may hand back one (callHands: configuredEdgeNode(cfg, n)
// hands back a node of cfg, p.state(name) one of p's, and neither hands back
// n or name) — or a variable the body sets from one (st, ok :=
// p.nodes[name]; for _, st := range p.nodes; st := p.state(name)), a pointer
// in r's state as much as a copy. With through set, &x is rooted at
// whatever x is.
func (g gateRefs) rootedAt(d gateDecl, r string, through bool) func(ast.Expr) bool {
	names := map[string]bool{r: true}
	var rooted func(e ast.Expr) bool
	rooted = func(e ast.Expr) bool {
		for {
			switch x := e.(type) {
			case *ast.Ident:
				return names[x.Name]
			case *ast.SelectorExpr:
				e = x.X
			case *ast.IndexExpr:
				e = x.X
			case *ast.IndexListExpr:
				e = x.X
			case *ast.SliceExpr:
				e = x.X
			case *ast.StarExpr:
				e = x.X
			case *ast.ParenExpr:
				e = x.X
			case *ast.UnaryExpr:
				if !through || x.Op != token.AND {
					return false
				}
				e = x.X
			case *ast.CallExpr:
				return g.callHands(d, x, rooted)
			default:
				return false
			}
		}
	}
	if d.fd.Body == nil {
		return rooted
	}
	for grew := true; grew; {
		grew = false
		ast.Inspect(d.fd.Body, func(n ast.Node) bool {
			var lhs, rhs []ast.Expr
			switch x := n.(type) {
			case *ast.AssignStmt:
				lhs, rhs = x.Lhs, x.Rhs
			case *ast.ValueSpec:
				for _, id := range x.Names {
					lhs = append(lhs, id)
				}
				rhs = x.Values
			case *ast.RangeStmt:
				lhs, rhs = []ast.Expr{x.Key, x.Value}, []ast.Expr{x.X}
			}
			if slices.ContainsFunc(rhs, rooted) {
				for _, l := range lhs {
					if id, ok := l.(*ast.Ident); ok && id.Name != "_" && !names[id.Name] {
						names[id.Name], grew = true, true
					}
				}
			}
			return true
		})
	}
	return rooted
}

// inPackage is the function or method of the package a call in d calls, by
// name — f(…) with f declared without a receiver and not bound by d, x.m(…)
// with m declared as a method and x not an import — or "".
func (g gateRefs) inPackage(d gateDecl, call *ast.CallExpr) string {
	switch f := gateFun(call.Fun).(type) {
	case *ast.Ident:
		if !d.bound[f.Name] && g.plain[f.Name] {
			return f.Name
		}
	case *ast.SelectorExpr:
		if p, ok := f.X.(*ast.Ident); ok && d.pkgs[p.Name] && !d.bound[p.Name] {
			return ""
		}
		if g.methodNames[f.Sel.Name] {
			return f.Sel.Name
		}
	}
	return ""
}

// argPos is the position of fn's parameter that a call's i-th argument
// goes to: i, or the variadic parameter's for each argument from it on.
func (g gateRefs) argPos(fn string, i int) int {
	if v, ok := g.variadic[fn]; ok && i > v {
		return v
	}
	return i
}

// callHands reports whether a call in d may hand back a value it is handed
// that rooted accepts: a function or method of the package (inPackage) what
// hands says it does — its receiver, or the arguments in the positions of
// its parameters that reach a return; of the builtins, append its first
// argument and the rest nothing; any other call (another package's
// function, a method of another package's type, a func value) its receiver
// or any argument.
func (g gateRefs) callHands(d gateDecl, call *ast.CallExpr, rooted func(ast.Expr) bool) bool {
	sel, isSel := gateFun(call.Fun).(*ast.SelectorExpr)
	if fn := g.inPackage(d, call); fn != "" {
		if isSel && g.hands[fn][-1] && rooted(sel.X) {
			return true
		}
		for i, a := range call.Args {
			if g.hands[fn][g.argPos(fn, i)] && rooted(a) {
				return true
			}
		}
		return false
	}
	if f, ok := gateFun(call.Fun).(*ast.Ident); ok && !d.bound[f.Name] {
		switch f.Name {
		case "append":
			return len(call.Args) > 0 && rooted(call.Args[0])
		case "len", "cap", "make", "new", "min", "max", "complex", "real", "imag",
			"copy", "delete", "clear", "close", "panic", "print", "println", "recover":
			return false
		}
	}
	return isSel && rooted(sel.X) || slices.ContainsFunc(call.Args, rooted)
}

// writes lists, in source order, what d's body does through the variable r
// other than read it: an assignment (=, op=), ++, -- or a range that assigns
// to an expression rooted at r (rootedAt); a send on one; delete, clear or
// copy into one; its address; a call that hands one to a function of the
// package in the position of a parameter it writes through (writesAt); and
// each call of a method on one, x.m(…). A new value for a variable set from
// r (st = …) is no write through r.
//
// With through set, only a write through r counts: a new value for r itself
// (r = …, r++) and an address no longer do, and &x counts as x (rootedAt);
// and a call of a method of the package on one is a write when that method
// writes through its receiver (writesAt at -1, by its name).
func (g gateRefs) writes(d gateDecl, r string, through bool) []gateWrite {
	rooted := g.rootedAt(d, r, through)
	// into reports whether writing e writes through r: e is rooted at r and
	// is not a variable itself — or, without through, is r itself.
	into := func(e ast.Expr) bool {
		if id, ok := ast.Unparen(e).(*ast.Ident); ok {
			return !through && id.Name == r
		}
		return rooted(e)
	}
	var out []gateWrite
	write := func(e ast.Expr) { out = append(out, gateWrite{text: types.ExprString(e)}) }
	ast.Inspect(d.fd.Body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if x.Tok != token.DEFINE {
				for _, l := range x.Lhs {
					if into(l) {
						write(l)
					}
				}
			}
		case *ast.IncDecStmt:
			if into(x.X) {
				write(x.X)
			}
		case *ast.SendStmt:
			if rooted(x.Chan) {
				write(x.Chan)
			}
		case *ast.RangeStmt:
			if x.Tok == token.ASSIGN {
				for _, e := range []ast.Expr{x.Key, x.Value} {
					if e != nil && into(e) {
						write(e)
					}
				}
			}
		case *ast.UnaryExpr:
			if !through && x.Op == token.AND && rooted(x.X) {
				write(x)
			}
		case *ast.CallExpr:
			if id, ok := x.Fun.(*ast.Ident); ok && (id.Name == "delete" || id.Name == "clear" || id.Name == "copy") && len(x.Args) > 0 {
				if rooted(x.Args[0]) {
					write(x.Args[0])
				}
			}
			if fn := g.inPackage(d, x); fn != "" {
				// With through set, a method that writes through its receiver
				// writes through what it is called on.
				sel, isSel := gateFun(x.Fun).(*ast.SelectorExpr)
				handed := through && isSel && g.writesAt[fn][-1] && rooted(sel.X)
				for i, a := range x.Args {
					if g.writesAt[fn][g.argPos(fn, i)] && rooted(a) {
						handed = true
						break
					}
				}
				if handed {
					write(x)
				}
			}
			if sel, ok := gateFun(x.Fun).(*ast.SelectorExpr); ok && rooted(sel.X) {
				out = append(out, gateWrite{method: sel.Sel.Name, text: types.ExprString(sel)})
			}
		}
		return true
	})
	return out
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
// with results — the data may come back to it as a value — or passes a holder
// a func value (callbacks) — the data may come back to it through the call. A
// holder that returns nothing could still hand the data back through a
// parameter; waysBack refuses its func, chan and map ones, and paramWritesOf
// every write through one that it reaches.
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
			for callee := range g.callbacks[fn] {
				if holds[callee] {
					holds[fn], changed = true, true
					break
				}
			}
		}
	}
	return holds
}

// gateProblem is one break of a rule: the clause it breaks, where — a
// function, or an entry of a list the rule is given — and what a failure
// says.
type gateProblem struct{ clause, at, text string }

// waysBack lists each holder's parameters of func, chan or map type
// (wayBack), at "holder: parameter type": a holder could hand the claim back
// through one without a result, and holders does not follow that.
func (g gateRefs) waysBack(holds map[string]bool) []gateProblem {
	var out []gateProblem
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		for _, p := range g.wayBack[fn] {
			out = append(out, gateProblem{"way-back", fn + ": " + p,
				fn + ": " + p + ": a holder's func, chan or map parameter hands steering data back without a result, which this gate does not follow."})
		}
	}
	return out
}

// paramWritesOf lists each holder that reaches a function writing through a
// parameter (paramWrites), its receiver aside: a pointer or a slice out
// would hand the claim back without a result, and a write through what the
// caller passed in — the config in force, a stored report — acts on it.
func (g gateRefs) paramWritesOf(holds map[string]bool) []gateProblem {
	var out []gateProblem
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		chain := g.path(fn, func(at string) bool { return len(g.paramWrites[at]) > 0 })
		if chain == nil {
			continue
		}
		at := chain[len(chain)-1]
		out = append(out, gateProblem{"param-write", fn,
			fn + " holds steering data and reaches " + strings.Join(chain, " → ") + ", which writes through its parameter " +
				strings.Join(g.paramWrites[at], ", ") + ": a way to hand the claim back without a result, or to change what its caller passed in."})
	}
	return out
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

// reach is every function some root reaches, the roots included.
func (g gateRefs) reach(roots map[string]bool) map[string]bool {
	out := map[string]bool{}
	for root := range roots {
		g.path(root, func(at string) bool {
			out[at] = true
			return false
		})
	}
	return out
}

// fieldProblems is the field rule over g, for the holders holds:
//
//   - no holder reaches a function that names, on a Server, a field that is
//     neither a method of Server nor one of fields (clause "outside", at the
//     holder), and each of fields is named by a function some holder reaches
//     ("unused", at the field);
//   - shared, some of fields, are read-only to a holder: it reaches no call
//     of a method of their types other than reads ("calls", at the holder)
//     and no function that names one of them other than to call a method on
//     it ("touches", at the holder); and each of reads is declared on one of
//     their types ("undeclared"), writes through neither its receiver nor a
//     variable set from it ("read-writes", at type.method), and is called by
//     a function some holder reaches ("uncalled", at the method).
func (g gateRefs) fieldProblems(holds map[string]bool, fields, shared, reads []string) []gateProblem {
	var out []gateProblem
	reached := g.reach(holds)
	// outside is what at names on a Server that is neither a method of
	// Server nor one of fields.
	outside := func(at string) []string {
		var names []string
		for _, sel := range slices.Sorted(maps.Keys(g.onServer[at])) {
			if !g.serverMethods[sel] && !slices.Contains(fields, sel) {
				names = append(names, sel)
			}
		}
		return names
	}
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		if chain := g.path(fn, func(at string) bool { return len(outside(at)) > 0 }); chain != nil {
			out = append(out, gateProblem{"outside", fn, fn + " holds steering data and reaches Server's " +
				strings.Join(outside(chain[len(chain)-1]), ", ") + " through " + strings.Join(chain, " → ") +
				"; steering data may reach no Server field but " + strings.Join(fields, ", ") + "."})
		}
	}
	for _, f := range fields {
		used := false
		for fn := range reached {
			used = used || g.onServer[fn][f]
		}
		if !used {
			out = append(out, gateProblem{"unused", f, f + " is allowed, but no function a holder reaches names it on a Server: " +
				"an entry nothing uses would let a holder start using that field unnoticed; take it out of the list."})
		}
	}

	var sharedTypes []string
	for _, f := range shared {
		sharedTypes = append(sharedTypes, g.fieldTypes[f])
	}
	readOnly := "to a holder s." + strings.Join(shared, ", s.") + " are read-only, through their types' methods " +
		strings.Join(reads, ", ") + " and nothing else."
	// calls is each call at makes of a method of the shared types outside
	// reads; touches each shared field at names other than to call a method
	// on it.
	calls := func(at string) []string {
		var found []string
		for _, typ := range sharedTypes {
			for _, m := range slices.Sorted(maps.Keys(g.calls[at])) {
				if g.methods[typ][m] && !slices.Contains(reads, m) {
					found = append(found, typ+"."+m)
				}
			}
		}
		return found
	}
	touches := func(at string) []string {
		var found []string
		for _, f := range shared {
			if g.touches[at][f] {
				found = append(found, "s."+f)
			}
		}
		return found
	}
	for _, fn := range slices.Sorted(maps.Keys(holds)) {
		if chain := g.path(fn, func(at string) bool { return len(calls(at)) > 0 }); chain != nil {
			out = append(out, gateProblem{"calls", fn, fn + " holds steering data and reaches " + strings.Join(chain, " → ") +
				", which calls by name " + strings.Join(calls(chain[len(chain)-1]), " and ") + "; " + readOnly})
		}
		if chain := g.path(fn, func(at string) bool { return len(touches(at)) > 0 }); chain != nil {
			out = append(out, gateProblem{"touches", fn, fn + " holds steering data and reaches " + strings.Join(chain, " → ") +
				", which names " + strings.Join(touches(chain[len(chain)-1]), " and ") + " other than to call a method on it; " + readOnly})
		}
	}
	for _, m := range reads {
		declared := false
		for _, typ := range sharedTypes {
			if !g.methods[typ][m] {
				continue
			}
			declared = true
			if g.recvWrites[typ][m] {
				out = append(out, gateProblem{"read-writes", typ + "." + m,
					typ + "." + m + " is listed as a read method of the shared state, but it writes through its receiver."})
			}
		}
		if !declared {
			out = append(out, gateProblem{"undeclared", m, m + " is listed as a read method, but neither " +
				strings.Join(sharedTypes, " nor ") + " declares it; update the list with the code."})
		}
		called := false
		for fn := range reached {
			called = called || g.calls[fn][m]
		}
		if !called {
			out = append(out, gateProblem{"uncalled", m, m + " is listed as a read method, but no function a holder reaches calls it: " +
				"an entry nothing uses would let a holder start calling it unnoticed; take it out of the list."})
		}
	}
	return out
}

// varProblems is the package-state rule over g: no function but init writes
// a package-level variable — assigns to it or through it, or through a
// variable set from it, takes its address, hands it to a function of the
// package that writes through it, or calls a method on it other than one of
// reads, which maps a method to the import of the variables it may be called
// on (MatchString on a regexp.MustCompile var) — at the function; and each
// of reads is called on such a variable by some function ("unused", at the
// method).
func (g gateRefs) varProblems(reads map[string]string) []gateProblem {
	var out []gateProblem
	used := map[string]bool{}
	for _, fn := range slices.Sorted(maps.Keys(g.varUses)) {
		var bad []string
		for _, u := range g.varUses[fn] {
			switch {
			case u.method != "" && reads[u.method] != "" && reads[u.method] == g.vars[u.name]:
				used[u.method] = true
			case u.method != "":
				bad = append(bad, "calls "+u.text)
			default:
				bad = append(bad, "writes "+u.text)
			}
		}
		if len(bad) > 0 {
			out = append(out, gateProblem{"var", fn, fn + " " + strings.Join(bad, ", ") +
				": package api keeps no mutable package-level state — a variable every function reaches is a Server field the field rule cannot see; a method that only reads a regexp or embedded files goes in gateVarReads."})
		}
	}
	for _, m := range slices.Sorted(maps.Keys(reads)) {
		if !used[m] {
			out = append(out, gateProblem{"unused", m, m + " is listed as a read method of a package-level " + reads[m] +
				" variable, but no function calls it on one: an entry nothing uses would let a call start unnoticed; take it out of the list."})
		}
	}
	return out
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
//   - no function that holds steering data (holders: one that reads it, gets
//     it back from a call, or passes a holder a func value it may call back
//     with it) declares a func, chan or map parameter, and none reaches a
//     function that writes through a parameter: ways to hand it back that
//     holders does not follow, and a write through what a caller passed in;
//   - no holder reaches the document's builders or the state the document
//     carries (the lever, the issuance slots and challenges, the clearance
//     keys), the audit trail, the config reload or its hook, the detection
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
	for _, p := range append(g.waysBack(holds), g.paramWritesOf(holds)...) {
		t.Errorf("%s\n%s", p.text, gateI5)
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
// test above follows calls, return values and callbacks, not state: a claim
// could leave the witness through a Server field — a flag a lever reads, a
// channel, a stored func such as the reload hook, a mark in the presence or
// the history the document's builder consults — and be acted on where that
// test does not look. So (fieldProblems):
//
//   - no function that holds steering data reaches a function that names, on
//     a Server, any field but those the witness and the inventory read or
//     keep: the witness's own state, the reports and the presence it judges,
//     the history its events go to, the log and the config — and each of
//     those is named by a function some holder reaches, so an entry nothing
//     uses cannot sit in the list until something does;
//   - of those, the presence, the reports and the history are shared — the
//     polls, the report route and the presence ticker write them, the
//     document's builder and the zones status read them — so they are
//     read-only to a holder: it reaches none of their types' methods but the
//     read ones listed here (writer is how the witness writes its events),
//     each reached by some holder and none writing through its receiver, and
//     no function that names one of the three fields other than to call a
//     method on it (an assignment through one, its address, its fields).
//
// State inside s.edgeSteer is the witness's to grow; a new Server field, or
// a write to the shared state, is a new way out.
func TestGateNoServerFieldCarriesSteering(t *testing.T) {
	g := gateParse(t)
	fields := []string{"edgeSteer", "edgeReports", "edgePresence", "edgeHist", "log", "store"}
	shared := []string{"edgePresence", "edgeReports", "edgeHist"}
	reads := []string{"seen", "alive", "lastTokenOf", "entry", "writer"}
	holds := g.holders()
	for _, want := range []string{"edgeSteerEvaluate", "handleEdgeNodes"} {
		if !holds[want] || !g.onServer[want]["edgeSteer"] {
			t.Fatalf("%s does not hold steering data and name s.edgeSteer by this gate's rule; the gate is reading the wrong shape", want)
		}
	}
	for _, f := range shared {
		if typ := g.fieldTypes[f]; !slices.Contains(fields, f) || len(g.methods[typ]) == 0 {
			t.Fatalf("Server.%s (type %q) is not an allowed field with methods of package api; the gate is reading the wrong shape", f, typ)
		}
	}
	for _, p := range g.fieldProblems(holds, fields, shared, reads) {
		t.Errorf("%s\n%s", p.text, gateI5)
	}
}

// gateVarReads are the methods of a package-level variable that only read
// it, by the import of the variables they may be called on: the ones package
// api calls, and no more.
var gateVarReads = map[string]string{"MatchString": "regexp", "ReadFile": "embed"}

// TestGateNoPackageState: package api keeps no mutable package-level state.
// A package-level variable is a Server field every function reaches and no
// field rule sees — a set of the nodes the advice names, kept there by a
// holder, would let the document's builder or the ACME slot route act on a
// claim with every other gate green. So no function but init assigns to one
// or through one (or through a variable set from one), takes its address,
// hands it to a function of the package that writes through it, or calls a
// method on it other than the read methods of regexp.Regexp and embed.FS
// that package api calls (gateVarReads; each must be called). Initialisers
// are exempt, and a name a declaration binds itself is its own.
func TestGateNoPackageState(t *testing.T) {
	g := gateParse(t)
	for v, from := range map[string]string{"acmeTokenRe": "regexp", "dashboardFS": "embed", "edgeEventKinds": "", "buildVersion": "sync"} {
		if got, ok := g.vars[v]; !ok || got != from {
			t.Fatalf("package var %s: import %q (found %v), want %q; the gate is reading the wrong shape", v, got, ok, from)
		}
	}
	for _, p := range g.varProblems(gateVarReads) {
		t.Errorf("%s\n%s", p.text, gateI5)
	}
}

// gateSynthetic is the graph of a package written for the gate's clauses: a
// claim (steerClaim) and the shapes each clause must and must not see.
func gateSynthetic(t *testing.T) gateRefs {
	t.Helper()
	dir := t.TempDir()
	src := `package syn

import (
	"embed"
	"regexp"
	"sync"
)

var steerClaim = 1

func chain1() int { return steerClaim }
func chain2() int { return chain1() + 1 }
func chain3() int { return chain2() + 1 }
func chain4() int { return chain3() + 1 }
func chain5() int { return chain4() + 1 }
func chain6() int { return chain5() + 1 }
func chain7() int { return chain6() + 1 }
func chain8() int { return chain7() + 1 }

func cut1() int     { return steerClaim }
func cut2()         { _ = cut1() }
func cut3() int     { cut2(); return 0 }
func cut4() int     { return cut3() }

type sinkFn func(int)
type sinks map[string]int
type relay chan int
type thing struct{}

func act(v int)              {}
func (x *thing) act(v int)   {}
func each(fn func(int))      { fn(steerClaim) }
func viaLiteral()            { each(func(v int) { act(v) }) }
func viaFunc()               { each(act) }
func viaMethod(x *thing)     { each(x.act) }
func plain(fn func(int))     { fn(0) }
func viaPlain()              { plain(func(v int) { act(v) }) }
func feed(c chan<- int)      { c <- steerClaim }
func fill(m sinks)           { m["claim"] = steerClaim }
func named(f sinkFn)         { f(steerClaim) }
func many(fs ...func(int))   { fs[0](steerClaim) }
func (r relay) send()        { r <- steerClaim }
func (x *thing) keep() int   { return steerClaim }

// A func value in a composite literal, at any depth, or in a local.
type visitor struct{ each func(int) }
type deep struct{ inner []visitor }

func visit(v visitor)        { v.each(steerClaim) }
func visitAll(d *deep)       { d.inner[0].each(steerClaim) }
func viaStruct()             { visit(visitor{each: act}) }
func viaStructLit()          { visit(visitor{func(v int) { act(v) }}) }
func viaNested()             { visitAll(&deep{inner: []visitor{{each: act}}}) }
func viaLocal()              { v := visitor{each: act}; visit(v) }
func viaLocalFunc()          { f := func(v int) { act(v) }; visit(visitor{each: f}) }
func viaEmpty()              { visit(visitor{}) }

// Names a declaration binds itself, and a struct field's name, are not
// functions of the package, whatever methods share them.
type clock struct{}
type stamp struct{ tick int }

func (clock) now() int          { return 0 }
func (clock) tick() int         { return 0 }
func hand(v int)                { _ = v + steerClaim }
func byLocal()                  { now := 3; hand(now) }
func byParam(now int)           { hand(now) }
func byRange(xs []int)          { for _, now := range xs { hand(now) } }
func byField(st stamp)          { hand(st.tick) }
func byMethodValue(c clock)     { visit(visitor{each: c.now}) }

// Nor is a bare name a method: a local named like a holder with results, or
// the builtin clear beside a method of that name, mentions no holder, and a
// local func named like a holder is no holder called. A local named like an
// import is the declaration's own: a holder called on it is called.
func (x *thing) clear() int     { return steerClaim }
func byResultLocal() int        { keep := 2; return keep }
func byBuiltin()                { m := map[int]int{1: 1}; clear(m) }
func byLocalCallee()            { each := func(fn func(int)) {}; each(act) }
func byShadowedImport() int     { regexp := &thing{}; return regexp.keep() }

// Writes through a parameter.
type node struct{ v int }
type conf struct{ nodes []node }

func find(c *conf, i int) *node { return &c.nodes[i] }
func (c *conf) nth(i int) *node { return &c.nodes[i] }
func pick(i int, cs ...*conf) *conf { return cs[i] }
func fillOut(out *int)          { *out = steerClaim }
func fillSlice(dst []int)       { dst[0] = steerClaim }
func viaAlias(st *node)         { n := st; n.v = steerClaim }
func viaAddr(c *conf)           { p := &c.nodes[0]; p.v = steerClaim }
func viaCall(c *conf)           { find(c, steerClaim).v = 0 }
func viaMethodCall(c *conf)     { c.nth(0).v = steerClaim }
func viaVariadic(a, b *conf)    { pick(1, a, b).nodes = make([]node, steerClaim) }
func helper(c *conf, i int)     { find(c, i).v = i }
func viaHelper(c *conf)         { helper(c, steerClaim) }
func rebind(n int, st *node)    { n = steerClaim; st = &node{}; _ = n + st.v }
func readOnly(st *node) int     { m := len(st.nodesOf()); return st.v + m + steerClaim }
func fresh(c *conf) int         { out := make([]int, len(c.nodes)); out[0] = steerClaim; return out[0] }
func (st *node) nodesOf() []int { return nil }
func (st *node) inc()           { st.v++ }
func viaMethodWrite(st *node)   { st.inc(); _ = steerClaim }
func byLocalWriter() int        { fillOut := steerClaim; return fillOut }

type pres struct{ nodes map[string]*node }

func (p *pres) look(n string) int { st := p.nodes[n]; return st.v }
func (p *pres) count() int        { n := 0; for range p.nodes { n++ }; return n }
func (p *pres) poke(n string)     { st, ok := p.nodes[n]; if ok { st.v = 1 } }
func (p *pres) walk()             { for _, st := range p.nodes { st.v++ } }
func (p *pres) set(n string)      { p.nodes[n] = nil }
func (p *pres) drop(n string)     { delete(p.nodes, n) }
func (p *pres) at(n string) *node { return p.nodes[n] }
func (p *pres) tap(n string)      { p.at(n).v = 1 }
func (p *pres) hide(n string)     { unset(p, n) }
func unset(p *pres, n string)     { p.nodes[n] = nil }

// The field rule: the witness's own state is its to write; pres and
// reports are shared; log is allowed; spare is allowed and unused; other
// is outside.
type witness struct{ advice []int }
type logger struct{}
type reports struct{ byNode map[string]int }

func (l *logger) warn(v int)           {}
func (r *reports) entry(n string) int  { return r.byNode[n] }
func (r *reports) put(n string, v int) { r.byNode[n] = v }

type Server struct {
	witness witness
	pres    *pres
	reports *reports
	log     *logger
	spare   int
	other   map[string]int
}

func (s *Server) judge()        { s.witness.advice = append(s.witness.advice, steerClaim+s.pres.look("a")+s.reports.entry("a")); s.log.warn(0) }
func (s *Server) poked()        { s.pres.poke("a"); _ = steerClaim }
func (s *Server) touchPres()    { s.pres.nodes["a"] = &node{v: steerClaim} }
func (s *Server) callsPut()     { s.reports.put("a", steerClaim) }
func (s *Server) leaks()        { s.other["a"] = steerClaim }
func (s *Server) settle() int   { return s.spare + s.reports.byNode["a"] }

// Package-level state.
var (
	advised sync.Map
	marks   = map[string]bool{}
	tokenRe = regexp.MustCompile("^x$")
	assets  embed.FS
	count   int
)

func (s *Server) noteAdvised()  { advised.Store(steerClaim, true) }
func isAdvised(n string) bool   { _, ok := advised.Load(n); return ok }
func setMark(n string)          { marks[n] = true }
func viaVarAlias()              { m := marks; m["x"] = true }
func bump()                     { count++ }
func addrOf() *int              { return &count }
func lookupMark(n string) bool  { return marks[n] }
func same(m map[string]bool) map[string]bool { return m }
func viaVarCall()               { same(marks)["x"] = true }
func setIn(m map[string]bool, k string) { m[k] = true }
func viaVarHand()               { setIn(marks, "x") }
func shadowMark()               { marks := map[string]bool{}; marks["x"] = true }
func validToken(t string) bool  { return tokenRe.MatchString(t) }
func asset(n string) []byte     { b, _ := assets.ReadFile(n); return b }
func init()                     { marks["boot"] = true }
`
	if err := os.WriteFile(filepath.Join(dir, "syn.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return gateParseDir(t, dir)
}

// gateClauses is each problem as "clause at", sorted.
func gateClauses(ps []gateProblem) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = p.clause + " " + p.at
	}
	sort.Strings(out)
	return out
}

// TestGateHolderRule checks the gate's clauses on a package written for
// them, as package api breaks none of them today:
//
//   - holders: a chain of eight functions with results, the first reading a
//     claim, makes the eighth hold (map order visits them in any order, so a
//     single pass would reach it about once in 5040 runs); a link without
//     results stops the chain; a func value passed to a holder — a func
//     literal, a function, a method value, or one in a composite literal at
//     any depth or in a local — makes the caller hold, while one passed to a
//     function that holds nothing does not, and neither does a local, a
//     parameter, a range variable or a struct field named like a method; nor
//     does a mention of a local named like a holder with results, or of the
//     builtin clear beside a method of that name, or a call of a local func
//     named like a holder, while a holder called on a local named like an
//     import does;
//   - ways back: a holder with a func, chan or map parameter, its receiver
//     included, and a holder reaching a write through a parameter — a
//     pointer or slice out, a variable set from one, its address, what a
//     function, a method or a variadic list hands back of it, a function it
//     is handed to or a method called on it that writes through it — fail,
//     while a new value for a parameter, a read through one, a key or an
//     index a call does not hand back, a function that holds nothing and a
//     local named like a function that writes through a parameter do not;
//   - recvWrites, which keeps a write out of the read methods the field rule
//     allows: a write through the receiver, or through a variable set from
//     it (an entry of a map of pointers, a range over it, what a method of
//     its hands back), or handing it to a function that writes through it,
//     counts; a read does not;
//   - the field rule: a holder that names a field outside the list, names a
//     shared field other than to call a method on it, or calls a method of
//     a shared type outside the read list fails; so do an allowed field no
//     holder reaches, and a read method that writes through its receiver,
//     that no shared type declares, or that no holder reaches;
//   - the package-state rule: a write to a package-level variable, through
//     it or a variable set from it (what a call hands back of it included),
//     its address, handing it to a function that writes through it, or a
//     method call on it other than a listed read fails, from a holder's
//     reach or not — a sync.Map is written and read by its methods alone, so
//     either fails; a read, a listed read method, a local of the same name
//     and an init do not; and a listed read method nothing calls fails.
func TestGateHolderRule(t *testing.T) {
	g := gateSynthetic(t)
	holds := g.holders()
	t.Run("holders", func(t *testing.T) {
		for fn, want := range map[string]bool{
			"chain1": true, "chain2": true, "chain7": true, "chain8": true,
			"cut1": true, "cut2": true, "cut3": false, "cut4": false,
			"each": true, "viaLiteral": true, "viaFunc": true, "viaMethod": true,
			"plain": false, "viaPlain": false,
			"visit": true, "visitAll": true, "viaStruct": true, "viaStructLit": true, "viaNested": true,
			"viaLocal": true, "viaLocalFunc": true, "viaEmpty": false, "byMethodValue": true,
			"hand": true, "byLocal": false, "byParam": false, "byRange": false, "byField": false,
			"byResultLocal": false, "byBuiltin": false, "byLocalCallee": false, "byShadowedImport": true,
		} {
			if holds[fn] != want {
				t.Errorf("holders()[%s] = %v, want %v", fn, holds[fn], want)
			}
		}
	})
	t.Run("ways back", func(t *testing.T) {
		want := []string{
			"param-write feed", "param-write fill", "param-write fillOut", "param-write fillSlice",
			"param-write viaAddr", "param-write viaAlias", "param-write viaCall", "param-write viaHelper",
			"param-write viaMethodCall", "param-write viaMethodWrite", "param-write viaVariadic",
			"way-back each: fn func(int)", "way-back feed: c chan<- int", "way-back fill: m sinks", "way-back many: fs ...func(int)",
			"way-back named: f sinkFn", "way-back send: r relay",
		}
		if got := gateClauses(append(g.waysBack(holds), g.paramWritesOf(holds)...)); !slices.Equal(got, want) {
			t.Errorf("ways back = %q, want %q", got, want)
		}
		// A call hands back what reaches its returns, by position: a key or
		// an index handed to it is not handed back. A method that writes
		// through its receiver writes through what it is called on; one that
		// reads does not.
		for fn, want := range map[string][]string{
			"helper":         {"c: find(c, i).v"},
			"viaHelper":      {"c: helper(c, steerClaim)"},
			"viaVariadic":    {"a: pick(1, a, b).nodes", "b: pick(1, a, b).nodes"},
			"viaMethodWrite": {"st: st.inc()"},
			"readOnly":       nil,
			"tap":            nil,
		} {
			if got := g.paramWrites[fn]; !slices.Equal(got, want) {
				t.Errorf("paramWrites[%s] = %q, want %q", fn, got, want)
			}
		}
	})
	t.Run("receiver writes", func(t *testing.T) {
		if got, want := slices.Sorted(maps.Keys(g.methods["pres"])), []string{"at", "count", "drop", "hide", "look", "poke", "set", "tap", "walk"}; !slices.Equal(got, want) {
			t.Errorf("methods[pres] = %q, want %q", got, want)
		}
		if got, want := slices.Sorted(maps.Keys(g.recvWrites["pres"])), []string{"drop", "hide", "poke", "set", "tap", "walk"}; !slices.Equal(got, want) {
			t.Errorf("recvWrites[pres] = %q, want %q", got, want)
		}
	})
	t.Run("field rule", func(t *testing.T) {
		fields := []string{"witness", "pres", "reports", "log", "spare"}
		shared := []string{"pres", "reports"}
		reads := []string{"look", "entry", "poke", "count", "absent"}
		want := []string{
			"calls callsPut", "outside leaks", "read-writes pres.poke", "touches touchPres",
			"uncalled absent", "uncalled count", "undeclared absent", "unused spare",
		}
		if got := gateClauses(g.fieldProblems(holds, fields, shared, reads)); !slices.Equal(got, want) {
			t.Errorf("field rule = %q, want %q", got, want)
		}
	})
	t.Run("package state", func(t *testing.T) {
		if got, want := g.vars, map[string]string{"steerClaim": "", "advised": "sync", "marks": "", "tokenRe": "regexp", "assets": "embed", "count": ""}; !maps.Equal(got, want) {
			t.Errorf("vars = %v, want %v", got, want)
		}
		reads := map[string]string{"MatchString": "regexp", "ReadFile": "embed", "FindString": "regexp"}
		want := []string{
			"unused FindString",
			"var addrOf", "var bump", "var isAdvised", "var noteAdvised", "var setMark", "var viaVarAlias", "var viaVarCall",
			"var viaVarHand",
		}
		if got := gateClauses(g.varProblems(reads)); !slices.Equal(got, want) {
			t.Errorf("package state = %q, want %q", got, want)
		}
	})
}
