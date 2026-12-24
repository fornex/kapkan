package api

// The console's half of the edge-history contract (E6.7).
//
// console/views2.js reads the three edge-history responses by json key —
// `p.window_seconds`, `s.first_seen`, `e.event_time` — and a missing key in
// JavaScript is `undefined`, not an error: renaming one on the Go side leaves
// every Go gate green while the rps chart flat-lines at zero and the sources
// table renders em dashes. The console is embedded in this binary and shipped
// with it, so the two sides are one release and the field names are an internal
// contract this test writes down.
//
// The lists below are hand-maintained: they are what views2.js and api.js read
// TODAY, not every field the structs carry (the responses deliberately carry
// more — `decided`, `cleared`, `status_2xx` — for an API client that is not
// this console). Adding a field to a struct does not belong here; renaming one
// the console reads does.

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/kapkan-io/kapkan/internal/edge/edgedoc"
	"github.com/kapkan-io/kapkan/internal/storage"
)

func TestConsoleEdgeHistoryContract(t *testing.T) {
	for _, tc := range []struct {
		what   string // where the console reads it
		typ    any
		fields []string
	}{
		{
			"EdgeHistoryDoc (api.js getEdgeHistory)",
			EdgeHistoryDoc{},
			[]string{"available", "zone", "step_seconds", "points"},
		},
		{
			// the two charts and the stats row under them
			"EdgeHistoryPoint (views2.js edgeHistoryCard)",
			storage.EdgeHistoryPoint{},
			[]string{"requests", "window_seconds", "denied", "challenged",
				"would_deny", "would_challenge", "h3_requests", "status_4xx", "status_5xx", "nodes"},
		},
		{
			"EdgeHistorySourcesDoc (api.js getEdgeHistorySources)",
			EdgeHistorySourcesDoc{},
			[]string{"available", "sources"},
		},
		{
			"EdgeSourceAgg (views2.js edgeHistorySourcesCard)",
			storage.EdgeSourceAgg{},
			[]string{"source", "state", "requests", "windows", "nodes", "first_seen", "last_seen"},
		},
		{
			"EdgeEventsDoc (api.js getEdgeEvents)",
			EdgeEventsDoc{},
			[]string{"available", "events"},
		},
		{
			"EdgeEventRow (views2.js edgeEventsCard)",
			storage.EdgeEventRow{},
			[]string{"event_time", "kind", "node", "zone", "detail"},
		},
	} {
		have := jsonKeys(reflect.TypeOf(tc.typ))
		for _, key := range tc.fields {
			if !have[key] {
				t.Errorf("%s: the console reads %q, which is not a json key of this struct any more — console/views2.js and console/api.js read it by name and would silently render nothing",
					tc.what, key)
			}
		}
	}
}

// TestConsoleEdgeLeverContract is the same contract for the lever (E6.8), the
// Edge view's one write.
//
// Two of these names decide whether the control appears at all, so a rename is
// worse here than a blank cell: the button is offered only on a zone whose row
// carries the zones file's own `mode`, and it offers to END rather than to set
// when the row carries a live `override`. Rename either and the console
// quietly stops offering the lever on a fleet that has one — the failure looks
// exactly like the deliberate pre-E6.2 behaviour, which is the one shape no
// gate could tell from a bug.
func TestConsoleEdgeLeverContract(t *testing.T) {
	for _, tc := range []struct {
		what   string
		typ    any
		fields []string
	}{
		{
			// the challenge cell: whether to offer the lever, and what the
			// dialog warns about before it is pulled
			"EdgeZoneStatus (views2.js edgeLeverControl)",
			EdgeZoneStatus{},
			[]string{"zone", "mode", "nodes", "rung_watch_only", "unserved", "override"},
		},
		{
			// the running lever's badge: what it set, until when, and why
			"ChallengeOverride (views2.js edgeLeverLine)",
			edgedoc.ChallengeOverride{},
			[]string{"mode", "until", "reason"},
		},
		{
			"EdgeChallengeLeverRequest (api.js setEdgeChallenge)",
			EdgeChallengeLeverRequest{},
			[]string{"mode", "ttl_seconds", "reason"},
		},
		{
			// the answer captions the success: a lever that only previews must
			// never be reported as one that bites
			"EdgeChallengeLeverResponse (api.js leverCall)",
			EdgeChallengeLeverResponse{},
			[]string{"zone", "mode", "until", "file_mode", "zone_watch_only", "rung_watch_only", "nodes"},
		},
		{
			"EdgeLeverNode (views2.js leverPreviews)",
			EdgeLeverNode{},
			[]string{"name", "alive", "dry_run"},
		},
	} {
		have := jsonKeys(reflect.TypeOf(tc.typ))
		for _, key := range tc.fields {
			if !have[key] {
				t.Errorf("%s: the console reads %q, which is not a json key of this struct any more — console/views2.js and console/api.js read it by name and would silently render nothing",
					tc.what, key)
			}
		}
	}
}

// TestConsoleEdgeSteeringContract is the same contract for the steering
// witness (E7.4): the Request filters view's Requested column and its advice
// banners. A renamed key here does not fail loudly either — the cell renders a
// dash, an unread verdict loses its warning, a lost node's claim stops being
// muted, the banner never appears — so the names the console reads are
// written down.
func TestConsoleEdgeSteeringContract(t *testing.T) {
	for _, tc := range []struct {
		what   string
		typ    any
		fields []string
	}{
		{
			"EdgeNodesDoc (api.js getEdgeNodes)",
			EdgeNodesDoc{},
			[]string{"steer_advice", "steer_unread_after_seconds"},
		},
		{
			// the cell mutes a lost node's claim and dates it by its report
			"EdgeNodeStatus (views2.js edgeNodeSteerCell)",
			EdgeNodeStatus{},
			[]string{"steering", "alive", "reported_at"},
		},
		{
			"EdgeSteerStatus (views2.js edgeNodeSteerCell)",
			EdgeSteerStatus{},
			[]string{"enabled", "stale", "requested", "unread", "consumer", "consumed_at"},
		},
		{
			"EdgeSteerRequest (views2.js edgeNodeSteerCell)",
			EdgeSteerRequest{},
			[]string{"address", "verdict", "reason", "since", "consumed_at"},
		},
		{
			// "read by …" and the Watch-only badge beside it
			"EdgeReportSteerConsumer (views2.js edgeNodeSteerCell)",
			EdgeReportSteerConsumer{},
			[]string{"name", "dry"},
		},
		{
			"EdgeSteerAdvice (views2.js edgeSteerAdviceBanners)",
			EdgeSteerAdvice{},
			[]string{"address", "verdict", "reason", "nodes", "carrying"},
		},
	} {
		have := jsonKeys(reflect.TypeOf(tc.typ))
		for _, key := range tc.fields {
			if !have[key] {
				t.Errorf("%s: the console reads %q, which is not a json key of this struct any more — console/views2.js and console/api.js read it by name and would silently render nothing",
					tc.what, key)
			}
		}
	}
}

// TestConsoleSteerLookupsOwnOnly writes down the console's own-property rule
// for a claim's values, as text: no JavaScript runs in CI. A claim's
// address, verdict and reason are a node's word, passed on by the brain as
// claimed, and a lookup keyed by one that walks the prototype chain renders
// Object.prototype's members — a verdict "constructor" reads
// "function Object() { [native code] }" in its badge, an address "toString"
// gets an unread mark the brain never sent — with every other gate green.
// So:
//
//   - in views2.js STEER_TONE, STEER_RANK and STEER_HINTS are read through
//     own() (a test of membership) and ownGet() alone: each mention of one
//     is its declaration or the map an own() or ownGet() call reads, never a
//     bracket lookup, an alias or the in operator; own() checks
//     hasOwnProperty, ownGet() reads o[k] only when own(o, k) holds, and
//     each is declared once and never assigned;
//   - the maps keyed by a node's word — edgeNodeSteerCell's unread (by
//     address) and edgeSteerAdviceBanners's byKey (by cause) — are made with
//     Object.create(null), never a literal {};
//   - i18n.js's label and labelShort, which label the verdicts and the
//     reasons, read a catalog's enum groups only through own(), which checks
//     hasOwnProperty: neither has a bracket lookup of its own.
func TestConsoleSteerLookupsOwnOnly(t *testing.T) {
	read := func(name string) string {
		path := filepath.Join(consoleDir, name)
		src, err := os.ReadFile(path)
		if err != nil {
			if os.IsNotExist(err) {
				t.Skipf("%s not present — the console cannot be checked from this checkout", path)
			}
			t.Fatalf("read %s: %v", path, err)
		}
		return jsStripComments(string(src))
	}
	// body is the block of the first declaration decl matches, braces
	// included.
	body := func(file, src, decl string) string {
		loc := regexp.MustCompile(decl).FindStringIndex(src)
		if loc == nil {
			t.Fatalf("%s: no %s; update this test with the code", file, decl)
		}
		b := jsBlock(src, loc[1])
		if b == "" {
			t.Fatalf("%s: %s has no body this test can read", file, decl)
		}
		return b
	}

	views := read("views2.js")
	mention := regexp.MustCompile(`\b(STEER_TONE|STEER_RANK|STEER_HINTS)\b`)
	declared, readBy := regexp.MustCompile(`\bvar\s+$`), regexp.MustCompile(`(^|[^.\w$])own(Get)?\(\s*$`)
	read3 := map[string]bool{}
	for i, line := range strings.Split(views, "\n") {
		for _, m := range mention.FindAllStringIndex(line, -1) {
			name, before, after := line[m[0]:m[1]], line[:m[0]], strings.TrimLeft(line[m[1]:], " \t")
			switch {
			case strings.HasPrefix(after, "["):
				t.Errorf("views2.js:%d: a bracket lookup on %s — keyed by a node's word, it walks the prototype chain; read it through own() or ownGet(): %s",
					i+1, name, strings.TrimSpace(line))
			case declared.MatchString(before) && strings.HasPrefix(after, "=") && !strings.HasPrefix(after, "=="):
			case readBy.MatchString(before) && strings.HasPrefix(after, ","):
				read3[name] = true
			default:
				t.Errorf("views2.js:%d: %s is used other than as its declaration or the map an own() or ownGet() call reads — an alias, the in operator or a property walks the prototype chain: %s",
					i+1, name, strings.TrimSpace(line))
			}
		}
	}
	if len(read3) < 3 {
		t.Fatalf("views2.js: own() and ownGet() read %v, want STEER_TONE, STEER_RANK and STEER_HINTS; the test is reading the wrong shape", slices.Sorted(maps.Keys(read3)))
	}
	for _, c := range []struct{ fn, decl, want string }{
		{"own", `\bfunction\s+own\s*\(\s*o\s*,\s*k\s*\)`, "{ return Object.prototype.hasOwnProperty.call(o, k); }"},
		{"ownGet", `\bfunction\s+ownGet\s*\(\s*o\s*,\s*k\s*,\s*dflt\s*\)`, "{ return own(o, k) ? o[k] : dflt; }"},
	} {
		if b := strings.Join(strings.Fields(body("views2.js", views, c.decl)), " "); b != c.want {
			t.Errorf("views2.js: %s's body is %s, want %s", c.fn, b, c.want)
		}
		// One declaration, never assigned: a second own() further in would be
		// the one a lookup there calls.
		if n := len(regexp.MustCompile(`\bfunction\s+`+c.fn+`\s*\(`).FindAllString(views, -1)); n != 1 {
			t.Errorf("views2.js: %d declarations of %s, want one", n, c.fn)
		}
		if m := regexp.MustCompile(`(^|[^.\w$])` + c.fn + `\s*=([^=>]|$)`).FindString(views); m != "" {
			t.Errorf("views2.js: %s is assigned (%q); it has one declaration and nothing else", c.fn, strings.TrimSpace(m))
		}
	}
	for _, c := range []struct{ fn, decl, name string }{
		{"edgeNodeSteerCell", `\bfunction\s+edgeNodeSteerCell\s*\(`, "unread"},
		{"edgeSteerAdviceBanners", `\bfunction\s+edgeSteerAdviceBanners\s*\(`, "byKey"},
	} {
		b := body("views2.js", views, c.decl)
		made := regexp.MustCompile(`\b`+c.name+`\s*=([^=]|$)`).FindAllStringIndex(b, -1)
		if len(made) == 0 {
			t.Errorf("views2.js: %s makes no %s; update this test with the code", c.fn, c.name)
		}
		for _, at := range made {
			rest := strings.TrimLeft(b[at[1]-1:], " \t\n")
			if !strings.HasPrefix(rest, "Object.create(null)") {
				t.Errorf("views2.js: %s makes %s as %.30q, not Object.create(null) — keyed by a node's word, it would find Object.prototype's members", c.fn, c.name, rest)
			}
		}
	}

	i18n := read("i18n.js")
	if own := body("i18n.js", i18n, `\bfunction\s+own\s*\(\s*o\s*,\s*k\s*\)`); !strings.Contains(own, "Object.prototype.hasOwnProperty.call(o, k) ? o[k]") {
		t.Errorf("i18n.js: own() does not read o[k] only when hasOwnProperty.call(o, k): %s", own)
	}
	for _, c := range []struct{ fn, decl string }{
		{"label", `\blabel:\s*function\s*\(`},
		{"labelShort", `\blabelShort:\s*function\s*\(`},
	} {
		b := body("i18n.js", i18n, c.decl)
		if strings.Contains(b, "[") || !strings.Contains(b, "own(") {
			t.Errorf("i18n.js: %s reads a catalog other than through own(): %s", c.fn, b)
		}
	}
}

// jsStripComments returns src without its comments, its string literals
// kept: a scanner, so a "//" inside a string (a URL) is not taken for one. A
// block comment becomes one space and its newlines, and a line comment's
// newline stays, so every line keeps its number.
func jsStripComments(src string) string {
	var b strings.Builder
	for i := 0; i < len(src); {
		switch c := src[i]; {
		case c == '"' || c == '\'' || c == '`':
			j := i + 1
			for ; j < len(src) && src[j] != c; j++ {
				if src[j] == '\\' {
					j++
				}
			}
			j = min(j+1, len(src))
			b.WriteString(src[i:j])
			i = j
		case c == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(src) && src[i+1] == '*':
			end := strings.Index(src[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			b.WriteByte(' ')
			b.WriteString(strings.Repeat("\n", strings.Count(src[i:i+2+end], "\n")))
			i += 2 + end + 2
		default:
			b.WriteByte(c)
			i++
		}
	}
	return b.String()
}

// jsBlock is the block of src that opens at the first '{' at or after from,
// up to its matching '}', braces inside string literals aside; "" when it
// does not close.
func jsBlock(src string, from int) string {
	start := strings.IndexByte(src[from:], '{')
	if start < 0 {
		return ""
	}
	start += from
	depth := 0
	for i := start; i < len(src); i++ {
		switch c := src[i]; c {
		case '"', '\'', '`':
			for i++; i < len(src) && src[i] != c; i++ {
				if src[i] == '\\' {
					i++
				}
			}
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return src[start : i+1]
			}
		}
	}
	return ""
}

// jsonKeys is the set of json names a struct marshals, "-" and unnamed fields
// aside.
func jsonKeys(rt reflect.Type) map[string]bool {
	keys := make(map[string]bool, rt.NumField())
	for i := 0; i < rt.NumField(); i++ {
		name := strings.Split(rt.Field(i).Tag.Get("json"), ",")[0]
		if name != "" && name != "-" {
			keys[name] = true
		}
	}
	return keys
}
