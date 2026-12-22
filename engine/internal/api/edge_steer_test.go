package api

// The steering witness on the brain (E7.4, edge_steer.go): the claim's wire,
// the inventory's reading of it, steer_changed, and the common-cause advice —
// its threshold, its settle after a brain start, the liveness and the
// freshness of what it counts, its damping and its grouping. Then I5's
// behavioural half: a fleet asking its speakers to withdraw an address moves
// nothing the brain owns (the structural half is edge_steer_gate_test.go).

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"
	"github.com/kapkan-io/kapkan/internal/storage"
)

// steerTestVIP is the steered address the tests' nodes claim.
const steerTestVIP = "192.0.2.10"

// steerWriter is the history's recording writer that also counts audit rows:
// a witness that wrote one would have acted.
type steerWriter struct {
	*histWriter
	audits atomic.Int64
}

func (w *steerWriter) WriteAudit(storage.AuditRow) { w.audits.Add(1) }

// ofKind returns the recorded edge events of one kind, in order.
func (w *steerWriter) ofKind(kind string) []storage.EdgeEventRow {
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []storage.EdgeEventRow
	for _, e := range w.events {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out
}

// steerLogBuf is the one log of a fixture's server, engine and mitigator, a
// text line per record; guarded, as a parked poll's goroutine may log beside
// the test's.
type steerLogBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *steerLogBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *steerLogBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// lines returns the log lines that contain every one of subs.
func (b *steerLogBuf) lines(subs ...string) []string {
	var out []string
	for _, line := range strings.Split(b.String(), "\n") {
		keep := line != ""
		for _, s := range subs {
			keep = keep && strings.Contains(line, s)
		}
		if keep {
			out = append(out, line)
		}
	}
	return out
}

// steerFixture is a brain with the edge nodes names: edgeStoreWith's
// kapkan.yaml (the agent, operator and tenant-scoped operator tokens, the
// tenant's hostgroup, edgeZonesOne) plus an unattached data plane, so a
// source block can be seeded; the server built as testServerWithDataplane
// builds it, with one log for the server, the engine and the mitigator, and
// a recording writer. The settle is over: the witness's first evaluation was
// an hour ago.
func steerFixture(t *testing.T, names ...string) (*Server, http.Handler, *steerWriter, *steerLogBuf, *config.Store) {
	t.Helper()
	t.Setenv("TEST_EDGE_AGENT", "agent-secret")
	t.Setenv("TEST_EDGE_OP", "op-secret")
	t.Setenv("TEST_EDGE_OP_SCOPED", "scoped-secret")
	dir := t.TempDir()
	zonesPath := filepath.Join(dir, "zones.yaml")
	if err := os.WriteFile(zonesPath, []byte(edgeZonesOne), 0o600); err != nil {
		t.Fatal(err)
	}
	var nodes strings.Builder
	for _, n := range names {
		nodes.WriteString("    - name: " + n + "\n")
	}
	cfgPath := filepath.Join(dir, "kapkan.yaml")
	yaml := apiYAML +
		"  tokens:\n" +
		"    - { name: agent, token_env: TEST_EDGE_AGENT, role: agent }\n" +
		"    - { name: op, token_env: TEST_EDGE_OP, role: operator }\n" +
		"    - { name: op-scoped, token_env: TEST_EDGE_OP_SCOPED, role: operator, tenant: acme }\n" +
		"hostgroups:\n  - name: acme-web\n    networks: [\"203.0.113.128/25\"]\n    tenant: acme\n" +
		"dataplane:\n  enabled: true\n  interfaces: [\"eth0\"]\n" +
		"\nedge:\n  zones_file: " + zonesPath + "\n  nodes:\n" + nodes.String()
	if err := os.WriteFile(cfgPath, []byte(yaml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	store := config.NewStore(cfgPath, cfg)
	logs := &steerLogBuf{}
	log := slog.New(slog.NewTextHandler(logs, nil))
	mit, err := mitigate.New(store, log, mitigate.WithDataplane(nopDataplane{}))
	if err != nil {
		t.Fatalf("mitigate.New: %v", err)
	}
	s := New(store, engine.New(store, engine.WithLogger(log)), mit, log)
	sw := &steerWriter{histWriter: &histWriter{}}
	s.SetStorageWriter(sw)
	s.edgeSteer.started = time.Now().Add(-time.Hour)
	return s, s.Handler(), sw, logs, store
}

// steerClaim is a report from a node of this release with steering on, its
// block built at at on the node's clock.
func steerClaim(at time.Time, vips ...EdgeReportSteerVIP) EdgeReport {
	return EdgeReport{Version: "1.11.0", Steering: &EdgeReportSteering{Enabled: true, At: at, VIPs: vips}}
}

// steerPost posts rep as node's report with the agent's token: 204 or fail.
func steerPost(t *testing.T, h http.Handler, node string, rep EdgeReport) {
	t.Helper()
	body, err := json.Marshal(rep)
	if err != nil {
		t.Fatal(err)
	}
	if rec := postEdgeReport(h, node, string(body), "agent-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("report from %s = %d %s, want 204", node, rec.Code, rec.Body)
	}
}

// TestEdgeReportSteeringWire pins the claim's keys, which the node, the brain
// and an older brain are written against: the full block, the block of a node
// with steering off, and the consumer's two keys even when they are empty.
func TestEdgeReportSteeringWire(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	full := EdgeReportSteering{
		Enabled: true,
		At:      t0.Add(30 * time.Second),
		Drained: &EdgeReportSteerDrain{Reason: "maintenance", Since: t0},
		VIPs: []EdgeReportSteerVIP{{
			Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused",
			Since: t0, RejoinAt: t0.Add(10 * time.Second), Flaps: 2, ConsumedAt: t0.Add(30 * time.Second),
		}},
		ConsumedAt: t0.Add(30 * time.Second),
		Consumer:   &EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true},
	}
	const want = `{"enabled":true,"at":"2026-12-22T10:00:30Z","drained":{"reason":"maintenance","since":"2026-12-22T10:00:00Z"},` +
		`"vips":[{"address":"192.0.2.10","verdict":"withdraw","reason":"refused","since":"2026-12-22T10:00:00Z",` +
		`"rejoin_at":"2026-12-22T10:00:10Z","flaps":2,"consumed_at":"2026-12-22T10:00:30Z"}],` +
		`"consumed_at":"2026-12-22T10:00:30Z","consumer":{"name":"kapkan-steer-bird","dry":true}}`
	for _, c := range []struct {
		name string
		v    any
		want string
	}{
		{"the full block", full, want},
		{"a node with steering off", EdgeReportSteering{}, `{"enabled":false}`},
		{"a consumer without a name, reading live", EdgeReportSteerConsumer{}, `{"name":"","dry":false}`},
	} {
		got, err := json.Marshal(c.v)
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("%s marshals to\n%s\nwant\n%s", c.name, got, c.want)
		}
	}
	var back EdgeReportSteering
	if err := json.Unmarshal([]byte(want), &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, full) {
		t.Fatalf("the block does not survive a round trip:\n%+v\nwant\n%+v", back, full)
	}
}

// TestEdgeReportSteeringOldBrain: a brain older than E7.4 — EdgeReport
// without its Steering field — decodes a new node's report as the handler
// decodes it (no DisallowUnknownFields) and keeps the rest of it; and this
// brain takes a newer node's report, whose block, entries and neighbours
// carry keys it does not know, storing the ones it does.
func TestEdgeReportSteeringOldBrain(t *testing.T) {
	rt := reflect.TypeOf(EdgeReport{})
	var fields []reflect.StructField
	for i := range rt.NumField() {
		if f := rt.Field(i); f.Name != "Steering" {
			fields = append(fields, f)
		}
	}
	if len(fields) != rt.NumField()-1 {
		t.Fatal("EdgeReport has no Steering field to leave out")
	}
	at := time.Date(2026, 12, 22, 10, 0, 30, 0, time.UTC)
	body, err := json.Marshal(EdgeReport{Version: "1.11.0", DryRun: true, Steering: &EdgeReportSteering{
		Enabled: true, At: at, Drained: &EdgeReportSteerDrain{Reason: "maintenance", Since: at},
		VIPs:       []EdgeReportSteerVIP{{Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Since: at, Flaps: 1, ConsumedAt: at}},
		ConsumedAt: at, Consumer: &EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true},
	}})
	if err != nil {
		t.Fatal(err)
	}
	old := reflect.New(reflect.StructOf(fields))
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(old.Interface()); err != nil {
		t.Fatalf("a brain without the field refuses the new report: %v", err)
	}
	if v := old.Elem().FieldByName("Version").String(); v != "1.11.0" || !old.Elem().FieldByName("DryRun").Bool() {
		t.Fatalf("a brain without the field lost the rest of the report: version %q", v)
	}

	// This brain, a newer node: unknown keys in the block, in an entry, in the
	// drain and the consumer, beside the block — and a verdict and a reason
	// this brain has no name for, which it stores as sent.
	s, h, _, _, _ := steerFixture(t, "e1")
	newer := `{"version":"1.12.0","steering":{"enabled":true,"at":"2026-12-22T10:00:30Z","future":1,` +
		`"drained":{"reason":"maintenance","since":"2026-12-22T10:00:00Z","future":1},` +
		`"vips":[{"address":"192.0.2.10","verdict":"withdraw","reason":"refused","since":"2026-12-22T10:00:00Z","future":1},` +
		`{"address":"192.0.2.11","verdict":"reroute","reason":"elsewhere"}],` +
		`"consumed_at":"2026-12-22T10:00:29Z","consumer":{"name":"kapkan-steer-bird","dry":true,"future":1}},"steering_v2":{}}`
	if rec := postEdgeReport(h, "e1", newer, "agent-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("a newer node's report = %d %s, want 204", rec.Code, rec.Body)
	}
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	want := &EdgeReportSteering{
		Enabled: true, At: t0.Add(30 * time.Second), Drained: &EdgeReportSteerDrain{Reason: "maintenance", Since: t0},
		VIPs: []EdgeReportSteerVIP{
			{Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Since: t0},
			{Address: "192.0.2.11", Verdict: "reroute", Reason: "elsewhere"},
		},
		ConsumedAt: t0.Add(29 * time.Second), Consumer: &EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true},
	}
	e, ok := s.edgeReports.entry("e1")
	if !ok || e.report.Version != "1.12.0" || !reflect.DeepEqual(e.report.Steering, want) {
		t.Fatalf("stored %+v (ok %v), want the known fields %+v", e.report.Steering, ok, want)
	}
}

// TestEdgeReportWithoutSteering: a node older than E7.4 sends no block. Its
// report is taken and shown as before, the inventory reads no steering for
// it, two of its reports write no event, and the advice judges a fleet of
// such nodes without a fault.
func TestEdgeReportWithoutSteering(t *testing.T) {
	s, h, sw, logs, store := steerFixture(t, "e1", "e2")
	s.edgePresence.pollStarted("e1", "agent")
	s.edgePresence.pollStarted("e2", "agent")
	const old = `{"version":"1.10.0","zones_etag":"\"abc\"","terminator":{"kind":"nginx","version":"1.27.3","generation":3,"test_ok":true}}`
	for range 2 {
		for _, n := range []string{"e1", "e2"} {
			if rec := postEdgeReport(h, n, old, "agent-secret"); rec.Code != http.StatusNoContent {
				t.Fatalf("a report without steering from %s = %d %s, want 204", n, rec.Code, rec.Body)
			}
		}
	}
	if k := sw.kinds(); len(k) != 0 {
		t.Fatalf("two identical reports without steering wrote events: %v", k)
	}
	rec := getWith(h, "/api/v1/edge/nodes", "op-secret")
	var doc struct {
		Nodes []map[string]json.RawMessage `json:"nodes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &doc); rec.Code != http.StatusOK || err != nil || len(doc.Nodes) != 2 {
		t.Fatalf("inventory = %d %v: %s", rec.Code, err, rec.Body)
	}
	for _, n := range doc.Nodes {
		if _, ok := n["report"]; !ok {
			t.Errorf("node %s: the report is not shown: %s", n["name"], rec.Body)
		}
		if _, ok := n["steering"]; ok {
			t.Errorf("node %s: a reading of a claim it never made: %s", n["name"], rec.Body)
		}
	}
	s.edgeSteerEvaluate(store.Get(), time.Now())
	if a := s.edgeSteer.advice(); a != nil {
		t.Fatalf("advice over nodes without steering: %+v", a)
	}
	if s.edgeSteer.failed.Load() || len(logs.lines("level=ERROR")) != 0 {
		t.Fatalf("the witness failed on reports without steering:\n%s", logs)
	}
}

// TestEdgeSteerInventory: the inventory's reading of a claim
// (nodes[].steering). Unread is judged on the node's own clock — a node
// years off the brain's is judged as fairly as any — and the reading's
// instants are moved onto the brain's clock, so the console ages them as it
// ages reported_at. Then the reading itself: a consumer without a read time,
// a claim without at, a claim past 64 addresses, and when a claim is stale.
func TestEdgeSteerInventory(t *testing.T) {
	_, h, _, _, _ := steerFixture(t, "e1", "e2")
	at := time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC) // years off the brain's clock
	a, b, c, d := "192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"
	rep := steerClaim(at,
		EdgeReportSteerVIP{Address: a, Verdict: EdgeSteerAnnounce, Reason: "ok", Since: at.Add(-time.Hour), ConsumedAt: at.Add(-29 * time.Second)},
		EdgeReportSteerVIP{Address: b, Verdict: EdgeSteerWithdraw, Reason: "refused", Since: at, ConsumedAt: at.Add(-30 * time.Second)},
		EdgeReportSteerVIP{Address: c, Verdict: EdgeSteerDrain, Reason: "drained", Since: at, ConsumedAt: at.Add(-31 * time.Second)},
		EdgeReportSteerVIP{Address: d, Verdict: EdgeSteerUnknown, Reason: "starting"},
	)
	rep.Steering.ConsumedAt = at.Add(-29 * time.Second)
	rep.Steering.Consumer = &EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true}
	t0 := time.Now()
	steerPost(t, h, "e1", rep)
	t1 := time.Now()
	if rec := postEdgeReport(h, "e2", `{"version":"1.11.0","steering":{"enabled":false}}`, "agent-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("a report with steering off = %d %s", rec.Code, rec.Body)
	}

	rec := getWith(h, "/api/v1/edge/nodes", "op-secret")
	if rec.Code != http.StatusOK {
		t.Fatalf("inventory = %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.Bytes()
	var doc EdgeNodesDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	var raw struct {
		Nodes []struct {
			Name     string          `json:"name"`
			Steering json.RawMessage `json:"steering"`
		} `json:"nodes"`
	}
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	if doc.SteerUnreadAfterSeconds != 30 || !bytes.Contains(body, []byte(`"steer_unread_after_seconds":30`)) {
		t.Errorf("steer_unread_after_seconds = %d, want 30: %s", doc.SteerUnreadAfterSeconds, body)
	}
	if bytes.Contains(body, []byte(`"announced"`)) {
		t.Errorf("the inventory names a key announced; a node only requests: %s", body)
	}
	if len(doc.Nodes) != 2 || len(raw.Nodes) != 2 || doc.Nodes[0].Name != "e1" || raw.Nodes[1].Name != "e2" {
		t.Fatalf("inventory nodes: %s", body)
	}
	st := doc.Nodes[0].Steering
	if st == nil || !st.Enabled || st.Stale || len(st.Requested) != 4 {
		t.Fatalf("e1's reading = %+v, want enabled, fresh, four addresses requested", st)
	}
	for i, v := range rep.Steering.VIPs {
		if r := st.Requested[i]; r.Address != v.Address || r.Verdict != v.Verdict || r.Reason != v.Reason {
			t.Errorf("requested[%d] = %+v, want %s %s %s as claimed", i, r, v.Address, v.Verdict, v.Reason)
		}
	}
	within := func(what string, got, lo, hi time.Time) {
		t.Helper()
		if got.Before(lo) || got.After(hi) {
			t.Errorf("%s = %s, want within [%s, %s]: moved onto the brain's clock", what, got, lo, hi)
		}
	}
	within("a's consumed_at", st.Requested[0].ConsumedAt, t0.Add(-29*time.Second), t1.Add(-29*time.Second))
	within("a's since", st.Requested[0].Since, t0.Add(-time.Hour), t1.Add(-time.Hour))
	within("the speaker's read", st.ConsumedAt, t0.Add(-29*time.Second), t1.Add(-29*time.Second))
	if !st.Requested[3].ConsumedAt.IsZero() || !st.Requested[3].Since.IsZero() {
		t.Errorf("d was never read and has no since: %+v", st.Requested[3])
	}
	if !slices.Equal(st.Unread, []string{c, d}) {
		t.Errorf("unread = %v, want [%s %s]: read 31 s before the claim, and never", st.Unread, c, d)
	}
	if st.Consumer == nil || *st.Consumer != (EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true}) {
		t.Errorf("consumer = %+v, want the claim's", st.Consumer)
	}
	var e1 map[string]json.RawMessage
	if err := json.Unmarshal(raw.Nodes[0].Steering, &e1); err != nil {
		t.Fatal(err)
	}
	if _, ok := e1["stale"]; ok {
		t.Errorf("a fresh claim carries stale: %s", raw.Nodes[0].Steering)
	}
	var reqs []map[string]json.RawMessage
	if err := json.Unmarshal(e1["requested"], &reqs); err != nil || len(reqs) != 4 {
		t.Fatalf("requested: %v %s", err, e1["requested"])
	}
	if _, ok := reqs[3]["consumed_at"]; ok {
		t.Errorf("a never-read address carries consumed_at: %s", e1["requested"])
	}
	if got := string(raw.Nodes[1].Steering); got != `{"enabled":false}` {
		t.Errorf("a node with steering off reads %s, want {\"enabled\":false}", got)
	}

	// The reading itself; the node's clock runs three hours behind.
	recv := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	nodeAt := recv.Add(-3 * time.Hour)
	// A consumer named without a read time shows neither: the console ages
	// consumed_at and must not be handed a name without one.
	got := edgeSteerStatusOf(&EdgeReportSteering{Enabled: true, At: nodeAt,
		VIPs:     []EdgeReportSteerVIP{{Address: steerTestVIP, Verdict: EdgeSteerAnnounce, ConsumedAt: nodeAt}},
		Consumer: &EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true}}, recv, 10*time.Second, recv)
	if got.Consumer != nil || !got.ConsumedAt.IsZero() {
		t.Errorf("a consumer without a read time: %+v %s", got.Consumer, got.ConsumedAt)
	}
	// A claim without at: no offset to move an instant by, so none is shown,
	// and unread goes by whether an address was read at all.
	got = edgeSteerStatusOf(&EdgeReportSteering{Enabled: true,
		VIPs: []EdgeReportSteerVIP{
			{Address: steerTestVIP, Verdict: EdgeSteerAnnounce, Reason: "ok", Since: nodeAt.Add(-time.Hour), ConsumedAt: nodeAt.Add(-time.Hour)},
			{Address: "192.0.2.11", Verdict: EdgeSteerWithdraw, Reason: "refused", Since: nodeAt},
		},
		ConsumedAt: nodeAt.Add(-time.Hour), Consumer: &EdgeReportSteerConsumer{Name: "kapkan-steer-bird"}}, recv, 10*time.Second, recv)
	if got.Consumer != nil || !got.ConsumedAt.IsZero() || len(got.Requested) != 2 {
		t.Errorf("a claim without at: %+v", got)
	}
	for _, r := range got.Requested {
		if !r.Since.IsZero() || !r.ConsumedAt.IsZero() {
			t.Errorf("a claim without at shows an instant: %+v", r)
		}
	}
	if !slices.Equal(got.Unread, []string{"192.0.2.11"}) {
		t.Errorf("a claim without at: unread = %v, want [192.0.2.11] (by presence alone)", got.Unread)
	}
	// Past the 64 addresses a node may steer: the first 64 are read, the rest
	// counted.
	var many []EdgeReportSteerVIP
	for i := range 70 {
		many = append(many, EdgeReportSteerVIP{Address: fmt.Sprintf("198.51.100.%d", i), Verdict: EdgeSteerAnnounce})
	}
	got = edgeSteerStatusOf(&EdgeReportSteering{Enabled: true, At: nodeAt, VIPs: many}, recv, 10*time.Second, recv)
	if len(got.Requested) != 64 || got.Ignored != 6 || len(got.Unread) != 64 || got.Requested[63].Address != "198.51.100.63" {
		t.Errorf("70 addresses: %d requested, %d unread, ignored %d; want 64, 64, 6", len(got.Requested), len(got.Unread), got.Ignored)
	}
	// Stale: a claim stands a minute, or three of its node's report gaps, or
	// — the node's first report here — two minutes.
	claim := &EdgeReportSteering{Enabled: true, At: nodeAt}
	for _, c := range []struct {
		gap, after time.Duration
		stale      bool
	}{
		{10 * time.Second, 60 * time.Second, false},
		{10 * time.Second, 61 * time.Second, true},
		{2 * time.Minute, 6 * time.Minute, false},
		{2 * time.Minute, 6*time.Minute + time.Second, true},
		{0, 2 * time.Minute, false},
		{0, 2*time.Minute + time.Second, true},
	} {
		if st := edgeSteerStatusOf(claim, recv, c.gap, recv.Add(c.after)); st.Stale != c.stale {
			t.Errorf("gap %s, read %s after receipt: stale = %v, want %v", c.gap, c.after, st.Stale, c.stale)
		}
	}
}

// TestEdgeSteerStaysUnscoped: a claim names the fleet's addresses and its
// speakers' state — deployment topology, an unscoped operator's business.
// The inventory and the events stay unscoped, and the zones status, the one
// edge read a tenant-scoped token gets, carries none of it.
func TestEdgeSteerStaysUnscoped(t *testing.T) {
	_, h, _, _, _ := steerFixture(t, "e1")
	if rec := getZones(h, "", "agent-secret", "e1"); rec.Code != http.StatusOK {
		t.Fatalf("poll = %d", rec.Code)
	}
	now := time.Now().UTC()
	rep := steerClaim(now, EdgeReportSteerVIP{Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Since: now, ConsumedAt: now})
	rep.Steering.ConsumedAt = now
	rep.Steering.Consumer = &EdgeReportSteerConsumer{Name: "kapkan-steer-bird"}
	rep.Zones = []EdgeReportZone{window("a.example", now.Add(-5*time.Second), 10)} // merged into the zones status
	steerPost(t, h, "e1", rep)
	// The control: the claim is there to leak.
	if rec := getWith(h, "/api/v1/edge/nodes", "op-secret"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), steerTestVIP) {
		t.Fatalf("the unscoped inventory = %d, without the claim: %s", rec.Code, rec.Body)
	}
	for _, path := range []string{"/api/v1/edge/nodes", "/api/v1/edge/events"} {
		if rec := getWith(h, path, "scoped-secret"); rec.Code != http.StatusForbidden {
			t.Errorf("scoped %s = %d, want 403", path, rec.Code)
		}
	}
	for _, bearer := range []string{"scoped-secret", "op-secret"} {
		rec := getWith(h, "/api/v1/edge/zones/status", bearer)
		if rec.Code != http.StatusOK {
			t.Fatalf("zones status for %s = %d", bearer, rec.Code)
		}
		if bearer == "op-secret" && !strings.Contains(rec.Body.String(), `"nodes_reporting":1`) {
			t.Fatalf("the zones status did not merge e1's report: %s", rec.Body)
		}
		for _, bad := range []string{`"steering"`, `"requested"`, steerTestVIP} {
			if strings.Contains(rec.Body.String(), bad) {
				t.Errorf("zones status for %s carries %s: %s", bearer, bad, rec.Body)
			}
		}
	}
}

// TestEdgeSteerChanged: steer_changed, one event per verdict change between
// two claims of a node, shared by the addresses that made the same change;
// every baseline silent.
func TestEdgeSteerChanged(t *testing.T) {
	t0 := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	t1 := t0.Add(time.Minute)
	const vipA, vipB = steerTestVIP, "192.0.2.11"
	v := func(addr, verdict, reason string, since time.Time) EdgeReportSteerVIP {
		return EdgeReportSteerVIP{Address: addr, Verdict: verdict, Reason: reason, Since: since}
	}
	on := func(vs ...EdgeReportSteerVIP) *EdgeReportSteering {
		return &EdgeReportSteering{Enabled: true, At: t1, VIPs: vs}
	}
	off := &EdgeReportSteering{}
	var fillers []EdgeReportSteerVIP
	for i := range config.MaxSteeringVIPs {
		fillers = append(fillers, v(fmt.Sprintf("198.51.100.%d", i), EdgeSteerAnnounce, "ok", t0))
	}
	at65 := func(last EdgeReportSteerVIP) *EdgeReportSteering { return on(append(slices.Clone(fillers), last)...) }
	announced := v(vipA, EdgeSteerAnnounce, "ok", t0)
	withdrawn := v(vipA, EdgeSteerWithdraw, "refused", t1)
	const oneChange = "address=192.0.2.10 from=announce to=withdraw reason=refused since=2026-12-22T10:01:00Z"
	for _, c := range []struct {
		name      string
		prev, cur *EdgeReportSteering
		details   []string // one per event, in order
	}{
		{"prev nil (a node older than E7.4, or its first report)", nil, on(withdrawn), nil},
		{"cur nil (the node went back to an older release)", on(announced), nil, nil},
		{"identical", on(withdrawn), on(withdrawn), nil},
		{"announce to withdraw", on(announced), on(withdrawn), []string{oneChange}},
		{"two addresses, the same change",
			on(announced, v(vipB, EdgeSteerAnnounce, "ok", t0)),
			on(withdrawn, v(vipB, EdgeSteerWithdraw, "refused", t1)),
			[]string{"addresses=2 from=announce to=withdraw reason=refused: 192.0.2.10,192.0.2.11"}},
		{"two addresses, two changes, in edge.yaml order",
			on(v(vipB, EdgeSteerAnnounce, "ok", t0), announced),
			on(v(vipB, EdgeSteerWithdraw, "refused", t1), v(vipA, EdgeSteerDrain, "drained", t1)),
			[]string{
				"address=192.0.2.11 from=announce to=withdraw reason=refused since=2026-12-22T10:01:00Z",
				"address=192.0.2.10 from=announce to=drain reason=drained since=2026-12-22T10:01:00Z",
			}},
		{"the same verdict entered again", on(v(vipA, EdgeSteerWithdraw, "refused", t0)), on(withdrawn),
			[]string{"address=192.0.2.10 from=withdraw to=withdraw reason=refused since=2026-12-22T10:01:00Z"}},
		{"a reason change inside one verdict", on(v(vipA, EdgeSteerDrain, "new_node", t0)), on(v(vipA, EdgeSteerDrain, "drained", t0)), nil},
		{"unknown without since, then with one", on(v(vipA, EdgeSteerUnknown, "starting", time.Time{})), on(v(vipA, EdgeSteerUnknown, "starting", t1)), nil},
		{"a target added", on(announced), on(announced, v(vipB, EdgeSteerWithdraw, "refused", t1)), nil},
		{"a target removed", on(announced, v(vipB, EdgeSteerAnnounce, "ok", t0)), on(announced), nil},
		{"steering turned off", on(announced), off, nil},
		{"steering turned on", off, on(withdrawn), nil},
		{"a duplicate address, the change first", on(announced), on(withdrawn, announced), []string{oneChange}},
		{"a duplicate address, the change second", on(announced), on(announced, withdrawn), nil},
		{"a duplicate address in the previous claim", on(announced, withdrawn), on(withdrawn), []string{oneChange}},
		{"a change at the 65th address", at65(announced), at65(withdrawn), nil},
	} {
		got := steerChanges("e1", c.prev, c.cur, t1)
		if len(got) != len(c.details) {
			t.Errorf("%s: %d events, want %d: %+v", c.name, len(got), len(c.details), got)
			continue
		}
		for i, e := range got {
			if e.Detail != c.details[i] || e.Node != "e1" || e.Zone != "" || e.Kind != EventSteerChanged || e.EventTime != historyTime(t1) {
				t.Errorf("%s: event %d = %+v, want node e1, no zone, kind %s, detail %q", c.name, i, e, EventSteerChanged, c.details[i])
			}
		}
	}

	// Through the handler, with the history on: the first report is the
	// baseline, a change is one event, the same report again none.
	_, h, sw, _, _ := steerFixture(t, "e1")
	now := time.Now().UTC()
	steerPost(t, h, "e1", steerClaim(now, v(vipA, EdgeSteerAnnounce, "ok", now.Add(-time.Minute))))
	if ev := sw.ofKind(EventSteerChanged); len(ev) != 0 {
		t.Fatalf("the first report wrote steer_changed: %+v", ev)
	}
	out := steerClaim(now, v(vipA, EdgeSteerWithdraw, "refused", now))
	steerPost(t, h, "e1", out)
	if ev := sw.ofKind(EventSteerChanged); len(ev) != 1 || ev[0].Node != "e1" || !strings.HasPrefix(ev[0].Detail, "address=192.0.2.10 from=announce to=withdraw reason=refused") {
		t.Fatalf("announce, then withdraw: %+v, want one steer_changed for e1", ev)
	}
	steerPost(t, h, "e1", out)
	if ev := sw.ofKind(EventSteerChanged); len(ev) != 1 {
		t.Fatalf("the same report again wrote steer_changed: %+v", ev)
	}
}

// TestEdgeSteerAdviceThreshold: the advice's rule over the claims — at least
// two, and at least half, of the nodes whose claims list an address ask to
// take it out for one reason; withdraw and drain count, nothing else does;
// one key per canonical address; each node once; 64 addresses a claim.
func TestEdgeSteerAdviceThreshold(t *testing.T) {
	vip := func(addr, verdict, reason string) EdgeReportSteerVIP {
		return EdgeReportSteerVIP{Address: addr, Verdict: verdict, Reason: reason}
	}
	claim := func(node string, vips ...EdgeReportSteerVIP) edgeSteerClaim {
		return edgeSteerClaim{node: node, steering: &EdgeReportSteering{Enabled: true, VIPs: vips}}
	}
	keyOf := func(addr, verdict, reason string) edgeSteerKey { return edgeSteerKey{addr, verdict, reason} }
	// k of n nodes ask to withdraw for one reason, the rest announce. The
	// claims come in reverse name order, so a sorted node list is the rule's.
	for n := 1; n <= 6; n++ {
		for k := 0; k <= n; k++ {
			var claims []edgeSteerClaim
			for i := range n {
				v := vip(steerTestVIP, EdgeSteerAnnounce, "ok")
				if i < k {
					v = vip(steerTestVIP, EdgeSteerWithdraw, "refused")
				}
				claims = append(claims, claim(fmt.Sprintf("e%d", n-i), v))
			}
			got := steerAdviceOf(claims)
			if want := k >= 2 && 2*k >= n; want != (len(got) == 1) || len(got) > 1 {
				t.Errorf("k=%d of n=%d: advice %+v, want advice %v", k, n, got, want)
				continue
			}
			if len(got) == 0 {
				continue
			}
			var nodes []string
			for j := n - k + 1; j <= n; j++ {
				nodes = append(nodes, fmt.Sprintf("e%d", j))
			}
			want := EdgeSteerAdvice{Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: nodes, Carrying: n}
			if a := got[keyOf(steerTestVIP, EdgeSteerWithdraw, "refused")]; !reflect.DeepEqual(a, want) {
				t.Errorf("k=%d of n=%d: %+v, want %+v", k, n, a, want)
			}
		}
	}
	for _, c := range []struct {
		name   string
		claims []edgeSteerClaim
		want   map[edgeSteerKey]EdgeSteerAdvice
	}{
		{"three reasons, one node each, of four", []edgeSteerClaim{
			claim("e1", vip(steerTestVIP, EdgeSteerWithdraw, "refused")),
			claim("e2", vip(steerTestVIP, EdgeSteerWithdraw, "unbound")),
			claim("e3", vip(steerTestVIP, EdgeSteerWithdraw, "not_tls")),
			claim("e4", vip(steerTestVIP, EdgeSteerAnnounce, "ok")),
		}, nil},
		{"a fleet-wide drain", []edgeSteerClaim{
			claim("e1", vip(steerTestVIP, EdgeSteerDrain, "drained")),
			claim("e2", vip(steerTestVIP, EdgeSteerDrain, "drained")),
			claim("e3", vip(steerTestVIP, EdgeSteerAnnounce, "ok")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf(steerTestVIP, EdgeSteerDrain, "drained"): {
			Address: steerTestVIP, Verdict: EdgeSteerDrain, Reason: "drained", Nodes: []string{"e1", "e2"}, Carrying: 3}}},
		{"one IPv6 address in two spellings", []edgeSteerClaim{
			claim("e1", vip("2001:DB8::1", EdgeSteerWithdraw, "refused")),
			claim("e2", vip("2001:db8::1", EdgeSteerWithdraw, "refused")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf("2001:db8::1", EdgeSteerWithdraw, "refused"): {
			Address: "2001:db8::1", Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 2}}},
		{"an IPv4 address and its mapped form", []edgeSteerClaim{
			claim("e1", vip("::ffff:192.0.2.1", EdgeSteerWithdraw, "refused")),
			claim("e2", vip("192.0.2.1", EdgeSteerWithdraw, "refused")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf("192.0.2.1", EdgeSteerWithdraw, "refused"): {
			Address: "192.0.2.1", Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 2}}},
		{"an address with a zone", []edgeSteerClaim{
			claim("e1", vip("fe80::1%eth0", EdgeSteerWithdraw, "refused")),
			claim("e2", vip("fe80::1", EdgeSteerWithdraw, "refused")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf("fe80::1", EdgeSteerWithdraw, "refused"): {
			Address: "fe80::1", Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 2}}},
		{"the nodes' own verdicts", []edgeSteerClaim{
			claim("e1", vip(EdgeSteerNodeTarget, EdgeSteerWithdraw, "refused")),
			claim("e2", vip(EdgeSteerNodeTarget, EdgeSteerWithdraw, "refused")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf(EdgeSteerNodeTarget, EdgeSteerWithdraw, "refused"): {
			Address: EdgeSteerNodeTarget, Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 2}}},
		{"an address that is none", []edgeSteerClaim{
			claim("e1", vip("bogus", EdgeSteerWithdraw, "refused")),
			claim("e2", vip("bogus", EdgeSteerWithdraw, "refused")),
		}, nil},
		{"one node listing an address twice, beside two announcing", []edgeSteerClaim{
			claim("e1", vip(steerTestVIP, EdgeSteerWithdraw, "refused"), vip(steerTestVIP, EdgeSteerWithdraw, "refused")),
			claim("e2", vip(steerTestVIP, EdgeSteerAnnounce, "ok")),
			claim("e3", vip(steerTestVIP, EdgeSteerAnnounce, "ok")),
		}, nil},
		{"one node listing an address in two spellings, beside two announcing", []edgeSteerClaim{
			claim("e1", vip("192.0.2.1", EdgeSteerWithdraw, "refused"), vip("::ffff:192.0.2.1", EdgeSteerWithdraw, "refused")),
			claim("e2", vip("192.0.2.1", EdgeSteerAnnounce, "ok")),
			claim("e3", vip("192.0.2.1", EdgeSteerAnnounce, "ok")),
		}, nil},
		{"one node listing an address twice, beside one asking", []edgeSteerClaim{
			claim("e1", vip(steerTestVIP, EdgeSteerWithdraw, "refused"), vip(steerTestVIP, EdgeSteerWithdraw, "refused")),
			claim("e2", vip(steerTestVIP, EdgeSteerWithdraw, "refused")),
		}, map[edgeSteerKey]EdgeSteerAdvice{keyOf(steerTestVIP, EdgeSteerWithdraw, "refused"): {
			Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 2}}},
	} {
		if got := steerAdviceOf(c.claims); len(got) != len(c.want) || (len(got) > 0 && !reflect.DeepEqual(got, c.want)) {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
	}
	// Only a way out counts: hold, announce, and names that are not
	// steer's never do.
	for _, verdict := range []string{EdgeSteerUnknown, EdgeSteerAnnounce, "withdrawn", "WITHDRAW"} {
		claims := []edgeSteerClaim{
			claim("e1", vip(steerTestVIP, verdict, "refused")),
			claim("e2", vip(steerTestVIP, verdict, "refused")),
			claim("e3", vip(steerTestVIP, verdict, "refused")),
		}
		if got := steerAdviceOf(claims); len(got) != 0 {
			t.Errorf("three nodes saying %q: advice %+v", verdict, got)
		}
	}
	// A claim's 65th address is past what a node may steer: not counted.
	var fillers []EdgeReportSteerVIP
	for i := range config.MaxSteeringVIPs {
		fillers = append(fillers, vip(fmt.Sprintf("198.51.100.%d", i), EdgeSteerAnnounce, "ok"))
	}
	past := vip(steerTestVIP, EdgeSteerWithdraw, "refused")
	if got := steerAdviceOf([]edgeSteerClaim{
		claim("e1", append(slices.Clone(fillers), past)...),
		claim("e2", append(slices.Clone(fillers), past)...),
	}); len(got) != 0 {
		t.Errorf("the 65th address counted: %+v", got)
	}
	// A long reason is cut to 64 bytes at a rune boundary: 21 three-byte runes.
	long := strings.Repeat("€", 100)
	got := steerAdviceOf([]edgeSteerClaim{
		claim("e1", vip(steerTestVIP, EdgeSteerWithdraw, long)),
		claim("e2", vip(steerTestVIP, EdgeSteerWithdraw, long)),
	})
	if len(got) != 1 {
		t.Fatalf("a long reason: %+v, want one advice", got)
	}
	for k, a := range got {
		if r := a.Reason; len(r) > edgeSteerReasonMax || !utf8.ValidString(r) || r != strings.Repeat("€", 21) || k.reason != r {
			t.Errorf("a %d-byte reason became %q (%d bytes), want the 63-byte rune-boundary cut", len(long), r, len(r))
		}
	}
}

// TestEdgeSteerAdviceLifecycle: an advice is raised once, on the report that
// makes it, as one Warn line and one event; it keeps its since through a
// change of the nodes asking and through a dip and a return within the
// minute; it clears once, a minute after it went unsupported; one shared
// cause on two addresses is one line and one event each way; and with
// storage off the Warn is still written.
func TestEdgeSteerAdviceLifecycle(t *testing.T) {
	const (
		warnMsg = "edge steering advice: most nodes steering an address ask their speakers to take it out for one reason; look for a cause they share (advice only: Kapkan changes nothing)"
		vipB    = "192.0.2.11"
	)
	at := time.Now().UTC()
	claimOf := func(verdict, reason string, addrs ...string) EdgeReport {
		var vs []EdgeReportSteerVIP
		for _, a := range addrs {
			vs = append(vs, EdgeReportSteerVIP{Address: a, Verdict: verdict, Reason: reason, Since: at})
		}
		return steerClaim(at, vs...)
	}
	announce, withdraw := claimOf(EdgeSteerAnnounce, "ok", steerTestVIP), claimOf(EdgeSteerWithdraw, "refused", steerTestVIP)
	parked := func(s *Server, names ...string) {
		for _, n := range names {
			s.edgePresence.pollStarted(n, "agent")
		}
	}
	key := edgeSteerKey{steerTestVIP, EdgeSteerWithdraw, "refused"}
	missing := func(s *Server) time.Time {
		s.edgeSteer.mu.Lock()
		defer s.edgeSteer.mu.Unlock()
		return s.edgeSteer.raised[key].missing
	}
	warns := func(logs *steerLogBuf) []string { return logs.lines("level=WARN", "edge steering advice") }
	clears := func(logs *steerLogBuf) []string { return logs.lines("level=INFO", "edge steering advice cleared") }

	s, h, sw, logs, store := steerFixture(t, "e1", "e2", "e3")
	parked(s, "e1", "e2", "e3")
	steerPost(t, h, "e3", announce)
	steerPost(t, h, "e1", withdraw)
	if a := s.edgeSteer.advice(); a != nil {
		t.Fatalf("raised on one node's word: %+v", a)
	}
	steerPost(t, h, "e2", withdraw)
	adv := s.edgeSteer.advice()
	if len(adv) != 1 || adv[0].Since.IsZero() || !reflect.DeepEqual(adv[0], EdgeSteerAdvice{Address: steerTestVIP, Verdict: EdgeSteerWithdraw,
		Reason: "refused", Nodes: []string{"e1", "e2"}, Carrying: 3, Since: adv[0].Since}) {
		t.Fatalf("advice on e2's report = %+v, want 192.0.2.10 withdraw refused [e1 e2] of 3, since set", adv)
	}
	since := adv[0].Since
	if w := warns(logs); len(w) != 1 || !strings.Contains(w[0], `msg="`+warnMsg+`"`) ||
		!strings.Contains(w[0], "addresses=192.0.2.10 verdict=withdraw reason=refused nodes=e1,e2 withdrawn=2 carrying=3") {
		t.Fatalf("the raise's Warn lines: %q", w)
	}
	if ev := sw.ofKind(EventSteerAdvice); len(ev) != 1 || ev[0].Node != "" || ev[0].Zone != "" ||
		ev[0].Detail != "raised: address=192.0.2.10 verdict=withdraw reason=refused nodes=2/3 e1,e2" {
		t.Fatalf("the raise's events: %+v", ev)
	}
	// e3 joins: the same advice, more nodes, nothing written.
	steerPost(t, h, "e3", withdraw)
	if a := s.edgeSteer.advice(); len(a) != 1 || strings.Join(a[0].Nodes, ",") != "e1,e2,e3" || !a[0].Since.Equal(since) {
		t.Fatalf("after e3 withdrew: %+v, want [e1 e2 e3] since %s", a, since)
	}
	// e1 and e2 recover: unsupported, still in force.
	steerPost(t, h, "e1", announce)
	steerPost(t, h, "e2", announce)
	if a := s.edgeSteer.advice(); len(a) != 1 || !a[0].Since.Equal(since) || missing(s).IsZero() {
		t.Fatalf("unsupported within the minute: %+v (missing %s), want it kept", a, missing(s))
	}
	// e1 is back within the minute: supported again, since unchanged.
	steerPost(t, h, "e1", withdraw)
	if a := s.edgeSteer.advice(); len(a) != 1 || !a[0].Since.Equal(since) || !missing(s).IsZero() {
		t.Fatalf("supported again: %+v (missing %s), want since %s and no mark", a, missing(s), since)
	}
	if len(warns(logs)) != 1 || len(sw.ofKind(EventSteerAdvice)) != 1 {
		t.Fatalf("a change of nodes, a dip and a return wrote: %q %+v", warns(logs), sw.ofKind(EventSteerAdvice))
	}
	steerPost(t, h, "e1", announce)
	now := time.Now()
	cfg := store.Get()
	s.edgeSteerEvaluate(cfg, now.Add(59*time.Second))
	if a := s.edgeSteer.advice(); len(a) != 1 || len(clears(logs)) != 0 {
		t.Fatalf("59 s unsupported: %+v, want still in force", a)
	}
	s.edgeSteerEvaluate(cfg, now.Add(61*time.Second))
	if a := s.edgeSteer.advice(); a != nil {
		t.Fatalf("a minute unsupported: %+v, want cleared", a)
	}
	if c := clears(logs); len(c) != 1 || !strings.Contains(c[0], "addresses=192.0.2.10 verdict=withdraw reason=refused") {
		t.Fatalf("the clear's Info lines: %q", c)
	}
	if ev := sw.ofKind(EventSteerAdvice); len(ev) != 2 || ev[1].Node != "" || ev[1].Detail != "cleared: address=192.0.2.10 verdict=withdraw reason=refused" {
		t.Fatalf("the clear's events: %+v", ev)
	}
	s.edgeSteerEvaluate(cfg, now.Add(61*time.Second))
	s.edgeSteerEvaluate(cfg, now.Add(61*time.Second))
	// An evaluation that took the lock late judges the later instant.
	s.edgeSteerEvaluate(cfg, now)
	if len(warns(logs)) != 1 || len(clears(logs)) != 1 || len(sw.ofKind(EventSteerAdvice)) != 2 {
		t.Fatalf("evaluations after the clear wrote: %q %+v", logs.lines("edge steering advice"), sw.ofKind(EventSteerAdvice))
	}
	s.edgeSteer.mu.Lock()
	last := s.edgeSteer.last
	s.edgeSteer.mu.Unlock()
	if !last.Equal(now.Add(61 * time.Second)) {
		t.Fatalf("last = %s after an evaluation at an earlier instant, want %s", last, now.Add(61*time.Second))
	}

	// One shared cause on two addresses: one line and one event each way.
	s2, h2, sw2, logs2, store2 := steerFixture(t, "e1", "e2", "e3")
	parked(s2, "e1", "e2", "e3")
	steerPost(t, h2, "e3", claimOf(EdgeSteerAnnounce, "ok", steerTestVIP, vipB))
	steerPost(t, h2, "e1", claimOf(EdgeSteerWithdraw, "refused", steerTestVIP, vipB))
	steerPost(t, h2, "e2", claimOf(EdgeSteerWithdraw, "refused", steerTestVIP, vipB))
	if a := s2.edgeSteer.advice(); len(a) != 2 || a[0].Address != steerTestVIP || a[1].Address != vipB {
		t.Fatalf("two addresses: advice %+v, want one per address", a)
	}
	if w := warns(logs2); len(w) != 1 || !strings.Contains(w[0], "addresses=192.0.2.10,192.0.2.11 verdict=withdraw reason=refused nodes=e1,e2 withdrawn=2 carrying=3") {
		t.Fatalf("two addresses, one cause: Warn lines %q", w)
	}
	if ev := sw2.ofKind(EventSteerAdvice); len(ev) != 1 || ev[0].Detail != "raised: addresses=2 verdict=withdraw reason=refused nodes=2/3 e1,e2: 192.0.2.10,192.0.2.11" {
		t.Fatalf("two addresses, one cause: events %+v", ev)
	}
	steerPost(t, h2, "e1", claimOf(EdgeSteerAnnounce, "ok", steerTestVIP, vipB))
	s2.edgeSteerEvaluate(store2.Get(), time.Now().Add(61*time.Second))
	if c := clears(logs2); len(c) != 1 || !strings.Contains(c[0], "addresses=192.0.2.10,192.0.2.11 verdict=withdraw reason=refused") || s2.edgeSteer.advice() != nil {
		t.Fatalf("two addresses cleared: Info lines %q, advice %+v", c, s2.edgeSteer.advice())
	}
	if ev := sw2.ofKind(EventSteerAdvice); len(ev) != 2 || ev[1].Detail != "cleared: addresses=2 verdict=withdraw reason=refused: 192.0.2.10,192.0.2.11" {
		t.Fatalf("two addresses cleared: events %+v", ev)
	}

	// Storage off: no event to write, the Warn all the same.
	s3, h3, sw3, logs3, _ := steerFixture(t, "e1", "e2")
	s3.SetStorageWriter(nil)
	parked(s3, "e1", "e2")
	steerPost(t, h3, "e1", withdraw)
	steerPost(t, h3, "e2", withdraw)
	if len(s3.edgeSteer.advice()) != 1 || len(warns(logs3)) != 1 || len(sw3.kinds()) != 0 {
		t.Fatalf("storage off: advice %+v, Warn lines %q, events %v; want the advice and its Warn", s3.edgeSteer.advice(), warns(logs3), sw3.kinds())
	}
}

// TestEdgeSteerAdviceSettleAndLiveness: after a brain start the witness
// judges nothing until every configured node has reported and 30 s have
// passed, or two minutes have; it counts alive nodes only, claims that still
// stand only, and claims with steering on only; and the presence ticker
// judges too.
func TestEdgeSteerAdviceSettleAndLiveness(t *testing.T) {
	at := time.Now().UTC()
	withdraw := steerClaim(at, EdgeReportSteerVIP{Address: steerTestVIP, Verdict: EdgeSteerWithdraw, Reason: "refused", Since: at})
	announce := steerClaim(at, EdgeReportSteerVIP{Address: steerTestVIP, Verdict: EdgeSteerAnnounce, Reason: "ok", Since: at})
	fresh := func(names ...string) (*Server, http.Handler, *steerLogBuf, *config.Config) {
		s, h, _, logs, store := steerFixture(t, names...)
		for _, n := range names {
			s.edgePresence.pollStarted(n, "agent")
		}
		return s, h, logs, store.Get()
	}
	startedOf := func(s *Server) time.Time {
		s.edgeSteer.mu.Lock()
		defer s.edgeSteer.mu.Unlock()
		return s.edgeSteer.started
	}
	unsupported := func(s *Server) bool {
		s.edgeSteer.mu.Lock()
		defer s.edgeSteer.mu.Unlock()
		return !s.edgeSteer.raised[edgeSteerKey{steerTestVIP, EdgeSteerWithdraw, "refused"}].missing.IsZero()
	}
	warns := func(logs *steerLogBuf) int { return len(logs.lines("level=WARN", "edge steering advice")) }
	clears := func(logs *steerLogBuf) int { return len(logs.lines("level=INFO", "edge steering advice cleared")) }

	// A brain start: two of three nodes report; the third never does.
	s, h, logs, cfg := fresh("e1", "e2", "e3")
	s.edgeSteer.started = time.Time{}
	steerPost(t, h, "e1", withdraw) // the first evaluation: the settle starts
	steerPost(t, h, "e2", withdraw)
	started := startedOf(s)
	if started.IsZero() || s.edgeSteer.advice() != nil || warns(logs) != 0 {
		t.Fatalf("judged inside the settle: started %s, advice %+v", started, s.edgeSteer.advice())
	}
	s.edgeSteerEvaluate(cfg, started.Add(31*time.Second))
	if s.edgeSteer.advice() != nil || warns(logs) != 0 {
		t.Fatalf("judged at 31 s with e3 never reported: %+v", s.edgeSteer.advice())
	}
	s.edgeSteerEvaluate(cfg, started.Add(edgeSteerSettleMax))
	if a := s.edgeSteer.advice(); len(a) != 1 || a[0].Carrying != 2 || warns(logs) != 1 {
		t.Fatalf("at two minutes: %+v, want raised over e1 and e2 (their first reports still stand)", a)
	}

	// Every node has reported: settled 30 s after the first evaluation; then
	// a node that stops polling stops counting, at the ticker's tick.
	s, h, logs, cfg = fresh("e1", "e2", "e3")
	s.edgeSteer.started = time.Time{}
	steerPost(t, h, "e1", withdraw)
	steerPost(t, h, "e2", withdraw)
	steerPost(t, h, "e3", announce)
	started = startedOf(s)
	s.edgeSteerEvaluate(cfg, started.Add(29*time.Second))
	if s.edgeSteer.advice() != nil {
		t.Fatalf("judged at 29 s: %+v", s.edgeSteer.advice())
	}
	s.edgeSteerEvaluate(cfg, started.Add(31*time.Second))
	if a := s.edgeSteer.advice(); len(a) != 1 || a[0].Carrying != 3 {
		t.Fatalf("at 31 s, every node reported: %+v, want raised, carrying 3", a)
	}
	s.edgePresence.pollEnded("e1")
	s.edgePresenceTick(cfg, started.Add(51*time.Second)) // e1 seen 51 s ago, stale_after 15 s: lost
	if a := s.edgeSteer.advice(); len(a) != 1 || !unsupported(s) {
		t.Fatalf("e1 lost: %+v, want the advice kept, unsupported", a)
	}
	s.edgePresenceTick(cfg, started.Add(112*time.Second))
	if a := s.edgeSteer.advice(); a != nil || clears(logs) != 1 {
		t.Fatalf("a minute after e1 was lost: %+v, want cleared once by the tick", a)
	}

	// A node whose reports stop while it polls: its claim goes stale and
	// stops counting.
	s, h, logs, cfg = fresh("e1", "e2")
	steerPost(t, h, "e1", withdraw)
	steerPost(t, h, "e2", withdraw)
	steerPost(t, h, "e2", withdraw) // e2's gap is known: its claim stands a minute
	if len(s.edgeSteer.advice()) != 1 {
		t.Fatalf("not raised: %+v", s.edgeSteer.advice())
	}
	now := time.Now()
	r1, _ := s.edgeReports.entry("e1")
	r2, _ := s.edgeReports.entry("e2")
	if edgeSteerStatusOf(r1.report.Steering, r1.at, r1.gap, now.Add(61*time.Second)).Stale ||
		!edgeSteerStatusOf(r2.report.Steering, r2.at, r2.gap, now.Add(61*time.Second)).Stale {
		t.Fatal("at 61 s e2's claim (a known gap) is stale and e1's (a first report) is not")
	}
	s.edgeSteerEvaluate(cfg, now.Add(61*time.Second))
	if a := s.edgeSteer.advice(); len(a) != 1 || !unsupported(s) {
		t.Fatalf("e2's claim stale: %+v, want the advice kept, unsupported", a)
	}
	s.edgeSteerEvaluate(cfg, now.Add(122*time.Second))
	if a := s.edgeSteer.advice(); a != nil || clears(logs) != 1 {
		t.Fatalf("a minute after e2's claim went stale: %+v, want cleared", a)
	}

	// A node with steering off steers nothing, whatever else its block says.
	s, h, _, _ = fresh("e1", "e2", "e3")
	if rec := postEdgeReport(h, "e3", `{"version":"1.11.0","steering":{"enabled":false}}`, "agent-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("steering off = %d", rec.Code)
	}
	steerPost(t, h, "e1", withdraw)
	steerPost(t, h, "e2", withdraw)
	if a := s.edgeSteer.advice(); len(a) != 1 || a[0].Carrying != 2 {
		t.Fatalf("e3 with steering off: %+v, want raised, carrying 2", a)
	}
	off := `{"version":"1.11.0","steering":{"enabled":false,"vips":[{"address":"192.0.2.10","verdict":"announce","reason":"ok"}]}}`
	if rec := postEdgeReport(h, "e3", off, "agent-secret"); rec.Code != http.StatusNoContent {
		t.Fatalf("steering off, listing the address = %d", rec.Code)
	}
	if a := s.edgeSteer.advice(); len(a) != 1 || a[0].Carrying != 2 {
		t.Fatalf("e3 off but listing the address: %+v, want carrying 2", a)
	}
}

// TestEdgeSteerWitnessFault: a fault while judging — here a nil config,
// after the settle — never reaches the caller (the presence ticker recovers
// nothing), is logged once however often it recurs, and lets go of the
// witness's lock.
func TestEdgeSteerWitnessFault(t *testing.T) {
	s, _, _, logs, _ := steerFixture(t, "e1")
	s.edgeSteer.settled = true
	// On a goroutine of their own, so a lock left held fails here instead of
	// hanging the test in the second evaluation.
	faulted := make(chan any, 1)
	go func() {
		defer func() { faulted <- recover() }()
		now := time.Now()
		s.edgeSteerEvaluate(nil, now)
		s.edgeSteerEvaluate(nil, now)
	}()
	select {
	case r := <-faulted:
		if r != nil {
			t.Fatalf("a fault in the witness reached its caller: %v", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the second evaluation blocked: the first left the witness's lock held")
	}
	if l := logs.lines("level=ERROR", "edge steering witness failed"); len(l) != 1 || !strings.Contains(l[0], "panic=") || !strings.Contains(l[0], "stack=") {
		t.Fatalf("the fault's Error lines: %q, want one with its panic and stack", l)
	}
	done := make(chan []EdgeSteerAdvice, 1)
	go func() { done <- s.edgeSteer.advice() }()
	select {
	case a := <-done:
		if a != nil {
			t.Fatalf("advice after a fault: %+v", a)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("advice() blocked: the failed evaluation left the witness's lock held")
	}
}

// TestSteerWithdrawnFleetMovesNothing is I5's behavioural half on the brain:
// over seeded state — a ban, a source block, a lever override, an ACME slot —
// a fleet that asks its speakers to withdraw an address raises the advice
// and moves nothing: not the zone document (a parked poll stays parked and
// ends 304), not the bans (the brain's only BGP paths: blackhole routes and
// FlowSpec rules), not the source blocks, not the audit trail; and no log
// line but the advice's names the address.
func TestSteerWithdrawnFleetMovesNothing(t *testing.T) {
	s, h, sw, logs, _ := steerFixture(t, "e1", "e2")
	t.Cleanup(func() { s.quitOnce.Do(func() { close(s.quit) }) }) // never leave a hold parked
	for _, n := range []string{"e1", "e2"} {
		if rec := getZones(h, "", "agent-secret", n); rec.Code != http.StatusOK {
			t.Fatalf("poll %s = %d", n, rec.Code)
		}
	}
	// What a witness that acted would move, seeded through the routes.
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.50"}`, "op-secret", "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("ban = %d %s", rec.Code, rec.Body)
	}
	if rec := reqWith(h, http.MethodPost, "/api/v1/dataplane/sources", `{"victim":"203.0.113.10","source":"198.51.100.7","ttl_seconds":300,"reason":"seed"}`, "op-secret", "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("source block = %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(h, "/api/v1/edge/zones/a.example/challenge", `{"mode":"manual","ttl_seconds":600}`, "op-secret"); rec.Code != http.StatusOK {
		t.Fatalf("lever = %d %s", rec.Code, rec.Body)
	}
	if rec := postJSON(h, "/api/v1/edge/nodes/e1/acme/slot", `{"zone":"a.example"}`, "agent-secret"); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"granted":true`) {
		t.Fatalf("slot = %d %s", rec.Code, rec.Body)
	}
	node1, bare := getZones(h, "", "agent-secret", "e1"), getZones(h, "", "op-secret", "")
	if node1.Code != http.StatusOK || bare.Code != http.StatusOK {
		t.Fatalf("documents = %d, %d", node1.Code, bare.Code)
	}
	if !strings.Contains(node1.Body.String(), `"challenge_override"`) || !strings.Contains(node1.Body.String(), `"issuance_grants":[{"zone":"a.example","node":"e1"`) {
		t.Fatalf("e1's document lacks the seeded lever or slot: %s", node1.Body)
	}
	bans, blocks, audits := s.mit.Snapshot(), s.mit.SourceBlocks(), sw.audits.Load()
	if len(bans) != 1 || len(blocks) != 1 || audits == 0 {
		t.Fatalf("seeded: %d bans, %d source blocks, %d audit rows", len(bans), len(blocks), audits)
	}

	s.rulesHold = 30 * time.Second // far beyond every assertion below
	parked := make(chan int, 1)
	go func() { parked <- getZones(h, node1.Header().Get("ETag"), "agent-secret", "e1").Code }()
	waitEdgeHolds(t, s, 1)
	at := time.Now().UTC()
	for _, v := range []struct{ verdict, reason string }{{EdgeSteerAnnounce, "ok"}, {EdgeSteerWithdraw, "refused"}} {
		for _, n := range []string{"e1", "e2"} {
			steerPost(t, h, n, steerClaim(at, EdgeReportSteerVIP{Address: steerTestVIP, Verdict: v.verdict, Reason: v.reason, Since: at, ConsumedAt: at}))
		}
	}
	if n := heldEdgePolls(s); n != 1 {
		t.Fatalf("held polls after the reports = %d, want 1: something woke the parked poll", n)
	}
	s.quitOnce.Do(func() { close(s.quit) })
	select {
	case code := <-parked:
		if code != http.StatusNotModified {
			t.Fatalf("the parked poll ended %d, want a verified 304", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the parked poll did not end on quit")
	}
	doc, code := getEdgeNodes(h, "op-secret")
	if code != http.StatusOK || len(doc.SteerAdvice) != 1 || strings.Join(doc.SteerAdvice[0].Nodes, ",") != "e1,e2" || doc.SteerAdvice[0].Carrying != 2 {
		t.Fatalf("advice = %+v (%d), want e1,e2 of 2", doc.SteerAdvice, code)
	}
	for _, c := range []struct {
		name     string
		got, was *httptest.ResponseRecorder
	}{
		{"e1's document", getZones(h, "", "agent-secret", "e1"), node1},
		{"the whole document", getZones(h, "", "op-secret", ""), bare},
	} {
		if c.got.Code != http.StatusOK || c.got.Header().Get("ETag") != c.was.Header().Get("ETag") || c.got.Body.String() != c.was.Body.String() {
			t.Errorf("%s moved: %d %s\n%s\nwas %s\n%s", c.name, c.got.Code, c.got.Header().Get("ETag"), c.got.Body, c.was.Header().Get("ETag"), c.was.Body)
		}
		if strings.Contains(c.got.Body.String(), steerTestVIP) {
			t.Errorf("%s names the steered address: %s", c.name, c.got.Body)
		}
	}
	if !reflect.DeepEqual(s.mit.Snapshot(), bans) || !reflect.DeepEqual(s.mit.SourceBlocks(), blocks) {
		t.Fatalf("the bans or source blocks moved:\n%+v\n%+v", s.mit.Snapshot(), s.mit.SourceBlocks())
	}
	if n := sw.audits.Load(); n != audits {
		t.Fatalf("audit rows %d → %d: the witness acted", audits, n)
	}
	named := logs.lines(steerTestVIP)
	if len(named) == 0 {
		t.Fatalf("no log line names the address: the advice's Warn is missing:\n%s", logs)
	}
	for _, line := range named {
		if !strings.Contains(line, "edge steering advice") {
			t.Errorf("a log line names the steered address: %s", line)
		}
	}
}
