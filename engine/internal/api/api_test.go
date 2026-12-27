package api

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/flow"
	"github.com/kapkan-io/kapkan/internal/mitigate"
	"github.com/kapkan-io/kapkan/internal/storage"

	"log/slog"
	"net/netip"
)

const apiYAML = `
listen:
  netflow: ":2055"
sampling:
  default_rate: 1000
networks:
  - "203.0.113.0/24"
protected_whitelist:
  - "203.0.113.1"
thresholds:
  pps: 80000
  mbps: 1000
  flows_per_sec: 35000
ban:
  ttl_seconds: 600
  unban_hysteresis_seconds: 120
  max_active_bans: 50
bgp:
  local_asn: 65001
  router_id: "10.0.0.1"
  next_hop: "192.0.2.1"
  community: "65000:666"
  neighbors:
    - address: "10.0.0.254"
      remote_asn: 65000
notify: {}
api:
  listen: "127.0.0.1:8080"
`

func testServer(t *testing.T, store *config.Store) *Server {
	t.Helper()
	log := slog.New(slog.NewTextHandler(testWriter{t}, nil))
	eng := engine.New(store, engine.WithLogger(log))
	mit, err := mitigate.New(store, log)
	if err != nil {
		t.Fatalf("mitigate.New: %v", err)
	}
	return New(store, eng, mit, log)
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Logf("%s", strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func storeFromYAML(t *testing.T, yaml string) *config.Store {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return config.NewStore("", cfg)
}

func do(t *testing.T, h http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	// Real clients (and the dashboard) POST JSON; the CSRF guard requires
	// it, so the default test request mirrors that.
	if method == http.MethodPost {
		r.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

type fakeQuerier struct {
	pts       []storage.TrafficPoint
	err       error
	gotKey    string
	gotFrom   time.Time
	gotTo     time.Time
	gotStep   int
	auditRows []storage.AuditRow
	auditErr  error
	gotAudit  storage.AuditFilter
}

func (f *fakeQuerier) QueryTraffic(_ context.Context, key string, from, to time.Time, step int) ([]storage.TrafficPoint, error) {
	f.gotKey, f.gotFrom, f.gotTo, f.gotStep = key, from, to, step
	return f.pts, f.err
}

func (f *fakeQuerier) QueryAudit(_ context.Context, filter storage.AuditFilter) ([]storage.AuditRow, error) {
	f.gotAudit = filter
	return f.auditRows, f.auditErr
}

// The edge history reads (E6.4) have no API consumer yet (E6.6); the fake
// satisfies the interface with empty answers.
func (f *fakeQuerier) QueryEdgeHistory(context.Context, string, string, time.Time, time.Time, int) ([]storage.EdgeHistoryPoint, error) {
	return nil, nil
}
func (f *fakeQuerier) QueryEdgeSources(context.Context, storage.EdgeSourceFilter) ([]storage.EdgeSourceAgg, error) {
	return nil, nil
}
func (f *fakeQuerier) QueryEdgeEvents(context.Context, storage.EdgeEventFilter) ([]storage.EdgeEventRow, error) {
	return nil, nil
}

func TestTrafficEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))

	// storage disabled (no querier) → available:false, never an error
	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("nil-querier traffic = %d, want 200", rec.Code)
	}
	var off map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &off)
	if off["available"] != false {
		t.Errorf("available = %v, want false", off["available"])
	}

	// with a querier → points are returned and the key is forwarded
	fq := &fakeQuerier{pts: []storage.TrafficPoint{{TS: "2024-01-01 00:00:00", PPS: 123, Mbps: 4}}}
	s.SetQuerier(fq)
	rec = do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10&step=10", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("traffic = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var on struct {
		Available bool                   `json:"available"`
		Points    []storage.TrafficPoint `json:"points"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &on); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if !on.Available || len(on.Points) != 1 || on.Points[0].PPS != 123 {
		t.Errorf("unexpected traffic body: %+v", on)
	}
	if fq.gotKey != "203.0.113.10" {
		t.Errorf("querier key = %q, want 203.0.113.10", fq.gotKey)
	}
	if fq.gotStep != 10 {
		t.Errorf("querier step = %d, want 10", fq.gotStep)
	}
	// The shared range/step rules (parseRange/parseStep, E6.6): an explicit
	// window reaches the query as given, a 31-day range at step=1 is raised to
	// 536 s (5 000 buckets), step=0 is 400 with the shared message.
	do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10&from=2026-08-10T00:00:00Z&to=2026-09-10T00:00:00Z&step=1", "")
	if fq.gotStep != 536 || !fq.gotFrom.Equal(time.Date(2026, 8, 10, 0, 0, 0, 0, time.UTC)) || !fq.gotTo.Equal(time.Date(2026, 9, 10, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("querier got step %d from %s to %s, want 536 over the 31 days asked", fq.gotStep, fq.gotFrom, fq.gotTo)
	}
	if rec := do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10&step=0", ""); rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "invalid step (positive integer seconds)") {
		t.Errorf("step=0 = %d %s, want 400 with the shared message", rec.Code, rec.Body.String())
	}

	// invalid key → 400
	if rec := do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=nope", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("bad key = %d, want 400", rec.Code)
	}
	// to before from → 400 (DoS-guard: no empty/inverted ranges)
	if rec := do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10&from=2024-01-02T00:00:00Z&to=2024-01-01T00:00:00Z", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("to<from = %d, want 400", rec.Code)
	}
	// range too large → 400 (DoS-guard: capped at 31 days)
	if rec := do(t, s.Handler(), http.MethodGet, "/api/v1/traffic?key=203.0.113.10&from=2000-01-01T00:00:00Z&to=2024-01-01T00:00:00Z", ""); rec.Code != http.StatusBadRequest {
		t.Errorf("oversized range = %d, want 400", rec.Code)
	}
}

func TestStatusEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/status", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status code = %d, want 200", rec.Code)
	}
	var resp map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if resp["dry_run"] != true {
		t.Errorf("dry_run = %v, want true", resp["dry_run"])
	}
}

func TestHealthzReflectsReadiness(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()
	// Unauthenticated and 503 until the daemon marks itself ready.
	if rec := do(t, h, http.MethodGet, "/healthz", ""); rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("healthz before ready = %d, want 503", rec.Code)
	}
	s.SetReady()
	if rec := do(t, h, http.MethodGet, "/healthz", ""); rec.Code != http.StatusOK {
		t.Fatalf("healthz after ready = %d, want 200", rec.Code)
	}
}

// fakeDataplane implements DataplaneReporter without touching internal/dataplane.
//
// The fake is the point, not a shortcut. This package must not import
// internal/dataplane (see dataplane.go for the argument), and a test that reached
// for the real Health type to build a fixture would quietly reintroduce exactly
// the dependency the design removes — in the one file nobody checks the imports
// of. Building the fixture out of api's own types also proves the interface is
// satisfiable by something other than the Manager, which is what makes it an
// interface rather than a type alias.
type fakeDataplane struct {
	summary string
	status  DataplaneStatus
}

func (f *fakeDataplane) DataplaneSummary() string         { return f.summary }
func (f *fakeDataplane) DataplaneStatus() DataplaneStatus { return f.status }

// TestHealthzReportsDataplaneState: a degraded data plane is REPORTED in the
// body and does not change the status code.
//
// The status code is a liveness answer, and a NIC that is down is not something a
// restart fixes — flipping to 503 would turn one unattached interface into a
// supervisor restart loop, which would take the interfaces that ARE filtering
// down with it. The body is the human surface and kapkan_dataplane_degraded is
// the alerting one.
func TestHealthzReportsDataplaneState(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	s.SetReady()
	h := s.Handler()

	// No data plane configured: the body is unchanged from before the feature.
	if got := do(t, h, http.MethodGet, "/healthz", "").Body.String(); got != "ok\n" {
		t.Errorf("healthz body without a data plane = %q, want %q", got, "ok\n")
	}

	s.SetDataplane(&fakeDataplane{
		summary: "dataplane: DEGRADED (1/2 interfaces attached); unattached[eth1]: no XDP attachment on eth1",
	})
	rec := do(t, h, http.MethodGet, "/healthz", "")
	if rec.Code != http.StatusOK {
		t.Errorf("healthz with a degraded data plane = %d, want 200 (a restart cannot "+
			"conjure a missing NIC; flapping readiness would be worse than the outage)", rec.Code)
	}
	body := rec.Body.String()
	for _, want := range []string{"ok", "DEGRADED", "1/2 interfaces attached", "unattached[eth1]"} {
		if !strings.Contains(body, want) {
			t.Errorf("healthz body %q is missing %q", body, want)
		}
	}
	t.Logf("healthz body:\n%s", body)

	// Healthy again: still 200, and the body says so.
	s.SetDataplane(&fakeDataplane{summary: "dataplane: ok (1/1 interfaces attached)"})
	body = do(t, h, http.MethodGet, "/healthz", "").Body.String()
	if !strings.Contains(body, "dataplane: ok (1/1 interfaces attached)") {
		t.Errorf("healthz body %q does not report a healthy data plane", body)
	}
}

// TestStatusDataplaneVisibility is the disclosure gate.
//
// The `dataplane` object carries interface names — topology, and none of a scoped
// tenant's business — so it lives inside the unscoped() gate next to scrubbing.
// The flat dataplane_dry_run scalar does NOT: the console has to render a
// per-subsystem DRY RUN state for a viewer, and a viewer who is looking at a drop
// that is not actually dropping should not be the last person to find out. One
// boolean about this box's own enforcement posture discloses no topology.
//
// Both halves are asserted for both roles, in both directions. Testing only that
// the admin sees the block would pass just as well if the gate were missing.
func TestStatusDataplaneVisibility(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	s.SetDataplane(&fakeDataplane{status: DataplaneStatus{
		Enabled: true, DryRun: true, Degraded: true, Mode: "mixed",
		Attached: 1, Configured: 2, StaticRules: 7, Generation: 3,
		Interfaces: []DataplaneInterface{
			{Name: "eth0", Index: 3, Mode: "native", Attached: true},
			{Name: "eth1", Attached: false, Attempts: 4, LastError: "no such device"},
		},
	}})
	h := s.Handler()

	for _, tc := range []struct {
		name, token string
		wantBlock   bool
	}{
		{"unscoped admin", "admin-secret", true},
		{"scoped viewer", "a-secret", false},
		{"scoped operator", "b-secret", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
			r.Header.Set("Authorization", "Bearer "+tc.token)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body)
			}
			var got map[string]any
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatalf("status body: %v", err)
			}
			// The scalar is visible to every role, always present.
			dry, ok := got["dataplane_dry_run"]
			if !ok {
				t.Error("dataplane_dry_run is absent — the console renders it unconditionally")
			}
			if dry != true {
				t.Errorf("dataplane_dry_run = %v, want true", dry)
			}
			block, hasBlock := got["dataplane"]
			if hasBlock != tc.wantBlock {
				t.Fatalf("dataplane block present = %v, want %v", hasBlock, tc.wantBlock)
			}
			if !tc.wantBlock {
				// And prove the leak is really absent, not merely renamed: no
				// interface name may appear anywhere in the scoped response.
				if bytes.Contains(rec.Body.Bytes(), []byte("eth0")) ||
					bytes.Contains(rec.Body.Bytes(), []byte("eth1")) {
					t.Errorf("a scoped token's status names an interface:\n%s", rec.Body)
				}
				return
			}
			b, _ := json.MarshalIndent(block, "", "  ")
			t.Logf("admin dataplane block:\n%s", b)
			obj := block.(map[string]any)
			for _, k := range []string{"enabled", "dry_run", "degraded", "adopted", "mode",
				"attached", "configured", "interfaces", "static_rules", "dynamic_rules",
				"generation", "map_schema_version", "map_bytes"} {
				if _, ok := obj[k]; !ok {
					t.Errorf("dataplane block is missing the frozen field %q", k)
				}
			}
		})
	}
}

// TestStatusDataplaneAbsentWithoutAManager: with no data plane wired, the block
// is absent and the scalar is false — never absent. The console must not have to
// distinguish "no data plane" from "an older kapkan".
func TestStatusDataplaneAbsentWithoutAManager(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/status", "")
	var got map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("status body: %v", err)
	}
	if _, ok := got["dataplane"]; ok {
		t.Error("dataplane block present with no data plane configured")
	}
	if got["dataplane_dry_run"] != false {
		t.Errorf("dataplane_dry_run = %v, want false", got["dataplane_dry_run"])
	}
}

func TestAttacksEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	target := netip.MustParseAddr("203.0.113.50")
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Target: target, Metric: engine.MetricPPS,
		Rate: 200000, Threshold: 80000, At: time.Now(),
	}, nil)

	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	var resp struct {
		Active []Attack `json:"active"`
		Recent []Attack `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 1 || resp.Active[0].Target != target {
		t.Fatalf("active = %+v, want one attack on %v", resp.Active, target)
	}

	// End the attack: it must move to recent.
	s.RecordAttackEnded(engine.Event{Kind: engine.AttackEnded, Target: target, At: time.Now()}, nil)
	rec = do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 0 {
		t.Errorf("active = %d, want 0 after end", len(resp.Active))
	}
	if len(resp.Recent) != 1 || resp.Recent[0].Active {
		t.Errorf("recent = %+v, want one inactive attack", resp.Recent)
	}
}

func TestAttackDryRunFallbackFromConfig(t *testing.T) {
	// When an attack is recorded with no ban (ban==nil) — e.g. mitigation is
	// disabled or the attack is group-scoped — Attack.DryRun must fall back to
	// the config's dry_run flag (the else-branch of RecordAttackStarted).
	record := func(t *testing.T, yaml string) Attack {
		t.Helper()
		s := testServer(t, storeFromYAML(t, yaml))
		s.RecordAttackStarted(engine.Event{
			Kind: engine.AttackStarted, Target: netip.MustParseAddr("203.0.113.50"),
			Metric: engine.MetricPPS, Rate: 200000, Threshold: 80000, At: time.Now(),
		}, nil)
		rec := do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		var resp struct {
			Active []Attack `json:"active"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
			t.Fatal(err)
		}
		if len(resp.Active) != 1 {
			t.Fatalf("active = %d, want 1", len(resp.Active))
		}
		return resp.Active[0]
	}

	// dry_run: true config → the fallback marks the unbanned attack dry-run.
	if a := record(t, "dry_run: true\n"+apiYAML); !a.DryRun {
		t.Errorf("DryRun = false, want true (dry_run: true config, ban=nil)")
	}
	// dry_run: false config → the fallback reflects the live (non-dry-run) flag.
	// (dry_run defaults to true when the key is absent — the safety default —
	// so this case must set it explicitly to exercise the false direction.)
	if a := record(t, "dry_run: false\n"+apiYAML); a.DryRun {
		t.Errorf("DryRun = true, want false (dry_run: false config, ban=nil)")
	}
}

func TestRecentRingBounded(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	for i := 0; i < maxRecentAttacks+50; i++ {
		target := netip.AddrFrom4([4]byte{203, 0, 113, byte(i % 254)})
		s.RecordAttackStarted(engine.Event{Kind: engine.AttackStarted, Target: target, At: time.Now()}, nil)
		s.RecordAttackEnded(engine.Event{Kind: engine.AttackEnded, Target: target, At: time.Now()}, nil)
	}
	s.mu.Lock()
	n := len(s.recent)
	s.mu.Unlock()
	if n != maxRecentAttacks {
		t.Errorf("recent ring size = %d, want %d", n, maxRecentAttacks)
	}
}

func TestManualBanEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()

	// Valid ban (dry-run): active.
	rec := do(t, h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.50"}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("ban status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	var ban mitigate.Ban
	if err := json.Unmarshal(rec.Body.Bytes(), &ban); err != nil {
		t.Fatal(err)
	}
	if ban.State != mitigate.BanActive {
		t.Errorf("ban state = %s, want active", ban.State)
	}

	// Whitelisted ban: rejected with 409.
	rec = do(t, h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.1"}`)
	if rec.Code != http.StatusConflict {
		t.Errorf("whitelisted ban status = %d, want 409", rec.Code)
	}

	// Invalid IP: 400.
	rec = do(t, h, http.MethodPost, "/api/v1/ban", `{"ip":"not-an-ip"}`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad ip status = %d, want 400", rec.Code)
	}

	// Malformed JSON: 400.
	rec = do(t, h, http.MethodPost, "/api/v1/ban", `{`)
	if rec.Code != http.StatusBadRequest {
		t.Errorf("malformed json status = %d, want 400", rec.Code)
	}
}

func TestManualUnbanEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()

	// Unban without an active ban: 404.
	rec := do(t, h, http.MethodPost, "/api/v1/unban", `{"ip":"203.0.113.60"}`)
	if rec.Code != http.StatusNotFound {
		t.Errorf("unban-unknown status = %d, want 404", rec.Code)
	}

	// Ban then unban: 200.
	do(t, h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.60"}`)
	rec = do(t, h, http.MethodPost, "/api/v1/unban", `{"ip":"203.0.113.60"}`)
	if rec.Code != http.StatusOK {
		t.Errorf("unban status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
}

func TestReloadEndpoint(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "cfg.yaml")
	if err := os.WriteFile(path, []byte(apiYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	store := config.NewStore(path, cfg)
	s := testServer(t, store)
	h := s.Handler()

	// Change a threshold on disk and reload.
	updated := strings.Replace(apiYAML, "pps: 80000", "pps: 90000", 1)
	if err := os.WriteFile(path, []byte(updated), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := do(t, h, http.MethodPost, "/api/v1/config/reload", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("reload status = %d, want 200; body=%s", rec.Code, rec.Body.String())
	}
	if store.Get().Thresholds.PPS != 90000 {
		t.Errorf("reloaded PPS = %d, want 90000", store.Get().Thresholds.PPS)
	}

	// Break the file and reload: must 400 and keep previous config.
	if err := os.WriteFile(path, []byte("pps: 0"), 0o600); err != nil {
		t.Fatal(err)
	}
	rec = do(t, h, http.MethodPost, "/api/v1/config/reload", "")
	if rec.Code != http.StatusBadRequest {
		t.Errorf("bad reload status = %d, want 400", rec.Code)
	}
	if store.Get().Thresholds.PPS != 90000 {
		t.Error("failed reload changed live config")
	}
}

func TestMetricsEndpoint(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	rec := do(t, s.Handler(), http.MethodGet, "/metrics", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d, want 200", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), "kapkan_") {
		t.Error("metrics output missing kapkan_ metrics")
	}
}

// TestGroupAttacksKeyedByName: simultaneous group-scoped attacks (which share
// the invalid target address) must be tracked independently, alongside host
// attacks, and end independently.
func TestGroupAttacksKeyedByName(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	now := time.Now()

	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeGroup, Group: "pool-a",
		Metric: engine.MetricPPS, Rate: 180000, Threshold: 150000, At: now,
	}, nil)
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeGroup, Group: "pool-b",
		Metric: engine.MetricMbps, Rate: 12000, Threshold: 10000, At: now,
	}, nil)
	target := netip.MustParseAddr("203.0.113.50")
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: target, Group: "web",
		Metric: engine.MetricPPS, Rate: 200000, Threshold: 80000, At: now,
	}, nil)

	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	var resp struct {
		Active []Attack `json:"active"`
		Recent []Attack `json:"recent"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 3 {
		t.Fatalf("active = %d, want 3 (two group + one host)", len(resp.Active))
	}

	// Ending pool-a must leave pool-b and the host attack active.
	s.RecordAttackEnded(engine.Event{
		Kind: engine.AttackEnded, Scope: engine.ScopeGroup, Group: "pool-a", At: now,
	}, nil)
	rec = do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 2 {
		t.Fatalf("active after ending pool-a = %d, want 2", len(resp.Active))
	}
	if len(resp.Recent) != 1 || resp.Recent[0].Group != "pool-a" || resp.Recent[0].Scope != engine.ScopeGroup {
		t.Fatalf("recent = %+v, want the ended pool-a group attack", resp.Recent)
	}
	for _, a := range resp.Active {
		if a.Scope == engine.ScopeGroup && a.Group == "pool-a" {
			t.Error("pool-a still active after its end event")
		}
	}
}

// TestInAndOutAttacksOnSameHostCoexist: per-direction keys keep both records.
func TestInAndOutAttacksOnSameHostCoexist(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	now := time.Now()
	target := netip.MustParseAddr("203.0.113.50")

	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: target,
		Direction: engine.DirIncoming, Metric: engine.MetricPPS, At: now,
	}, nil)
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: target,
		Direction: engine.DirOutgoing, Metric: engine.MetricPPS, At: now,
	}, nil)

	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	var resp struct {
		Active []Attack `json:"active"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 2 {
		t.Fatalf("active = %d, want 2 (incoming + outgoing on one host)", len(resp.Active))
	}

	// Ending the outgoing attack leaves the incoming one active.
	s.RecordAttackEnded(engine.Event{
		Kind: engine.AttackEnded, Scope: engine.ScopeHost, Target: target,
		Direction: engine.DirOutgoing, At: now,
	}, nil)
	rec = do(t, s.Handler(), http.MethodGet, "/api/v1/attacks", "")
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if len(resp.Active) != 1 || resp.Active[0].Direction != engine.DirIncoming {
		t.Fatalf("active = %+v, want only the incoming attack", resp.Active)
	}
}

func TestHostsAndBansEndpoints(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()

	// Feed a flow so the engine actually tracks a host; the endpoint must
	// surface it (not just return an empty/null list).
	s.eng.Process(flow.Flow{
		SrcAddr:      netip.MustParseAddr("198.51.100.7"),
		DstAddr:      netip.MustParseAddr("203.0.113.20"),
		IPProto:      17,
		Bytes:        100,
		Packets:      1,
		SamplingRate: 1000,
	})

	rec := do(t, h, http.MethodGet, "/api/v1/hosts", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("hosts status = %d, want 200", rec.Code)
	}
	var hostsResp struct {
		Hosts []engine.HostStat `json:"hosts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &hostsResp); err != nil {
		t.Fatalf("hosts body: %v", err)
	}
	found := false
	for _, hst := range hostsResp.Hosts {
		if hst.Target.String() == "203.0.113.20" {
			found = true
		}
	}
	if !found {
		t.Errorf("hosts = %+v, want the tracked 203.0.113.20", hostsResp.Hosts)
	}

	// A manual ban then shows up in /bans.
	if rec := do(t, h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.66"}`); rec.Code != http.StatusOK {
		t.Fatalf("ban status = %d, want 200", rec.Code)
	}
	rec = do(t, h, http.MethodGet, "/api/v1/bans", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("bans status = %d, want 200", rec.Code)
	}
	var bansResp struct {
		Bans []mitigate.Ban `json:"bans"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &bansResp); err != nil {
		t.Fatalf("bans body: %v", err)
	}
	if len(bansResp.Bans) != 1 || bansResp.Bans[0].Target.String() != "203.0.113.66" {
		t.Errorf("bans = %+v, want one ban on 203.0.113.66", bansResp.Bans)
	}
}

func tokenYAML() string {
	return strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  token_env: \"KAPKAN_TEST_API_TOKEN\"\n", 1)
}

// reqWith issues a request with optional bearer token and content type.
func reqWith(h http.Handler, method, path, body, bearer, ctype string) *httptest.ResponseRecorder {
	var r *http.Request
	if body != "" {
		r = httptest.NewRequest(method, path, bytes.NewBufferString(body))
	} else {
		r = httptest.NewRequest(method, path, nil)
	}
	if bearer != "" {
		r.Header.Set("Authorization", "Bearer "+bearer)
	}
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec
}

func TestBearerTokenGuard(t *testing.T) {
	t.Setenv("KAPKAN_TEST_API_TOKEN", "s3cr3t")
	s := testServer(t, storeFromYAML(t, tokenYAML()))
	h := s.Handler()

	// No token: 401 on the API.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token: status = %d, want 401", rec.Code)
	}
	// Wrong token: 401.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "nope", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("wrong token: status = %d, want 401", rec.Code)
	}
	// Right token: 200.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "s3cr3t", ""); rec.Code != http.StatusOK {
		t.Errorf("right token: status = %d, want 200", rec.Code)
	}
	// Mutating endpoint guarded too.
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "", "application/json"); rec.Code != http.StatusUnauthorized {
		t.Errorf("ban without token: status = %d, want 401", rec.Code)
	}
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "s3cr3t", "application/json"); rec.Code != http.StatusOK {
		t.Errorf("ban with token: status = %d, want 200", rec.Code)
	}
	// /metrics and the dashboard stay open even with a token configured.
	if rec := reqWith(h, http.MethodGet, "/metrics", "", "", ""); rec.Code != http.StatusOK {
		t.Errorf("metrics: status = %d, want 200 (unguarded)", rec.Code)
	}
	if rec := reqWith(h, http.MethodGet, "/", "", "", ""); rec.Code != http.StatusOK {
		t.Errorf("dashboard: status = %d, want 200 (unguarded shell)", rec.Code)
	}

	// CSRF guard is enforced in token mode too: a valid token but a non-JSON
	// content type is still refused (415). This is the case that matters once
	// the listener is exposed beyond localhost.
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "s3cr3t", "text/plain"); rec.Code != http.StatusUnsupportedMediaType {
		t.Errorf("ban with token but non-JSON: status = %d, want 415", rec.Code)
	}
	// Token is checked before content type: a request failing both (no token,
	// non-JSON) gets 401, not 415 — auth must not leak endpoint validity.
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "", "text/plain"); rec.Code != http.StatusUnauthorized {
		t.Errorf("ban failing both checks: status = %d, want 401 (token wins)", rec.Code)
	}
	// A raw token without the "Bearer " scheme must not authenticate.
	raw := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	raw.Header.Set("Authorization", "s3cr3t")
	rawRec := httptest.NewRecorder()
	h.ServeHTTP(rawRec, raw)
	if rawRec.Code != http.StatusUnauthorized {
		t.Errorf("raw token without Bearer scheme: status = %d, want 401", rawRec.Code)
	}
}

// TestEmptyConfiguredTokenFailsClosed: api.token_env is set but the env var
// is empty/unset — auth must fail closed (401), never accept an empty token.
func TestEmptyConfiguredTokenFailsClosed(t *testing.T) {
	t.Setenv("KAPKAN_TEST_API_TOKEN", "") // configured but blank
	s := testServer(t, storeFromYAML(t, tokenYAML()))
	h := s.Handler()

	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no auth header: status = %d, want 401", rec.Code)
	}
	// An explicit empty bearer must not match the empty configured secret.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("empty bearer: status = %d, want 401", rec.Code)
	}
	empty := httptest.NewRequest(http.MethodGet, "/api/v1/status", nil)
	empty.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, empty)
	if rec.Code != http.StatusUnauthorized {
		t.Errorf("Bearer with empty token: status = %d, want 401", rec.Code)
	}
}

func apiTokensYAML() string {
	return strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  tokens:\n"+
			"    - {name: ro, token_env: KAPKAN_TEST_RO, role: viewer}\n"+
			"    - {name: rw, token_env: KAPKAN_TEST_RW, role: operator}\n", 1)
}

// TestRoleBasedTokens: a viewer token may read but not mutate (403); an
// operator token may do both; an unknown token is 401 (not 403).
func TestRoleBasedTokens(t *testing.T) {
	t.Setenv("KAPKAN_TEST_RO", "view-secret")
	t.Setenv("KAPKAN_TEST_RW", "op-secret")
	s := testServer(t, storeFromYAML(t, apiTokensYAML()))
	h := s.Handler()

	// Viewer: read OK, write forbidden.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "view-secret", ""); rec.Code != http.StatusOK {
		t.Errorf("viewer read: status = %d, want 200", rec.Code)
	}
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "view-secret", "application/json"); rec.Code != http.StatusForbidden {
		t.Errorf("viewer write: status = %d, want 403", rec.Code)
	}
	// Operator: read and write OK.
	if rec := reqWith(h, http.MethodGet, "/api/v1/bans", "", "op-secret", ""); rec.Code != http.StatusOK {
		t.Errorf("operator read: status = %d, want 200", rec.Code)
	}
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "op-secret", "application/json"); rec.Code != http.StatusOK {
		t.Errorf("operator write: status = %d, want 200", rec.Code)
	}
	// Unknown token: 401 (authentication failed, not a role problem).
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "bogus", "application/json"); rec.Code != http.StatusUnauthorized {
		t.Errorf("unknown token write: status = %d, want 401", rec.Code)
	}
	// No token: 401.
	if rec := reqWith(h, http.MethodGet, "/api/v1/status", "", "", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("no token read: status = %d, want 401", rec.Code)
	}
}

func TestCSRFContentTypeGuard(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML)) // no token
	h := s.Handler()
	// POST without application/json is refused even without auth — a
	// cross-site form (text/plain, form-encoded) cannot reach the action.
	for _, ct := range []string{"", "text/plain", "application/x-www-form-urlencoded"} {
		rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.9"}`, "", ct)
		if rec.Code != http.StatusUnsupportedMediaType {
			t.Errorf("ban with content-type %q: status = %d, want 415", ct, rec.Code)
		}
	}
}

func TestDashboardServing(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()

	rec := reqWith(h, http.MethodGet, "/", "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("index status = %d, want 200", rec.Code)
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		t.Errorf("index content-type = %q, want text/html", ct)
	}
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'none'") {
		t.Errorf("missing strict CSP, got %q", csp)
	}
	if !strings.Contains(rec.Body.String(), "Kapkan") {
		t.Error("index body does not look like the dashboard")
	}
	// Every allowlisted asset serves with its content type and hardening
	// headers. The loop is driven by the allowlist itself rather than by a
	// hand-written pair, so a file added to dashboard.go is covered the day
	// it lands — and a console-sync that missed one fails here instead of
	// 404-ing a view in the browser.
	paths := make([]string, 0, len(dashboardAssets))
	for route := range dashboardAssets {
		paths = append(paths, route)
	}
	sort.Strings(paths)
	for _, route := range paths {
		path := strings.TrimPrefix(route, "GET ")
		if path == "/{$}" {
			path = "/" // the index's exact-match pattern
		}
		ctype := dashboardAssets[route].contentType
		rec := reqWith(h, http.MethodGet, path, "", "", "")
		if rec.Code != http.StatusOK {
			t.Errorf("%s status = %d, want 200", path, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != ctype {
			t.Errorf("%s content-type = %q, want %s", path, ct, ctype)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s missing X-Content-Type-Options: nosniff", path)
		}
		if !strings.Contains(rec.Header().Get("Content-Security-Policy"), "default-src 'none'") {
			t.Errorf("%s missing strict CSP", path)
		}
		if rec.Body.Len() == 0 {
			t.Errorf("%s served an empty body", path)
		}
	}

	// A 200 only says a file was embedded. index.html loads each script for
	// its side effect — every view registers itself on window — so the
	// registrations are named here: a truncated or stale console-sync copy
	// would otherwise serve 200s and leave a nav entry rendering nothing.
	for _, a := range []struct{ path, needle string }{
		{"/views.js", "w.Views = {"},
		{"/overview.js", "V.overview = overview;"},
		{"/attacks.js", "V.attacks = attacks;"},
		{"/attacks.js", "V.attack = attackPage;"},
		{"/mitigation.js", "V.bans = bans;"},
		{"/hosts.js", "V.hosts = hosts;"},
		{"/views2.js", "V.edge = edge;"},
		{"/views2.js", "V.edgenodes = edgeNodes;"},
		{"/locales/en.js", "w.KAPKAN_LOCALES.en ="},
		{"/theme.js", "w.KapkanTheme = {"},
	} {
		rec := reqWith(h, http.MethodGet, a.path, "", "", "")
		if !strings.Contains(rec.Body.String(), a.needle) {
			t.Errorf("%s does not contain %q — the console is not the tree this binary should embed", a.path, a.needle)
		}
	}

	// The stylesheet names its fonts by URL. Each must be an allowlisted route
	// answering with a font type, and the CSP must admit fonts at all: miss
	// either and the browser falls back to system fonts without a word.
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") {
		t.Errorf("CSP lacks font-src 'self', so the embedded fonts would be refused: %q", csp)
	}
	css := reqWith(h, http.MethodGet, "/style.css", "", "", "").Body.String()
	fonts := regexp.MustCompile(`url\(\s*["']?([^"')]+\.woff2)["']?\s*\)`).FindAllStringSubmatch(css, -1)
	if len(fonts) == 0 {
		t.Error("/style.css references no .woff2: the @font-face rules are gone")
	}
	for _, m := range fonts {
		p := path.Clean("/" + m[1]) // relative to /style.css
		rec := reqWith(h, http.MethodGet, p, "", "", "")
		if rec.Code != http.StatusOK {
			t.Errorf("style.css font %s status = %d, want 200 (add it to dashboardAssets)", p, rec.Code)
			continue
		}
		if ct := rec.Header().Get("Content-Type"); ct != "font/woff2" {
			t.Errorf("style.css font %s content-type = %q, want font/woff2", p, ct)
		}
	}

	// The explicit allowlist (not an http.FileServer) means only the named
	// routes exist: /index.html is NOT served (a FileServer would serve or
	// redirect to it), and unknown paths 404.
	if rec := reqWith(h, http.MethodGet, "/index.html", "", "", ""); rec.Code == http.StatusOK || rec.Code == http.StatusMovedPermanently {
		t.Errorf("/index.html status = %d, want not served (allowlist, not FileServer)", rec.Code)
	}
	if rec := reqWith(h, http.MethodGet, "/static/index.html", "", "", ""); rec.Code == http.StatusOK {
		t.Error("/static/index.html served; embed tree must not be exposed")
	}
	if rec := reqWith(h, http.MethodGet, "/nope.txt", "", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("unknown asset status = %d, want 404", rec.Code)
	}

	// Disabled: index 404s but the API still works.
	disabled := strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  dashboard: false\n", 1)
	s2 := testServer(t, storeFromYAML(t, disabled))
	h2 := s2.Handler()
	if rec := reqWith(h2, http.MethodGet, "/", "", "", ""); rec.Code != http.StatusNotFound {
		t.Errorf("disabled dashboard index = %d, want 404", rec.Code)
	}
	if rec := reqWith(h2, http.MethodGet, "/api/v1/status", "", "", ""); rec.Code != http.StatusOK {
		t.Errorf("api with dashboard disabled = %d, want 200", rec.Code)
	}
}

// TestDashboardCaching: assets carry Cache-Control: no-cache + a content-hash
// ETag, and honour conditional requests. This is what makes a redeployed
// binary's new console reach the browser instead of leaving a stale views.js
// running (the "I upgraded but the UI didn't change" trap).
func TestDashboardCaching(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()

	rec := reqWith(h, http.MethodGet, "/views.js", "", "", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("views.js status = %d, want 200", rec.Code)
	}
	if cc := rec.Header().Get("Cache-Control"); cc != "no-cache" {
		t.Errorf("Cache-Control = %q, want no-cache", cc)
	}
	etag := rec.Header().Get("ETag")
	if etag == "" {
		t.Fatal("views.js missing ETag")
	}

	// Same ETag -> 304 with no body.
	r := httptest.NewRequest(http.MethodGet, "/views.js", nil)
	r.Header.Set("If-None-Match", etag)
	rec304 := httptest.NewRecorder()
	h.ServeHTTP(rec304, r)
	if rec304.Code != http.StatusNotModified {
		t.Errorf("conditional GET status = %d, want 304", rec304.Code)
	}
	if rec304.Body.Len() != 0 {
		t.Errorf("304 response wrote %d body bytes, want 0", rec304.Body.Len())
	}

	// Stale ETag -> full 200 with the asset.
	r2 := httptest.NewRequest(http.MethodGet, "/views.js", nil)
	r2.Header.Set("If-None-Match", `"deadbeefdeadbeefdeadbeefdeadbeef"`)
	rec200 := httptest.NewRecorder()
	h.ServeHTTP(rec200, r2)
	if rec200.Code != http.StatusOK {
		t.Errorf("stale conditional GET status = %d, want 200", rec200.Code)
	}
	if rec200.Body.Len() == 0 {
		t.Error("stale conditional GET returned empty body, want asset")
	}

	// Distinct assets hash to distinct ETags (no accidental shared constant).
	other := reqWith(h, http.MethodGet, "/app.js", "", "", "").Header().Get("ETag")
	if other == "" || other == etag {
		t.Errorf("app.js ETag = %q, views.js ETag = %q; want distinct non-empty", other, etag)
	}
}

func tenantAPIYAML() string {
	y := strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  tokens:\n"+
			"    - {name: admin, token_env: K_ADMIN, role: operator}\n"+
			"    - {name: a-view, token_env: K_A, role: viewer, tenant: custA}\n"+
			"    - {name: b-op, token_env: K_B, role: operator, tenant: custB}\n", 1)
	return y + "hostgroups:\n" +
		"  - name: custA-web\n    tenant: custA\n    networks: [\"203.0.113.0/26\"]\n" +
		"  - name: custB-web\n    tenant: custB\n    networks: [\"203.0.113.64/26\"]\n"
}

func attackTargets(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	var resp struct {
		Active []Attack `json:"active"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("attacks body: %v\n%s", err, body)
	}
	out := map[string]bool{}
	for _, a := range resp.Active {
		out[a.Target.String()] = true
	}
	return out
}

func banTargets(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	var resp struct {
		Bans []mitigate.Ban `json:"bans"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("bans body: %v\n%s", err, body)
	}
	out := map[string]bool{}
	for _, b := range resp.Bans {
		out[b.Target.String()] = true
	}
	return out
}

// groupAttackNames returns the set of group names for the GROUP-scoped active
// attacks in an /attacks response. Group attacks share the invalid zero target,
// so (unlike attackTargets) they must be keyed by name, not address.
func groupAttackNames(t *testing.T, body []byte) map[string]bool {
	t.Helper()
	var resp struct {
		Active []Attack `json:"active"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("attacks body: %v\n%s", err, body)
	}
	out := map[string]bool{}
	for _, a := range resp.Active {
		if a.Scope == engine.ScopeGroup {
			out[a.Group] = true
		}
	}
	return out
}

// TestAttacksGzip: a full list of large attacks travels compressed to a client
// that accepts it, byte for byte the same document, and plain to one that does
// not.
func TestAttacksGzip(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	h := s.Handler()
	asns := make([]engine.Counter, 50)
	for i := range asns {
		asns[i] = engine.Counter{Key: fmt.Sprintf("AS%d Example Network %d", 64500+i, i), Packets: uint64(1000 * (50 - i)), Bytes: uint64(900000 * (50 - i))}
	}
	for i := 0; i < maxRecentAttacks; i++ {
		ev := engine.Event{Scope: engine.ScopeHost, Target: netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}), Group: "global", At: time.Now(),
			Sample: &engine.AttackSample{TopASNs: asns, TotalPackets: 1}}
		s.RecordAttackStarted(ev, nil)
		s.RecordAttackEnded(ev, nil)
	}
	get := func(enc string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/attacks", nil)
		req.Header.Set("Accept-Encoding", enc)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	plain, packed := get("identity"), get("gzip, deflate, br")
	if e := plain.Header().Get("Content-Encoding"); e != "" {
		t.Fatalf("plain Content-Encoding = %q", e)
	}
	if e := packed.Header().Get("Content-Encoding"); e != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", e)
	}
	size := packed.Body.Len()
	zr, err := gzip.NewReader(packed.Body)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain.Body.Bytes()) {
		t.Error("the compressed document differs from the plain one")
	}
	if size*5 > len(got) {
		t.Errorf("compressed %d of %d bytes, want at least five times less", size, len(got))
	}
}

func TestAcceptsGzip(t *testing.T) {
	for header, want := range map[string]bool{
		"":                       false,
		"gzip":                   true,
		"gzip, deflate, br":      true,
		"br;q=1.0, GZIP;q=0.5":   true,
		"gzip;q=0":               false,
		"gzip ; q=0.000, br":     false,
		"identity, *":            false,
		"x-gzip-other":           false,
		"deflate, gzip;q=banana": false,
	} {
		if got := acceptsGzip([]string{header}); got != want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", header, got, want)
		}
	}
}

// TestTenantDoesNotSeeRouters: where an attack entered describes the operator's
// network, so a tenant's token gets the sample without it; an unscoped one gets
// it, before and after a tenant asked.
func TestTenantDoesNotSeeRouters(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	h := s.Handler()
	ev := engine.Event{Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: netip.MustParseAddr("203.0.113.10"), Group: "custA-web", At: time.Now(),
		Sample: &engine.AttackSample{
			TopCountries:  []engine.Counter{{Key: "RU", Packets: 1}},
			TopInterfaces: []engine.InterfaceCounter{{Exporter: "192.0.2.21", ExporterName: "border-1", IfIndex: 101, Packets: 1}},
			TotalPackets:  1,
		}}
	s.RecordAttackStarted(ev, nil)
	get := func(token string) string {
		return reqWith(h, http.MethodGet, "/api/v1/attacks", "", token, "").Body.String()
	}
	check := func(state string) {
		t.Helper()
		if b := get("a-secret"); strings.Contains(b, "top_interfaces") || strings.Contains(b, "border-1") || !strings.Contains(b, `"top_countries"`) {
			t.Errorf("%s: a tenant's sample must have countries and no routers:\n%s", state, b)
		}
		if b := get("admin-secret"); !strings.Contains(b, `"exporter_name":"border-1"`) {
			t.Errorf("%s: an unscoped token lost the routers:\n%s", state, b)
		}
	}
	check("active")
	ev.Kind = engine.AttackEnded
	s.RecordAttackEnded(ev, nil)
	check("ended")
}

// TestTenantScoping is the core cross-tenant isolation test: a scoped token
// sees and may mutate only its own tenant's data; an admin sees all.
func TestTenantScoping(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	h := s.Handler()

	const aIP, bIP = "203.0.113.10", "203.0.113.70" // custA, custB
	s.RecordAttackStarted(engine.Event{Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: netip.MustParseAddr(aIP), Group: "custA-web", At: time.Now()}, nil)
	s.RecordAttackStarted(engine.Event{Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: netip.MustParseAddr(bIP), Group: "custB-web", At: time.Now()}, nil)
	if _, err := s.mit.ManualBan(netip.MustParseAddr(aIP)); err != nil { // dry-run virtual ban
		t.Fatal(err)
	}
	if _, err := s.mit.ManualBan(netip.MustParseAddr(bIP)); err != nil {
		t.Fatal(err)
	}

	// custA viewer sees only custA in attacks and bans.
	at := attackTargets(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "a-secret", "").Body.Bytes())
	if !at[aIP] || at[bIP] {
		t.Errorf("custA attacks = %v, want only %s", at, aIP)
	}
	bt := banTargets(t, reqWith(h, http.MethodGet, "/api/v1/bans", "", "a-secret", "").Body.Bytes())
	if !bt[aIP] || bt[bIP] {
		t.Errorf("custA bans = %v, want only %s", bt, aIP)
	}

	// custA status: only custA's hostgroup, and no global networks/thresholds.
	var st map[string]any
	_ = json.Unmarshal(reqWith(h, http.MethodGet, "/api/v1/status", "", "a-secret", "").Body.Bytes(), &st)
	if _, ok := st["networks"]; ok {
		t.Error("scoped status leaked global networks")
	}
	if _, ok := st["thresholds"]; ok {
		t.Error("scoped status leaked global thresholds")
	}
	if groups, _ := st["hostgroups"].([]any); len(groups) != 1 {
		t.Errorf("scoped status hostgroups = %v, want only custA-web", st["hostgroups"])
	}

	// admin sees both tenants and the global fields.
	at = attackTargets(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "admin-secret", "").Body.Bytes())
	if !at[aIP] || !at[bIP] {
		t.Errorf("admin attacks = %v, want both", at)
	}
	_ = json.Unmarshal(reqWith(h, http.MethodGet, "/api/v1/status", "", "admin-secret", "").Body.Bytes(), &st)
	if _, ok := st["networks"]; !ok {
		t.Error("admin status missing networks")
	}

	// Mutation scoping. A viewer cannot mutate at all (403).
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"`+aIP+`"}`, "a-secret", "application/json"); rec.Code != http.StatusForbidden {
		t.Errorf("custA viewer ban = %d, want 403", rec.Code)
	}
	// custB operator may ban within custB...
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"`+bIP+`"}`, "b-secret", "application/json"); rec.Code != http.StatusOK {
		t.Errorf("custB operator ban own = %d, want 200", rec.Code)
	}
	// ...but not a custA target (uniform 403, regardless of ban existence).
	if rec := reqWith(h, http.MethodPost, "/api/v1/unban", `{"ip":"`+aIP+`"}`, "b-secret", "application/json"); rec.Code != http.StatusForbidden {
		t.Errorf("custB operator unban custA = %d, want 403", rec.Code)
	}
	// A scoped operator cannot reload (admin-only).
	if rec := reqWith(h, http.MethodPost, "/api/v1/config/reload", "", "b-secret", "application/json"); rec.Code != http.StatusForbidden {
		t.Errorf("scoped operator reload = %d, want 403", rec.Code)
	}
	// admin passes the reload gate (in-memory test store has no file to re-read,
	// so the reload returns 400 — what matters is it is NOT blocked by 403).
	if rec := reqWith(h, http.MethodPost, "/api/v1/config/reload", "", "admin-secret", "application/json"); rec.Code == http.StatusForbidden {
		t.Errorf("admin reload = 403, want it to pass the admin gate")
	}
}

// TestTenantAmbiguousTokenFailsClosed: one bearer matching tokens of different
// scope (a reused secret) is refused, never silently widened — including when a
// HIGHER-rank operator token shares the secret (it must not clear the ambiguity
// and grant operator/admin).
func TestTenantAmbiguousTokenFailsClosed(t *testing.T) {
	t.Setenv("K_A", "shared")
	t.Setenv("K_B", "shared")     // same secret, different tenants — misconfig
	t.Setenv("K_ADMIN", "shared") // and a higher-rank operator, same secret
	y := strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  tokens:\n"+
			"    - {name: a, token_env: K_A, role: viewer, tenant: custA}\n"+
			"    - {name: b, token_env: K_B, role: viewer, tenant: custB}\n"+
			"    - {name: admin, token_env: K_ADMIN, role: operator}\n", 1) +
		"hostgroups:\n  - name: ca\n    tenant: custA\n    networks: [\"203.0.113.0/26\"]\n" +
		"  - name: cb\n    tenant: custB\n    networks: [\"203.0.113.64/26\"]\n"
	s := testServer(t, storeFromYAML(t, y))
	// Read AND mutate must both fail closed: the operator-rank match must not
	// win once any ambiguity is present.
	if rec := reqWith(s.Handler(), http.MethodGet, "/api/v1/status", "", "shared", ""); rec.Code != http.StatusUnauthorized {
		t.Errorf("ambiguous token read = %d, want 401 (fail closed)", rec.Code)
	}
	if rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/config/reload", "", "shared", "application/json"); rec.Code != http.StatusUnauthorized {
		t.Errorf("ambiguous token reload = %d, want 401 (must not resolve to operator)", rec.Code)
	}
}

// TestGlobalGroupNotLeakedToScopedToken: even when the global/fallback group is
// labeled with a tenant, a scoped token of that tenant must not receive the
// global group's deployment-wide config via /status.
func TestGlobalGroupNotLeakedToScopedToken(t *testing.T) {
	t.Setenv("K_A", "a-secret")
	y := strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n",
		"  listen: \"127.0.0.1:8080\"\n  tokens:\n"+
			"    - {name: a, token_env: K_A, role: viewer, tenant: custA}\n", 1) +
		"tenant: \"custA\"\n" + // label the GLOBAL group with custA
		"hostgroups:\n  - name: ca-web\n    tenant: custA\n    networks: [\"203.0.113.0/26\"]\n"
	s := testServer(t, storeFromYAML(t, y))
	var st map[string]any
	_ = json.Unmarshal(reqWith(s.Handler(), http.MethodGet, "/api/v1/status", "", "a-secret", "").Body.Bytes(), &st)
	groups, _ := st["hostgroups"].([]any)
	if len(groups) != 1 { // only ca-web — never the global group, despite its label
		t.Fatalf("scoped hostgroups = %v, want only ca-web (global group excluded)", st["hostgroups"])
	}
	if g, _ := groups[0].(map[string]any); g["name"] == config.GlobalGroup {
		t.Errorf("scoped token received the global group: %v", g)
	}
}

// fakeAuditWriter captures audit rows (the other Writer methods are no-ops).
// Handlers run synchronously inside ServeHTTP, so no locking is needed.
type fakeAuditWriter struct{ rows []storage.AuditRow }

func (f *fakeAuditWriter) WriteAttack(storage.AttackRow)     {}
func (f *fakeAuditWriter) WriteTraffic([]storage.TrafficRow) {}
func (f *fakeAuditWriter) WriteAudit(r storage.AuditRow)     { f.rows = append(f.rows, r) }
func (f *fakeAuditWriter) Start(context.Context)             {}
func (f *fakeAuditWriter) Stop()                             {}

func (f *fakeAuditWriter) WriteEdgeWindows([]storage.EdgeWindowRow) {}
func (f *fakeAuditWriter) WriteEdgeSources([]storage.EdgeSourceRow) {}
func (f *fakeAuditWriter) WriteEdgeEvent(storage.EdgeEventRow)      {}

// TestAuditEmittedOnMutations: ban/unban/reload each emit one audit record
// stamped with the operator's token name and tenant.
func TestAuditEmittedOnMutations(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	aw := &fakeAuditWriter{}
	s.SetStorageWriter(aw)
	h := s.Handler()

	const bIP = "203.0.113.70" // custB
	if rec := reqWith(h, http.MethodPost, "/api/v1/ban", `{"ip":"`+bIP+`"}`, "b-secret", "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("ban = %d, want 200; body=%s", rec.Code, rec.Body)
	}
	reqWith(h, http.MethodPost, "/api/v1/unban", `{"ip":"`+bIP+`"}`, "b-secret", "application/json")
	reqWith(h, http.MethodPost, "/api/v1/config/reload", `{}`, "admin-secret", "application/json")

	if len(aw.rows) != 3 {
		t.Fatalf("audit rows = %d, want 3 (ban, unban, reload): %+v", len(aw.rows), aw.rows)
	}
	if b := aw.rows[0]; b.Action != "ban" || b.Operator != "b-op" || b.Tenant != "custB" || b.Target != bIP || b.Source != "api" || b.Result != "active" {
		t.Errorf("ban audit = %+v, want action=ban operator=b-op tenant=custB target=%s result=active", b, bIP)
	}
	if u := aw.rows[1]; u.Action != "unban" || u.Operator != "b-op" || u.Result != "withdrawn" {
		t.Errorf("unban audit = %+v, want action=unban operator=b-op result=withdrawn", u)
	}
	// Reload result depends on the store's path (empty in tests), so assert
	// identity/action/target only, not ok-vs-error.
	if r := aw.rows[2]; r.Action != "config_reload" || r.Operator != "admin" || r.TargetType != "global" {
		t.Errorf("reload audit = %+v, want action=config_reload operator=admin target_type=global", r)
	}
}

// TestAuditEndpointTenantScoping: the tenant filter is bound server-side from
// the caller; a scoped caller cannot widen it with a client param.
func TestAuditEndpointTenantScoping(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	fq := &fakeQuerier{auditRows: []storage.AuditRow{{Action: "ban", Operator: "b-op", Tenant: "custB"}}}
	s.SetQuerier(fq)
	h := s.Handler()

	// Scoped viewer (custA) passing tenant=custB is ignored: server binds custA.
	if rec := reqWith(h, http.MethodGet, "/api/v1/audit?tenant=custB", "", "a-secret", ""); rec.Code != http.StatusOK {
		t.Fatalf("audit = %d, want 200", rec.Code)
	}
	if fq.gotAudit.Tenant != "custA" {
		t.Errorf("bound tenant = %q, want custA (client cannot widen scope)", fq.gotAudit.Tenant)
	}
	// Unscoped admin → no tenant filter (sees all).
	reqWith(h, http.MethodGet, "/api/v1/audit", "", "admin-secret", "")
	if fq.gotAudit.Tenant != "" {
		t.Errorf("admin bound tenant = %q, want empty (all tenants)", fq.gotAudit.Tenant)
	}
}

// TestAuditEndpointStorageDisabled: nil querier → available:false, not an error.
func TestAuditEndpointStorageDisabled(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	rec := do(t, s.Handler(), http.MethodGet, "/api/v1/audit", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("audit = %d, want 200", rec.Code)
	}
	var resp map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &resp)
	if resp["available"] != false {
		t.Errorf("available = %v, want false", resp["available"])
	}
}

// TestAuditEndpointParamValidation: bad params 400; a valid action 200.
func TestAuditEndpointParamValidation(t *testing.T) {
	s := testServer(t, storeFromYAML(t, apiYAML))
	fq := &fakeQuerier{}
	s.SetQuerier(fq)
	h := s.Handler()
	for _, tc := range []struct {
		q    string
		want int
	}{
		{"action=bogus", http.StatusBadRequest},
		{"from=notatime", http.StatusBadRequest},
		{"target=notanip", http.StatusBadRequest},
		{"action=ban", http.StatusOK},
		{"action=edge_challenge", http.StatusOK},
	} {
		if rec := do(t, h, http.MethodGet, "/api/v1/audit?"+tc.q, ""); rec.Code != tc.want {
			t.Errorf("audit?%s = %d, want %d", tc.q, rec.Code, tc.want)
		}
	}
	// No rows is an empty array, never null (the fake answers nil).
	if rec := do(t, h, http.MethodGet, "/api/v1/audit?action=ban", ""); !strings.Contains(rec.Body.String(), `"events":[]`) {
		t.Errorf("audit with no rows = %s, want \"events\":[]", rec.Body.String())
	}
	// The shared range parsing (parseRange, E6.6): the window reaches the
	// query as given, and a bad bound carries the shared message.
	if rec := do(t, h, http.MethodGet, "/api/v1/audit?from=2026-09-10T12:00:00Z&to=2026-09-10T13:00:00Z", ""); rec.Code != http.StatusOK ||
		!fq.gotAudit.From.Equal(time.Date(2026, 9, 10, 12, 0, 0, 0, time.UTC)) || !fq.gotAudit.To.Equal(time.Date(2026, 9, 10, 13, 0, 0, 0, time.UTC)) {
		t.Errorf("audit range: %d, query got from %s to %s", rec.Code, fq.gotAudit.From, fq.gotAudit.To)
	}
	if rec := do(t, h, http.MethodGet, "/api/v1/audit?from=notatime", ""); !strings.Contains(rec.Body.String(), "invalid from (expected RFC3339)") {
		t.Errorf("audit?from=notatime body = %s, want the shared message", rec.Body.String())
	}
}

// TestGroupAttackTenantScoping is the cross-tenant isolation test for the
// GROUP-scoped (total-group) attack path, which is gated by visibleGroupName
// (api.go) rather than by address. A total-group attack carries a group name
// but no single target address, so the scoped/admin filtering must match the
// group's owning tenant by name — not by GroupFor(addr). With two groups owned
// by DIFFERENT tenants (custA-web / custB-web from tenantAPIYAML), a scoped
// caller must see only its own tenant's group attack; an admin sees both.
func TestGroupAttackTenantScoping(t *testing.T) {
	t.Setenv("K_ADMIN", "admin-secret")
	t.Setenv("K_A", "a-secret")
	t.Setenv("K_B", "b-secret")
	s := testServer(t, storeFromYAML(t, tenantAPIYAML()))
	h := s.Handler()

	// One GROUP-scoped (total-group) attack per tenant-owned group. These have
	// no single target address; visibility is decided purely by group name →
	// owning tenant in visibleGroupName.
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeGroup, Group: "custA-web",
		Metric: engine.MetricPPS, Rate: 180000, Threshold: 150000, At: time.Now(),
	}, nil)
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeGroup, Group: "custB-web",
		Metric: engine.MetricMbps, Rate: 12000, Threshold: 10000, At: time.Now(),
	}, nil)

	// custA viewer: sees its own group attack, NOT custB's. The second clause
	// is what distinguishes "sees only own tenant" from "sees all" — without
	// the tenant gate this assertion fails.
	aSeen := groupAttackNames(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "a-secret", "").Body.Bytes())
	if !aSeen["custA-web"] || aSeen["custB-web"] {
		t.Errorf("custA viewer group attacks = %v, want only custA-web (custB-web must be hidden)", aSeen)
	}

	// custB operator: the mirror case — only custB's group attack.
	bSeen := groupAttackNames(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "b-secret", "").Body.Bytes())
	if !bSeen["custB-web"] || bSeen["custA-web"] {
		t.Errorf("custB operator group attacks = %v, want only custB-web (custA-web must be hidden)", bSeen)
	}

	// admin (unscoped): sees BOTH tenants' group attacks.
	adminSeen := groupAttackNames(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "admin-secret", "").Body.Bytes())
	if !adminSeen["custA-web"] || !adminSeen["custB-web"] {
		t.Errorf("admin group attacks = %v, want both custA-web and custB-web", adminSeen)
	}

	// A GROUP-scoped attack on an UNKNOWN group is hidden from any scoped
	// caller (visibleGroupName default-deny on no name match) but still visible
	// to the admin — so a refactor that fell back to "visible" on no match
	// would leak it.
	s.RecordAttackStarted(engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeGroup, Group: "no-such-group",
		Metric: engine.MetricPPS, Rate: 1, Threshold: 0, At: time.Now(),
	}, nil)
	if aSeen := groupAttackNames(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "a-secret", "").Body.Bytes()); aSeen["no-such-group"] {
		t.Errorf("custA viewer saw unknown-group attack %v, want default-deny", aSeen)
	}
	if adminSeen := groupAttackNames(t, reqWith(h, http.MethodGet, "/api/v1/attacks", "", "admin-secret", "").Body.Bytes()); !adminSeen["no-such-group"] {
		t.Errorf("admin missing unknown-group attack %v, want it visible", adminSeen)
	}
}
