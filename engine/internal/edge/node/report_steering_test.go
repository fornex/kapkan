package node

// The self-report's steering block (report_steering.go): what it copies from
// /healthz's steering object and what it leaves there, whose reads it counts,
// that it stays small enough never to be cut, and that it reaches the brain.
// The tests that run a node call t.Parallel and read no metric, as the
// steering tests do (steering_test.go).

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/api"
	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/edge/apply"
	"github.com/kapkan-io/kapkan/internal/edge/steer"
)

// steerReportAt is the instant the hand-built statuses are read around.
var steerReportAt = time.Date(2026, 12, 22, 10, 0, 30, 0, time.UTC)

// steerReportStatus is a SteeringStatus with every field set, its start in a
// zone other than UTC. Beside what the report copies it carries all the
// report must leave on /healthz: the interval, the tick, the first entry, the
// any-reader ConsumedAt and Consumer (a monitor's read, the newest of all),
// and per target the warning, the evaluation time, the inputs, the
// hold-down's end and the readers that are not the speaker — a monitor's
// (newest), an unnamed one's (newer than the speaker's) and a -steer run's.
func steerReportStatus() SteeringStatus {
	t := steerReportAt
	monitor := SteerReader{Consumer: "monitor", At: t, Verdict: steer.StateWithdraw, Since: t.Add(-time.Minute)}
	return SteeringStatus{
		Enabled: true, IntervalSeconds: 1, At: t.Add(-200 * time.Millisecond),
		StartedAt:  t.Add(-time.Hour).In(time.FixedZone("UTC+3", 3*60*60)),
		Drained:    &SteerDrain{Reason: "maint", Since: t},
		FirstEntry: &SteerFirstEntry{Pending: steer.TriNo, Zones: 3, Ready: 3},
		ConsumedAt: t, Consumer: &monitor,
		Targets: []SteerAnswer{
			{
				Target: "192.0.2.10", Verdict: steer.StateWithdraw, Reason: steer.ReasonRefused,
				Since: t.Add(-time.Minute), RejoinAt: t.Add(10 * time.Second),
				Warning: steer.ReasonNoZones, At: t.Add(-200 * time.Millisecond),
				HoldDown: SteerHoldDown{Level: 2, Until: t.Add(10 * time.Second)},
				Inputs: &SteerInputs{
					Triggers: SteerTriggers{Refused: true}, Probe: steer.ClassRefused,
					Gates: SteerGates{GenerationLive: true, Zones: 3, DrainKnown: true},
				},
				Readers: []SteerReader{
					monitor,
					{Consumer: "anonymous", At: t.Add(-500 * time.Millisecond), Verdict: steer.StateWithdraw, Since: t.Add(-time.Minute)},
					{Consumer: SteerConsumerBird, Dry: true, At: t.Add(-time.Second), Verdict: steer.StateWithdraw, Since: t.Add(-time.Minute)},
				},
			},
			{
				Target: "2001:db8::10", Verdict: steer.StateAnnounce, Reason: steer.ReasonOK,
				Since: t.Add(-2 * time.Hour), At: t.Add(-200 * time.Millisecond),
				Readers: []SteerReader{
					{Consumer: SteerConsumerCLI, At: t.Add(-2 * time.Second), Verdict: steer.StateAnnounce, Since: t.Add(-2 * time.Hour)},
					{Consumer: SteerConsumerBird, Dry: true, At: t.Add(-3 * time.Second), Verdict: steer.StateAnnounce, Since: t.Add(-2 * time.Hour)},
				},
			},
		},
	}
}

// steerJSON is v as the wire carries it, for failure messages.
func steerJSON(v any) string {
	raw, err := json.Marshal(v)
	if err != nil {
		return fmt.Sprintf("<%v>", err)
	}
	return string(raw)
}

// TestSteerReportNamedSubset pins the block field by field: what is copied,
// and that the reads counted are the speaker's alone — never the status's own
// ConsumedAt and Consumer, which any reader moves, and never a monitor's, an
// unnamed reader's or a -steer run's read under the default speaker.
func TestSteerReportNamedSubset(t *testing.T) {
	at := steerReportAt
	now := time.Date(2026, 12, 22, 13, 0, 31, 5, time.FixedZone("UTC+3", 3*60*60))
	got := steerReportOf(steerReportStatus(), SteerSpeaker(""), now)
	want := &api.EdgeReportSteering{
		Enabled:   true,
		At:        now.UTC(),
		StartedAt: at.Add(-time.Hour),
		Drained:   &api.EdgeReportSteerDrain{Reason: "maint", Since: at},
		VIPs: []api.EdgeReportSteerVIP{
			{
				Address: "192.0.2.10", Verdict: "withdraw", Reason: "refused",
				Since: at.Add(-time.Minute), RejoinAt: at.Add(10 * time.Second), Flaps: 2,
				ConsumedAt: at.Add(-time.Second),
			},
			{
				Address: "2001:db8::10", Verdict: "announce", Reason: "ok",
				Since:      at.Add(-2 * time.Hour),
				ConsumedAt: at.Add(-3 * time.Second),
			},
		},
		ConsumedAt: at.Add(-time.Second),
		Consumer:   &api.EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the report's steering block:\n got %s\nwant %s", steerJSON(got), steerJSON(want))
	}
	if got.At.Location() != time.UTC || got.StartedAt.Location() != time.UTC {
		t.Fatalf("at is in %v and started_at in %v, want UTC", got.At.Location(), got.StartedAt.Location())
	}
}

// TestSteerReportSpeakerNames pins whose reads count: steering.consumer when
// set, else the shipped bird2 consumer's name alone — never -steer's by
// default — and that a name nobody reads under leaves the block unread.
func TestSteerReportSpeakerNames(t *testing.T) {
	if got := SteerSpeaker(""); got != "kapkan-steer-bird" {
		t.Fatalf(`SteerSpeaker("") = %q, want kapkan-steer-bird`, got)
	}
	if got := SteerSpeaker("mybird"); got != "mybird" {
		t.Fatalf(`SteerSpeaker("mybird") = %q, want mybird`, got)
	}
	at, now := steerReportAt, steerReportAt.Add(time.Second)

	// A speaker driven through -steer, named in steering.consumer: its read of
	// the second target counts, and the bird's reads do not.
	st := steerReportStatus()
	rs := steerReportOf(st, SteerSpeaker(SteerConsumerCLI), now)
	if !rs.VIPs[0].ConsumedAt.IsZero() || !rs.VIPs[1].ConsumedAt.Equal(at.Add(-2*time.Second)) ||
		!rs.ConsumedAt.Equal(at.Add(-2*time.Second)) || rs.Consumer == nil ||
		*rs.Consumer != (api.EdgeReportSteerConsumer{Name: "kapkan-edge-steer", Dry: false}) {
		t.Fatalf("speaker kapkan-edge-steer: %s", steerJSON(rs))
	}

	// A name nobody has read under: no consumer, nothing read.
	rs = steerReportOf(st, SteerSpeaker("mybird"), now)
	if rs.Consumer != nil || !rs.ConsumedAt.IsZero() || !rs.VIPs[0].ConsumedAt.IsZero() || !rs.VIPs[1].ConsumedAt.IsZero() {
		t.Fatalf("speaker mybird, never read: %s", steerJSON(rs))
	}

	// Its reads, once there are some: each target its own, and the node-wide
	// read the newest across the targets — here the last target's, dry.
	st.Targets[0].Readers = append(st.Targets[0].Readers, SteerReader{Consumer: "mybird", At: at.Add(-6 * time.Second), Verdict: steer.StateWithdraw})
	st.Targets[1].Readers = append(st.Targets[1].Readers, SteerReader{Consumer: "mybird", Dry: true, At: at.Add(-5 * time.Second), Verdict: steer.StateAnnounce})
	rs = steerReportOf(st, SteerSpeaker("mybird"), now)
	if !rs.VIPs[0].ConsumedAt.Equal(at.Add(-6*time.Second)) || !rs.VIPs[1].ConsumedAt.Equal(at.Add(-5*time.Second)) ||
		!rs.ConsumedAt.Equal(at.Add(-5*time.Second)) || rs.Consumer == nil ||
		*rs.Consumer != (api.EdgeReportSteerConsumer{Name: "mybird", Dry: true}) {
		t.Fatalf("speaker mybird, read: %s", steerJSON(rs))
	}
}

// TestSteerReportOff pins steering off as {"enabled":false} and nothing else
// — the brain tells "off" from "a node too old to say" by it — both from
// steerReportOf and from a running node with no steering block in edge.yaml.
func TestSteerReportOff(t *testing.T) {
	t.Parallel()
	const off = `{"enabled":false}`
	if got := steerJSON(steerReportOf(SteeringStatus{}, SteerSpeaker(""), steerReportAt)); got != off {
		t.Fatalf("steering off: %s, want %s", got, off)
	}
	// Whatever else a status that is off carries stays out.
	st := steerReportStatus()
	st.Enabled = false
	if got := steerJSON(steerReportOf(st, SteerSpeaker(""), steerReportAt)); got != off {
		t.Fatalf("steering off, the status full: %s, want %s", got, off)
	}

	brain := &fakeBrain{}
	brain.set(testDoc(10), `"v1"`)
	srv := httptest.NewServer(brain)
	defer srv.Close()
	state, sockets := shortDirs(t)
	n := newNode(t, srv, state, sockets, &fakeTester{}, &fakeReloader{})
	stop := run(t, n)
	var rep api.EdgeReport
	waitFor(t, "a report", func() bool {
		var ok bool
		rep, ok = brain.lastReport()
		return ok
	})
	if err := stop(); err != nil {
		t.Fatal(err)
	}
	if rep.Steering == nil {
		t.Fatal("a node with steering off sent no steering block; the brain would take it for a node older than E7.4")
	}
	if got := steerJSON(rep.Steering); got != off {
		t.Fatalf("a node with steering off sent steering %s, want %s", got, off)
	}
}

// TestSteerReportFieldMap pins the split between the report and /healthz: a
// field added to the status object or to a target's answer must be put on one
// side by hand, and the block's json keys are exactly the ones the brain and
// the console read.
func TestSteerReportFieldMap(t *testing.T) {
	const classify = "classify it: copy it in steerReportOf, or keep it on /healthz"
	split := func(rt reflect.Type, copied, healthzOnly []string) {
		t.Helper()
		listed := map[string]int{}
		for _, f := range slices.Concat(copied, healthzOnly) {
			listed[f]++
		}
		for i := range rt.NumField() {
			name := rt.Field(i).Name
			switch listed[name] {
			case 0:
				t.Errorf("%s.%s is neither copied into the report nor kept on /healthz by this test's lists: %s", rt.Name(), name, classify)
			case 1:
			default:
				t.Errorf("%s.%s is listed both as copied and as /healthz-only: %s", rt.Name(), name, classify)
			}
			delete(listed, name)
		}
		for name := range listed {
			t.Errorf("%s has no field %s, which this test lists: %s", rt.Name(), name, classify)
		}
	}
	split(reflect.TypeOf(SteeringStatus{}),
		[]string{"Enabled", "StartedAt", "Drained", "Targets"},
		[]string{"IntervalSeconds", "At", "FirstEntry", "ConsumedAt", "Consumer"})
	split(reflect.TypeOf(SteerAnswer{}),
		[]string{"Target", "Verdict", "Reason", "Since", "RejoinAt", "HoldDown", "Readers"},
		[]string{"Warning", "At", "Inputs"})

	keys := func(rt reflect.Type, want ...string) {
		t.Helper()
		var got []string
		for i := range rt.NumField() {
			if name, _, _ := strings.Cut(rt.Field(i).Tag.Get("json"), ","); name != "" && name != "-" {
				got = append(got, name)
			}
		}
		slices.Sort(got)
		slices.Sort(want)
		if !slices.Equal(got, want) {
			t.Errorf("api.%s's json keys are %v, want %v: %s", rt.Name(), got, want, classify)
		}
	}
	keys(reflect.TypeOf(api.EdgeReportSteering{}), "enabled", "at", "started_at", "drained", "vips", "consumed_at", "consumer")
	keys(reflect.TypeOf(api.EdgeReportSteerVIP{}), "address", "verdict", "reason", "since", "rejoin_at", "flaps", "consumed_at")
}

// steerWorstStatus is the largest status steerReportOf can be handed: the
// most targets a node steers, each keyed by the longest address text, with
// the longest verdict reason, a two-digit level, a read by the longest name
// the node records, every time with nanoseconds, and the node-wide drain's
// reason at its bound, made of a character JSON escapes to six bytes.
func steerWorstStatus(speaker string) SteeringStatus {
	at := time.Date(2026, 12, 22, 10, 0, 0, 123456789, time.UTC)
	st := SteeringStatus{
		Enabled:   true,
		StartedAt: at,
		Drained:   &SteerDrain{Reason: steerText(strings.Repeat("<", 300), steerReasonMax), Since: at},
	}
	for i := range steerMaxTargets {
		st.Targets = append(st.Targets, SteerAnswer{
			Target:  fmt.Sprintf("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ff%02x", i),
			Verdict: steer.StateWithdraw, Reason: steer.ReasonUnmanaged,
			Since: at, RejoinAt: at, HoldDown: SteerHoldDown{Level: 64, Until: at},
			Readers: []SteerReader{{Consumer: speaker, At: at, Verdict: steer.StateWithdraw, Since: at}},
		})
	}
	return st
}

// steerClone is a deep copy of a steering block.
func steerClone(rs *api.EdgeReportSteering) *api.EdgeReportSteering {
	c := *rs
	c.VIPs = slices.Clone(rs.VIPs)
	if rs.Drained != nil {
		d := *rs.Drained
		c.Drained = &d
	}
	if rs.Consumer != nil {
		k := *rs.Consumer
		c.Consumer = &k
	}
	return &c
}

// TestSteerReportBounded pins why the block is never cut: at its worst it
// stays under 20 KiB, so trimReport, which measures the whole report and cuts
// everything else first, leaves it whole and untouched and still fits the
// body limit beside the largest test error the node reports.
func TestSteerReportBounded(t *testing.T) {
	speaker := strings.Repeat("s", 64)
	if SteerSpeaker(speaker) != speaker || !steerConsumerRe.MatchString(speaker) {
		t.Fatalf("a 64-character name is not one the node records: the worst case is wrong")
	}
	now := time.Date(2026, 12, 22, 10, 0, 1, 987654321, time.UTC)
	rs := steerReportOf(steerWorstStatus(speaker), SteerSpeaker(speaker), now)
	if len(rs.VIPs) != steerMaxTargets || rs.Consumer == nil || rs.VIPs[steerMaxTargets-1].ConsumedAt.IsZero() {
		t.Fatalf("the worst case is not built as intended: %d vips, consumer %+v", len(rs.VIPs), rs.Consumer)
	}
	raw, err := json.Marshal(rs)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("the worst steering block marshals to %d bytes", len(raw))
	if len(raw) > 20<<10 {
		t.Fatalf("the worst steering block is %d bytes, over 20 KiB: the report's budget for the rest shrinks below 40 KiB", len(raw))
	}

	rep := api.EdgeReport{
		Version: "1.11.0",
		Terminator: &api.EdgeReportTerminator{
			Kind: "nginx", Version: "1.27.4", Generation: 7,
			TestError: strings.Repeat("<", 4096), // the most of nginx -t's output the node keeps
		},
		Steering: rs,
	}
	for i := range 3000 {
		rep.Certs = append(rep.Certs, api.EdgeReportCert{Zone: fmt.Sprintf("cert-%060d.example", i), NotAfter: now, Issuer: "pebble"})
	}
	for i := range 2000 {
		rep.Zones = append(rep.Zones, api.EdgeReportZone{Zone: fmt.Sprintf("zone-%040d.example", i), Requests: 1})
	}
	if b, _ := json.Marshal(rep); len(b) <= maxReportBytes {
		t.Fatalf("the report must exceed the body limit to exercise the trim: %d bytes", len(b))
	}
	before := steerClone(rs)
	out := trimReport(rep)
	body, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) > maxReportBytes {
		t.Fatalf("the trimmed report is %d bytes, over the %d the node sends", len(body), maxReportBytes)
	}
	if out.CertsTruncated == 0 && out.ZonesTruncated == 0 {
		t.Fatalf("nothing was cut: the trim was not exercised (certs %d, zones %d)", len(out.Certs), len(out.Zones))
	}
	if out.Steering != rs {
		t.Fatal("trimReport replaced the steering block")
	}
	if !reflect.DeepEqual(out.Steering, before) {
		t.Fatalf("trimReport changed the steering block:\n got %s\nwant %s", steerJSON(out.Steering), steerJSON(before))
	}
}

// TestSteerReportReachesBrain runs a node: its reports carry the verdict
// /steer serves and the speaker's read of it — the shipped consumer's name by
// default — and neither an unnamed reader's read, nor a monitor's, nor a
// -steer run's moves what they say was read. Every report, the first
// included, carries the start of steering /healthz shows, recorded in UTC
// after the node's startup.
func TestSteerReportReachesBrain(t *testing.T) {
	t.Parallel()
	// A slow terminator probe: startup work Run does before steering starts.
	var probed atomic.Pointer[time.Time]
	r := steerNode(t, func(o *Options, _ *steerRig) {
		probe := o.Prober
		o.Prober = func(ctx context.Context, binary string) (apply.Terminator, error) {
			time.Sleep(300 * time.Millisecond)
			term, err := probe(ctx, binary)
			now := time.Now()
			probed.Store(&now)
			return term, err
		}
	})
	q := "?vip=" + steerVIP
	r.announced(q)

	// Only unnamed reads so far: a report built after the announce says the
	// speaker never read it.
	var rep api.EdgeReport
	waitFor(t, "a report of the announce", func() bool {
		var ok bool
		rep, ok = r.brain.lastReport()
		return ok && rep.Steering != nil && len(rep.Steering.VIPs) == 1 && rep.Steering.VIPs[0].Verdict == "announce"
	})
	if s := rep.Steering; s.Consumer != nil || !s.ConsumedAt.IsZero() || !s.VIPs[0].ConsumedAt.IsZero() {
		t.Fatalf("an unnamed reader's reads were counted for the speaker: %s", steerJSON(s))
	}

	g := r.get(q + "&consumer=" + SteerConsumerBird + "&dry=1")
	if g.code != http.StatusOK {
		t.Fatalf("the speaker's read: %s", g)
	}
	waitFor(t, "a report of the speaker's read", func() bool {
		var ok bool
		rep, ok = r.brain.lastReport()
		return ok && rep.Steering != nil && rep.Steering.Consumer != nil
	})
	s := rep.Steering
	if !s.Enabled || s.At.IsZero() || len(s.VIPs) != 1 {
		t.Fatalf("the steering block: %s", steerJSON(s))
	}
	v := s.VIPs[0]
	if v.Address != steerVIP || v.Verdict != g.ans.Verdict.String() || v.Reason != string(g.ans.Reason) || !v.Since.Equal(g.ans.Since) {
		t.Fatalf("the report's %s is %s %s since %v; /steer served %s %s since %v",
			steerVIP, v.Verdict, v.Reason, v.Since, g.ans.Verdict, g.ans.Reason, g.ans.Since)
	}
	if v.ConsumedAt.IsZero() || !s.ConsumedAt.Equal(v.ConsumedAt) ||
		*s.Consumer != (api.EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true}) {
		t.Fatalf("the speaker's read: %s", steerJSON(s))
	}
	read := s.ConsumedAt

	// A monitor's read, then a -steer run's: /healthz's newest read moves to
	// them, the report's stays the speaker's.
	for _, c := range []string{"monitor", SteerConsumerCLI} {
		if g := r.get(q + "&consumer=" + c); g.code != http.StatusOK {
			t.Fatalf("%s's read: %s", c, g)
		}
	}
	if st := r.status(); st.Consumer == nil || st.Consumer.Consumer != SteerConsumerCLI {
		t.Fatalf("/healthz's newest read is %+v, want %s's", st.Consumer, SteerConsumerCLI)
	}
	mark := time.Now()
	waitFor(t, "a report built after the other reads", func() bool {
		var ok bool
		rep, ok = r.brain.lastReport()
		return ok && rep.Steering != nil && rep.Steering.At.After(mark)
	})
	s = rep.Steering
	if s.Consumer == nil || *s.Consumer != (api.EdgeReportSteerConsumer{Name: "kapkan-steer-bird", Dry: true}) ||
		!s.ConsumedAt.Equal(read) || len(s.VIPs) != 1 || !s.VIPs[0].ConsumedAt.Equal(read) {
		t.Fatalf("another reader's read moved the speaker's (read at %v): %s", read, steerJSON(s))
	}

	// The start of steering, which the brain ages a never-read address from:
	// recorded once, in UTC, after the node's startup (the slow probe here)
	// and before the first report, so /healthz shows it and every report
	// carries that one, never after the report's own at. Recorded any
	// earlier, a slow startup would use up the 30 s the brain gives an
	// address its speaker has never read.
	start := r.status().StartedAt
	probedAt := probed.Load()
	if probedAt == nil {
		t.Fatal("the terminator probe never ran")
	}
	if start.IsZero() || start.Before(*probedAt) {
		t.Fatalf("/healthz's started_at is %v, before the startup's probe returned at %v", start, probedAt.UTC())
	}
	if st := r.n.SteeringStatus(); !st.StartedAt.Equal(start) || st.StartedAt.Location() != time.UTC {
		t.Fatalf("SteeringStatus's started_at is %v; want %v, in UTC", st.StartedAt, start.UTC())
	}
	r.brain.mu.Lock()
	reports := slices.Clone(r.brain.reports)
	r.brain.mu.Unlock()
	for i, rep := range reports {
		if s := rep.Steering; s == nil || !s.StartedAt.Equal(start) || s.At.Before(start) {
			t.Fatalf("report %d of %d carries steering %s; want started_at %v, no later than its at", i+1, len(reports), steerJSON(s), start)
		}
	}
}

// TestSteerWireVocabulary pins the words the node, the brain, the console and
// edge.yaml share, so none of them drifts from the others: the verdicts and
// the node's own target by steer's names, the reasons a verdict carries, the
// consumers' names, and steering.consumer's rule against the reader names
// the node records as given.
func TestSteerWireVocabulary(t *testing.T) {
	for _, c := range []struct {
		wire  string
		state steer.State
	}{
		{api.EdgeSteerAnnounce, steer.StateAnnounce},
		{api.EdgeSteerWithdraw, steer.StateWithdraw},
		{api.EdgeSteerDrain, steer.StateDrain},
		{api.EdgeSteerUnknown, steer.StateUnknown},
	} {
		if c.wire != c.state.String() {
			t.Errorf("the wire names verdict %v %q", c.state, c.wire)
		}
	}
	if api.EdgeSteerNodeTarget != steer.NodeKey {
		t.Errorf("the wire names the node's own target %q, steer %q", api.EdgeSteerNodeTarget, steer.NodeKey)
	}
	reasons := []steer.Reason{
		steer.ReasonOK, steer.ReasonRefused, steer.ReasonNotTLS, steer.ReasonUnbound,
		steer.ReasonDrained, steer.ReasonNewNode, steer.ReasonStarting, steer.ReasonStale,
	}
	var want []string
	for _, r := range reasons {
		want = append(want, string(r))
	}
	if !slices.Equal(api.EdgeSteerReasons, want) {
		t.Errorf("api.EdgeSteerReasons = %q, want steer's %q", api.EdgeSteerReasons, want)
	}
	if SteerConsumerBird != "kapkan-steer-bird" || SteerConsumerCLI != "kapkan-edge-steer" {
		t.Errorf("the consumers' names are %q and %q", SteerConsumerBird, SteerConsumerCLI)
	}

	names := []string{
		"", "a", "A1._-", "kapkan-steer-bird", "-x", ".x", "_x", "x y", "x/y",
		strings.Repeat("a", 64), strings.Repeat("a", 65), "anonymous", "invalid", "Anonymous",
	}
	for _, n := range names {
		accepted := config.CheckSteeringConsumer(n) == nil
		recorded := n == "" || (steerConsumerRe.MatchString(n) && n != "anonymous" && n != "invalid")
		if accepted != recorded {
			t.Errorf("steering.consumer %q: edge.yaml accepts it %v, the node records it as given %v", n, accepted, recorded)
		}
	}
}
