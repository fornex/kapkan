package engine

import (
	"fmt"
	"strings"
	"testing"
)

// TestSingleLimitInEveryScope: with only mbps set, a small-packet flood at any
// rate is silent and a large-packet flood fires on mbps, whichever way the
// traffic is counted: per host, a group's total, outgoing, a whole prefix.
func TestSingleLimitInEveryScope(t *testing.T) {
	const pps = "thresholds:\n  pps: 80000\n  mbps: 1000\n  flows_per_sec: 35000\n"
	if !strings.Contains(baseYAML, pps) {
		t.Fatal("baseYAML's thresholds block changed; update this test")
	}
	base := strings.Replace(baseYAML, pps, "thresholds:\n  mbps: 1000\n", 1)
	in := func(e *Engine, host int, bytes, rate uint64) {
		e.Process(udpFlow(fmt.Sprintf("203.0.113.%d", host), bytes, 1, rate))
	}
	for name, tc := range map[string]struct {
		yaml   string
		inject func(e *Engine, bytes, rate uint64)
		scope  Scope
		dir    Direction
	}{
		"per host": {base, func(e *Engine, b, r uint64) { in(e, 20, b, r) }, ScopeHost, DirIncoming},
		"total": {
			strings.Replace(base, "mbps: 1000", "mbps: 900000", 1) +
				"hostgroups:\n  - name: pool\n    networks: [\"203.0.113.32/28\"]\n    calculation: total\n    thresholds: {mbps: 1000}\n",
			func(e *Engine, b, r uint64) { in(e, 34, b, r) }, ScopeGroup, DirIncoming,
		},
		"outgoing": {base + "thresholds_outgoing: {mbps: 1000}\n", func(e *Engine, b, r uint64) {
			fl := outboundFlow("203.0.113.77", r)
			fl.Bytes = b
			e.Process(fl)
		}, ScopeHost, DirOutgoing},
		"carpet": {
			strings.Replace(base, "mbps: 1000", "mbps: 900000", 1) +
				"carpet: {aggregation_prefix_v4: 24, min_hosts: 5, thresholds: {mbps: 1000}}\n",
			func(e *Engine, b, r uint64) {
				for h := 10; h < 20; h++ {
					in(e, h, b, r/10)
				}
			}, ScopePrefix, DirIncoming,
		},
	} {
		t.Run(name, func(t *testing.T) {
			clk := newMockClock()
			e := New(groupsStore(t, tc.yaml), WithClock(clk.Now), WithWindow(1))

			// 1M pps of 40-byte packets: 320 Mbps, under the one limit there is.
			tc.inject(e, 40, 1_000_000)
			runTick(e, clk)
			if evs := drainNow(e.Events()); len(evs) != 0 {
				t.Fatalf("a flood only pps would see was flagged: %+v", evs)
			}

			// 200k pps of 1250-byte packets: 2000 Mbps.
			tc.inject(e, 1250, 200_000)
			runTick(e, clk)
			evs := drainNow(e.Events())
			if len(evs) != 1 {
				t.Fatalf("got %d events, want one start: %+v", len(evs), evs)
			}
			ev := evs[0]
			if ev.Kind != AttackStarted || ev.Metric != MetricMbps || ev.Scope != tc.scope || ev.Direction != tc.dir {
				t.Errorf("event = %v on %s, scope %v, direction %v; want a start on mbps, scope %v, direction %v",
					ev.Kind, ev.Metric, ev.Scope, ev.Direction, tc.scope, tc.dir)
			}
		})
	}
}
