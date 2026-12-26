package engine

import (
	"net/netip"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/metrics"
)

var trustedNet = []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}

// TestTrustedRemoteLeftOut: a flood exchanged with a trusted network, in either
// direction, starts nothing and leaves no trace of the host; the same flood from
// anyone else fires; and an emptied list restores detection.
func TestTrustedRemoteLeftOut(t *testing.T) {
	clk := newMockClock()
	e := New(groupsStore(t, directionsYAML), WithClock(clk.Now), WithWindow(1))
	events := drain(e)
	e.SetTrusted(trustedNet)

	in := udpFlow("203.0.113.7", 100, 1, 1000)
	in.SrcAddr = netip.MustParseAddr("198.51.100.9")
	out := outboundFlow("203.0.113.8", 1000) // to 198.51.100.9
	flood := func() {
		for i := 0; i < 200; i++ {
			e.Process(in)
			e.Process(out)
		}
		clk.Advance(time.Second)
		e.evalTick(clk.Now())
	}

	b0, p0 := testutil.ToFloat64(metrics.TrustedBytes.WithLabelValues("in")), testutil.ToFloat64(metrics.TrustedPackets.WithLabelValues("out"))
	flood()
	expectQuiet(t, events)
	if hosts := e.Snapshot(); len(hosts) != 0 {
		t.Errorf("trusted traffic is tracked: %+v", hosts)
	}
	if got := testutil.ToFloat64(metrics.TrustedBytes.WithLabelValues("in")) - b0; got != 200*100*1000 {
		t.Errorf("trusted bytes in = %v, want them sampling-corrected", got)
	}
	if got := testutil.ToFloat64(metrics.TrustedPackets.WithLabelValues("out")) - p0; got != 200*1000 {
		t.Errorf("trusted packets out = %v", got)
	}

	stranger := in
	stranger.SrcAddr = netip.MustParseAddr("192.0.2.9")
	for i := 0; i < 200; i++ {
		e.Process(stranger)
	}
	clk.Advance(time.Second)
	e.evalTick(clk.Now())
	expectStart(t, events, MetricPPS, DirIncoming)

	// the same flood again on a fresh engine whose list was emptied by a reload
	e = New(groupsStore(t, directionsYAML), WithClock(clk.Now), WithWindow(1))
	events = drain(e)
	e.SetTrusted(trustedNet)
	e.SetTrusted(nil)
	for i := 0; i < 200; i++ {
		e.Process(out)
	}
	clk.Advance(time.Second)
	e.evalTick(clk.Now())
	expectStart(t, events, MetricPPS, DirOutgoing)
}

// TestTrustedIsTheRemoteEnd: a trusted DESTINATION inside networks[] does not
// exempt what strangers send it, or a list naming the operator's own space would
// switch that space's protection off.
func TestTrustedIsTheRemoteEnd(t *testing.T) {
	clk := newMockClock()
	e := New(groupsStore(t, directionsYAML), WithClock(clk.Now), WithWindow(1))
	events := drain(e)
	e.SetTrusted([]netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")})
	f := udpFlow("203.0.113.7", 100, 1, 1000)
	f.SrcAddr = netip.MustParseAddr("192.0.2.9")
	for i := 0; i < 200; i++ {
		e.Process(f)
	}
	clk.Advance(time.Second)
	e.evalTick(clk.Now())
	expectStart(t, events, MetricPPS, DirIncoming)
}

func BenchmarkProcessTrusted(b *testing.B) {
	cfg, err := config.Parse([]byte(baseYAML))
	if err != nil {
		b.Fatal(err)
	}
	e := New(config.NewStore("", cfg), WithWindow(5))
	// a realistic table that matches nothing in the pool: the cost every other
	// flow pays once a list is configured
	var ps []netip.Prefix
	for i := 0; i < 2000; i++ {
		ps = append(ps, netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 8), byte(i), 0}), 24))
	}
	e.SetTrusted(ps)
	flows := benchFlows(false)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for i := 0; pb.Next(); i++ {
			e.Process(flows[i&(len(flows)-1)])
		}
	})
}
