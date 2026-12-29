package engine

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/flow"
	"github.com/kapkan-io/kapkan/internal/geoip"
)

// exportersYAML adds outgoing detection and names for one of two routers.
func exportersYAML() string {
	return strings.Replace(baseYAML, "thresholds:", `thresholds_outgoing:
  pps: 1000
exporters:
  - address: "192.0.2.21"
    name: "border-1"
    interfaces: { 101: "uplink-a" }
thresholds:`, 1)
}

func storeFor(t *testing.T, yaml string) *config.Store {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse config: %v", err)
	}
	return config.NewStore("", cfg)
}

func startedSample(t *testing.T, events chan Event) (Event, *AttackSample) {
	t.Helper()
	select {
	case ev := <-events:
		if ev.Kind != AttackStarted || ev.Sample == nil {
			t.Fatalf("event = %v, sample = %v, want AttackStarted with a sample", ev.Kind, ev.Sample)
		}
		return ev, ev.Sample
	case <-time.After(time.Second):
		t.Fatal("no AttackStarted")
	}
	return Event{}, nil
}

// TestAttributionListsReachFifty: 60 source networks in 60 countries keep the
// 50 heaviest of each, while the addresses stay at five. Shares are against
// TotalPackets, which still counts what the lists cut.
func TestAttributionListsReachFifty(t *testing.T) {
	m := map[netip.Addr]geoip.Info{}
	for i := 0; i < 60; i++ {
		m[netip.MustParseAddr(fmt.Sprintf("198.51.100.%d", i+1))] = geoip.Info{
			ASN: uint32(64500 + i), Org: "Net", Country: string([]byte{'A' + byte(i/26), 'A' + byte(i%26)}),
		}
	}
	clk := newMockClock()
	e := New(testStore(t), WithClock(clk.Now), WithWindow(1), WithGeoIP(fakeGeo{hasASN: true, hasCountry: true, m: m}))
	events := drain(e)
	var want uint64
	for i := 0; i < 60; i++ {
		// One record each, i+1 packets heavy: the buffer holds only so many
		// records of one host.
		f := attackerFlow(fmt.Sprintf("198.51.100.%d", i+1), "203.0.113.20", 123, 1000)
		f.Packets = uint64(i + 1)
		e.Process(f)
		want += f.Packets * 1000
	}
	runTick(e, clk)
	_, s := startedSample(t, events)

	if len(s.TopASNs) != 50 || len(s.TopCountries) != 50 || len(s.TopSources) != 5 {
		t.Fatalf("lengths: asns %d, countries %d, sources %d, want 50, 50, 5", len(s.TopASNs), len(s.TopCountries), len(s.TopSources))
	}
	if s.TopASNs[0].Key != "AS64559 Net" || s.TopCountries[0].Key != "CH" || s.TopCountries[0].Packets != 60000 {
		t.Errorf("heaviest = %+v / %+v, want AS64559 and CH with 60000", s.TopASNs[0], s.TopCountries[0])
	}
	if s.TopASNs[49].Packets != 11000 {
		t.Errorf("50th AS = %+v, want 11000 packets (the ten lightest cut)", s.TopASNs[49])
	}
	if s.TotalPackets != want {
		t.Errorf("TotalPackets = %d, want %d", s.TotalPackets, want)
	}

	b := s.Brief()
	if len(b.TopASNs) != 5 || len(b.TopCountries) != 5 || len(s.TopASNs) != 50 {
		t.Errorf("Brief: %d ASNs, %d countries, original left with %d; want 5, 5, 50", len(b.TopASNs), len(b.TopCountries), len(s.TopASNs))
	}
	if (*AttackSample)(nil).Brief() != nil {
		t.Error("Brief of a nil sample is not nil")
	}
}

// TestCountriesNeedTheirDatabase: each breakdown appears only with its own
// database, and a source the database cannot place is counted as unknown.
func TestCountriesNeedTheirDatabase(t *testing.T) {
	a7 := netip.MustParseAddr("198.51.100.7")
	for _, tc := range []struct {
		name          string
		geo           fakeGeo
		asns, country int
	}{
		{"asn only", fakeGeo{hasASN: true, m: map[netip.Addr]geoip.Info{a7: {ASN: 64500}}}, 2, 0},
		{"country only", fakeGeo{hasCountry: true, m: map[netip.Addr]geoip.Info{a7: {Country: "RU"}}}, 0, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newMockClock()
			e := New(testStore(t), WithClock(clk.Now), WithWindow(1), WithGeoIP(tc.geo))
			events := drain(e)
			for i := 0; i < 150; i++ {
				e.Process(attackerFlow("198.51.100.7", "203.0.113.20", 123, 1000))
			}
			for i := 0; i < 50; i++ {
				e.Process(attackerFlow("198.51.100.8", "203.0.113.20", 123, 1000))
			}
			runTick(e, clk)
			_, s := startedSample(t, events)
			if len(s.TopASNs) != tc.asns || len(s.TopCountries) != tc.country {
				t.Fatalf("asns = %+v, countries = %+v, want %d and %d entries", s.TopASNs, s.TopCountries, tc.asns, tc.country)
			}
			if tc.country > 0 && (s.TopCountries[0].Key != "RU" || s.TopCountries[1].Key != "unknown") {
				t.Errorf("countries = %+v, want RU then unknown", s.TopCountries)
			}
		})
	}
}

// TestTopInterfaces: an incoming attack is credited to the INPUT interface of
// the router that exported it, an outgoing one to the OUTPUT interface; names
// come from the config, and whatever it does not name keeps its number.
func TestTopInterfaces(t *testing.T) {
	r1, r2 := netip.MustParseAddr("192.0.2.21"), netip.MustParseAddr("192.0.2.22")
	for _, tc := range []struct {
		name     string
		src, dst string
		dir      Direction
	}{
		{"incoming", "198.51.100.7", "203.0.113.20", DirIncoming},
		{"outgoing", "203.0.113.20", "198.51.100.7", DirOutgoing},
	} {
		t.Run(tc.name, func(t *testing.T) {
			clk := newMockClock()
			e := New(storeFor(t, exportersYAML()), WithClock(clk.Now), WithWindow(1))
			events := drain(e)
			send := func(exp netip.Addr, in, out uint32, n int) {
				for i := 0; i < n; i++ {
					f := attackerFlow(tc.src, tc.dst, 123, 1000)
					f.Exporter, f.InIf, f.OutIf = exp, in, out
					e.Process(f)
				}
			}
			send(r1, 101, 900, 120)
			send(r2, 7, 900, 60)
			send(r2, 5, 900, 20)
			runTick(e, clk)
			ev, s := startedSample(t, events)
			if ev.Direction != tc.dir {
				t.Fatalf("direction = %q, want %q", ev.Direction, tc.dir)
			}
			got := s.TopInterfaces
			if tc.dir == DirOutgoing {
				if len(got) != 2 || got[0].IfIndex != 900 || got[0].Packets != 120000 || got[1].Packets != 80000 {
					t.Fatalf("interfaces = %+v, want both routers' output interface 900", got)
				}
				return
			}
			if len(got) != 3 {
				t.Fatalf("interfaces = %+v, want 3", got)
			}
			if got[0] != (InterfaceCounter{Exporter: "192.0.2.21", ExporterName: "border-1", IfIndex: 101, Interface: "uplink-a", Packets: 120000, Bytes: 120000 * 468}) {
				t.Errorf("first = %+v", got[0])
			}
			if got[1] != (InterfaceCounter{Exporter: "192.0.2.22", IfIndex: 7, Packets: 60000, Bytes: 60000 * 468}) {
				t.Errorf("second = %+v, want the unnamed router's interface 7", got[1])
			}
			if got[2].IfIndex != 5 {
				t.Errorf("third = %+v, want interface 5", got[2])
			}
		})
	}
}

// TestSampleCountsAtDetectorRate: a router whose edge interface is sampled in
// both directions counts at half its rate, in the sample as in the detector.
// The raw record keeps the rate the router reported.
func TestSampleCountsAtDetectorRate(t *testing.T) {
	clk := newMockClock()
	e := New(storeFor(t, boundaryYAML), WithClock(clk.Now), WithWindow(1))
	events := drain(e)
	for _, r := range []struct {
		exporter string
		in       uint32
		n        int
	}{{"10.0.0.2", 100, 120}, {"10.0.0.3", 7, 60}} {
		for i := 0; i < r.n; i++ {
			f := attackerFlow("198.51.100.7", "203.0.113.20", 123, 1000)
			f.Exporter, f.InIf = netip.MustParseAddr(r.exporter), r.in
			e.Process(f)
		}
	}
	runTick(e, clk)
	_, s := startedSample(t, events)
	if len(s.TopInterfaces) != 2 || s.TopInterfaces[0].Packets != 60000 || s.TopInterfaces[1].Packets != 60000 {
		t.Errorf("interfaces = %+v, want 60000 packets through each", s.TopInterfaces)
	}
	if s.TotalPackets != 120000 {
		t.Errorf("total = %d, want 120000", s.TotalPackets)
	}
	if len(s.Flows) == 0 || s.Flows[0].SamplingRate != 1000 {
		t.Errorf("flows = %+v, want the reported rate 1000", s.Flows)
	}
}

// TestSFlowInterfaceFormat: a compact sFlow field that is not an ifIndex reads
// as an unknown interface; the same number from NetFlow is an ifIndex.
func TestSFlowInterfaceFormat(t *testing.T) {
	exp := netip.MustParseAddr("192.0.2.22")
	for _, tc := range []struct {
		wire flow.Proto
		out  uint32
		want uint32
	}{
		{flow.ProtoSFlow5, 258, 258},
		{flow.ProtoSFlow5, 0x3FFFFFFF, 0},
		{flow.ProtoSFlow5, 1<<30 | 258, 0},
		{flow.ProtoSFlow5, 1<<31 | 4, 0},
		{flow.ProtoIPFIX, 1<<30 | 258, 1<<30 | 258},
	} {
		a := newSampleAggregator(1, nil, storeFor(t, exportersYAML()).Get())
		a.bumpInterface(&flow.Flow{Exporter: exp, OutIf: tc.out, Wire: tc.wire}, dirOut, 1, 1)
		if got := topInterfaces(a.interfaces, 1); len(got) != 1 || got[0].IfIndex != tc.want {
			t.Errorf("%v output %#x: %+v, want interface %d", tc.wire, tc.out, got, tc.want)
		}
	}
}

// TestEventID: one attack has one id from start to end, and no two subjects,
// directions or starts share one.
func TestEventID(t *testing.T) {
	at := time.Unix(1700000000, 900_000_000)
	host := Event{Scope: ScopeHost, Target: netip.MustParseAddr("2001:db8::1"), Group: "web", Direction: DirIncoming, At: at}
	if got, want := host.ID(), "2001:db8::1/incoming/1700000000"; got != want {
		t.Errorf("host id = %q, want %q", got, want)
	}
	end := host
	end.StartedAt, end.At = at, at.Add(time.Hour)
	if end.ID() != host.ID() {
		t.Errorf("end id %q differs from start id %q", end.ID(), host.ID())
	}
	group := Event{Scope: ScopeGroup, Group: "web", Direction: DirOutgoing, At: at}
	if got, want := group.ID(), "group:web/outgoing/1700000000"; got != want {
		t.Errorf("group id = %q, want %q", got, want)
	}
	carpet := Event{Scope: ScopePrefix, Target: netip.MustParseAddr("203.0.113.0"), Prefix: "203.0.113.0/24", Direction: DirIncoming, At: at}
	if got, want := carpet.ID(), "prefix:203.0.113.0/24/incoming/1700000000"; got != want {
		t.Errorf("carpet id = %q, want %q", got, want)
	}
}
