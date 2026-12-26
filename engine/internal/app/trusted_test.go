package app

import (
	"bytes"
	"log/slog"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/flow"
)

// TestApplyTrusted: prefixes and ASNs both reach the engine, a reload replaces
// the set, and an AS nobody can resolve is reported and not trusted.
func TestApplyTrusted(t *testing.T) {
	const geo = "geoip: {enabled: true, asn_database: ../geoip/testdata/asn.mmdb}\n"
	base := strings.Replace(ladderBase, "dataplane:\n  interfaces: [\"eth0\"]\n", "", 1)
	parse := func(extra string) *config.Config {
		t.Helper()
		cfg, err := config.Parse([]byte(base + extra))
		if err != nil {
			t.Fatal(err)
		}
		return cfg
	}
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	// counted lists which of the three sources still count toward detection
	counted := func(e *engine.Engine, now *time.Time) string {
		var out []string
		for i, src := range []string{"198.51.100.9", "192.0.2.9", "100.64.0.9"} {
			dst := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
			e.Process(flow.Flow{SrcAddr: netip.MustParseAddr(src), DstAddr: dst, Bytes: 100, Packets: 1, SamplingRate: 1})
		}
		*now = now.Add(time.Second) // the running second is not in the window yet
		seen := make(map[string]bool)
		for _, h := range e.Snapshot() {
			seen[h.Target.String()] = true
		}
		for _, src := range []struct{ dst, name string }{{"203.0.113.10", "as64500"}, {"203.0.113.11", "prefix"}, {"203.0.113.12", "other"}} {
			if seen[src.dst] {
				out = append(out, src.name)
			}
		}
		return strings.Join(out, ",")
	}
	// reloaded reports it for a daemon whose store holds inStore while a reload
	// that parsed handed is finishing.
	reloaded := func(inStore, handed *config.Config) string {
		t.Helper()
		buf.Reset()
		now := time.Unix(1_700_000_000, 0)
		store := config.NewStore("", inStore)
		a := &App{log: log, Store: store, Engine: engine.New(store, engine.WithClock(func() time.Time { return now }))}
		a.ApplyReload(handed)
		return counted(a.Engine, &now)
	}

	both := parse(geo + "trusted_networks: {prefixes: [\"192.0.2.0/24\"], asns: [64500]}\n")
	if got := reloaded(both, both); got != "other" {
		t.Errorf("counted = %q, want only the stranger", got)
	}
	none := parse("")
	if got := reloaded(none, none); got != "as64500,prefix,other" {
		t.Errorf("no list: counted = %q", got)
	}
	// A slow reload that finishes last must not bring back a list the store no
	// longer holds.
	if got := reloaded(none, both); got != "as64500,prefix,other" {
		t.Errorf("a stale reload won: counted = %q", got)
	}

	lost := parse(geo + "trusted_networks: {prefixes: [\"192.0.2.0/24\"], asns: [64500]}\n")
	lost.GeoIPCfg.ASNPath = filepath.Join(t.TempDir(), "gone.mmdb")
	if got := reloaded(lost, lost); got != "as64500,other" {
		t.Errorf("no database: counted = %q, want the AS counted and the prefix still trusted", got)
	}
	if s := buf.String(); !strings.Contains(s, "level=ERROR") || !strings.Contains(s, "64500") {
		t.Errorf("an unresolved AS is not reported:\n%s", s)
	}
	unknown := parse(geo + "trusted_networks: {asns: [65535]}\n")
	reloaded(unknown, unknown)
	if s := buf.String(); !strings.Contains(s, "no network for this AS") {
		t.Errorf("an AS missing from the database is not reported:\n%s", s)
	}
}

// TestTrustedAtStartup: the list is in force before the first reload, and
// before anything listens for flows.
func TestTrustedAtStartup(t *testing.T) {
	base := strings.Replace(ladderBase, "dataplane:\n  interfaces: [\"eth0\"]\n", "", 1)
	cfg, err := config.Parse([]byte(base + "trusted_networks: {prefixes: [\"192.0.2.0/24\"]}\n"))
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	a, err := New(config.NewStore("", cfg), slog.New(slog.NewTextHandler(&buf, nil)))
	if err != nil {
		t.Fatal(err)
	}
	for src, dst := range map[string]string{"192.0.2.9": "203.0.113.11", "100.64.0.9": "203.0.113.12"} {
		a.Engine.Process(flow.Flow{SrcAddr: netip.MustParseAddr(src), DstAddr: netip.MustParseAddr(dst), Bytes: 100, Packets: 1, SamplingRate: 1})
	}
	hosts := a.Engine.Snapshot()
	if len(hosts) != 1 || hosts[0].Target != netip.MustParseAddr("203.0.113.12") {
		t.Errorf("tracked = %+v, want only the host the stranger wrote to", hosts)
	}
}
