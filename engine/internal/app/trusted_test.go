package app

import (
	"bytes"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/flow"
	"github.com/kapkan-io/kapkan/internal/geoip"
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
	db, err := geoip.Open("../geoip/testdata/asn.mmdb", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	// counted lists which of the three sources still count toward detection
	counted := func(cfg *config.Config, db *geoip.DB) string {
		t.Helper()
		buf.Reset()
		now := time.Unix(1_700_000_000, 0)
		a := &App{log: log, GeoIP: db, Engine: engine.New(config.NewStore("", cfg), engine.WithClock(func() time.Time { return now }))}
		a.ApplyReload(cfg)
		var out []string
		for i, src := range []string{"198.51.100.9", "192.0.2.9", "100.64.0.9"} {
			dst := netip.AddrFrom4([4]byte{203, 0, 113, byte(10 + i)})
			a.Engine.Process(flow.Flow{SrcAddr: netip.MustParseAddr(src), DstAddr: dst, Bytes: 100, Packets: 1, SamplingRate: 1})
		}
		now = now.Add(time.Second) // the running second is not in the window yet
		seen := make(map[string]bool)
		for _, h := range a.Engine.Snapshot() {
			seen[h.Target.String()] = true
		}
		for _, src := range []struct{ dst, name string }{{"203.0.113.10", "as64500"}, {"203.0.113.11", "prefix"}, {"203.0.113.12", "other"}} {
			if seen[src.dst] {
				out = append(out, src.name)
			}
		}
		return strings.Join(out, ",")
	}

	both := parse(geo + "trusted_networks: {prefixes: [\"192.0.2.0/24\"], asns: [64500]}\n")
	if got := counted(both, db); got != "other" {
		t.Errorf("counted = %q, want only the stranger", got)
	}
	if got := counted(parse(""), db); got != "as64500,prefix,other" {
		t.Errorf("no list: counted = %q", got)
	}
	if got := counted(both, nil); got != "as64500,other" {
		t.Errorf("no database: counted = %q, want the AS counted and the prefix still trusted", got)
	}
	if s := buf.String(); !strings.Contains(s, "level=ERROR") || !strings.Contains(s, "64500") {
		t.Errorf("an unresolved AS is not reported:\n%s", s)
	}
	counted(parse(geo+"trusted_networks: {asns: [65535]}\n"), db)
	if s := buf.String(); !strings.Contains(s, "no network for this AS") {
		t.Errorf("an AS missing from the database is not reported:\n%s", s)
	}
}
