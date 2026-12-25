package engine

import (
	"net/netip"

	"github.com/gaissmai/bart"
	"github.com/prometheus/client_golang/prometheus"

	"github.com/kapkan-io/kapkan/internal/flow"
	"github.com/kapkan-io/kapkan/internal/metrics"
)

// SetTrusted replaces the networks whose traffic is left out of detection
// (config.TrustedNetworks: the configured prefixes and the networks of the
// configured ASNs, together). Safe to call while flows are being processed;
// what the old set let through stays in the window until it ages out.
func (e *Engine) SetTrusted(prefixes []netip.Prefix) {
	if len(prefixes) == 0 {
		e.trusted.Store(nil)
		return
	}
	t := new(bart.Lite)
	for _, p := range prefixes {
		t.Insert(p)
	}
	e.trusted.Store(t)
}

// isTrusted reports whether the remote end of a flow is in a trusted network.
// With none configured it costs one atomic load.
func (e *Engine) isTrusted(remote netip.Addr) bool {
	t := e.trusted.Load()
	return t != nil && remote.IsValid() && t.Lookup(remote.Unmap())
}

// Resolved once: WithLabelValues hashes its labels on every call, and this is
// the flow path.
var trustedBytes, trustedPackets = [2]prometheus.Counter{
	dirIn:  metrics.TrustedBytes.WithLabelValues("in"),
	dirOut: metrics.TrustedBytes.WithLabelValues("out"),
}, [2]prometheus.Counter{
	dirIn:  metrics.TrustedPackets.WithLabelValues("in"),
	dirOut: metrics.TrustedPackets.WithLabelValues("out"),
}

func countTrusted(dir int, f *flow.Flow, rate uint64) {
	trustedBytes[dir].Add(float64(f.Bytes * rate))
	trustedPackets[dir].Add(float64(f.Packets * rate))
}
