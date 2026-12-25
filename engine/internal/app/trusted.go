package app

import (
	"net/netip"
	"slices"

	"github.com/kapkan-io/kapkan/internal/config"
)

// applyTrusted hands trusted_networks to the engine: the configured prefixes,
// plus the networks the GeoIP database assigns to the configured ASNs. Called
// at startup and on every reload.
//
// An AS that cannot be resolved is trusted NOT AT ALL, and says so: the failure
// that leaves detection on is the safe one.
func (a *App) applyTrusted(cfg *config.Config) {
	prefixes := slices.Clone(cfg.TrustedPrefixes)
	if asns := cfg.TrustedNetworks.ASNs; len(asns) > 0 {
		var nets []netip.Prefix
		nets, perASN, err := a.GeoIP.ASNNetworks(asns)
		if err != nil {
			a.log.Error("trusted_networks.asns NOT applied: traffic from these networks counts toward "+
				"detection like any other", "asns", asns, "err", err)
		}
		for asn, n := range perASN {
			if n == 0 {
				a.log.Warn("trusted_networks.asns: the ASN database has no network for this AS; "+
					"list its prefixes instead", "asn", asn)
			}
		}
		prefixes = append(prefixes, nets...)
	}
	a.Engine.SetTrusted(prefixes)
	if len(prefixes) > 0 {
		a.log.Info("trusted networks are left out of detection",
			"prefixes", len(cfg.TrustedPrefixes), "asns", cfg.TrustedNetworks.ASNs, "networks", len(prefixes))
	}
}
