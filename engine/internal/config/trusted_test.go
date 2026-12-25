package config

import (
	"strings"
	"testing"
)

func TestTrustedNetworks(t *testing.T) {
	cfg, err := Parse([]byte(validBase + "\ntrusted_networks:\n  prefixes: [\"198.51.100.7/24\", \"2001:db8:1::/48\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.TrustedPrefixes) != 2 || cfg.TrustedPrefixes[0].String() != "198.51.100.0/24" {
		t.Errorf("TrustedPrefixes = %v, want the two prefixes, masked", cfg.TrustedPrefixes)
	}

	for _, tt := range []struct{ name, block, wantErr string }{
		{"not a prefix", `prefixes: ["198.51.100.7"]`, "trusted_networks.prefixes[0]: invalid CIDR"},
		{"default route v4", `prefixes: ["0.0.0.0/0"]`, "switch detection off"},
		{"default route v6", `prefixes: ["::/0"]`, "switch detection off"},
		{"mapped v4", `prefixes: ["::ffff:198.51.100.0/120"]`, "in its own form"},
		{"AS zero", `asns: [0]`, "trusted_networks.asns[0]: must be > 0"},
		{"asns without a database", `asns: [64500]`, "geoip.asn_database"},
	} {
		_, err := Parse([]byte(validBase + "\ntrusted_networks:\n  " + tt.block + "\n"))
		if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
			t.Errorf("%s: err = %v, want %q", tt.name, err, tt.wantErr)
		}
	}

	// a country database alone cannot resolve an AS
	_, err = Parse([]byte(validBase + "\ngeoip: {enabled: true, country_database: ../geoip/testdata/country.mmdb}\ntrusted_networks: {asns: [64500]}\n"))
	if err == nil || !strings.Contains(err.Error(), "geoip.asn_database") {
		t.Errorf("country database only: err = %v", err)
	}
}
