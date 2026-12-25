package app

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/kapkan-io/kapkan/internal/config"
)

// TestWarnNoVolumeThreshold: the group is named at startup and on every reload,
// and a group that sets pps or mbps logs nothing.
func TestWarnNoVolumeThreshold(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	cfg := &config.Config{Groups: []config.Group{
		{Name: "udp-only", Thresholds: config.Thresholds{UDPPPS: 1000}},
		{Name: "web", Thresholds: config.Thresholds{Mbps: 1300}},
	}}
	for what, warn := range map[string]func(){
		"startup": func() { WarnNoVolumeThreshold(log, cfg) },
		"reload":  func() { (&App{log: log}).ApplyReload(cfg) },
	} {
		buf.Reset()
		warn()
		if s := buf.String(); !strings.Contains(s, "udp-only") || strings.Contains(s, "web") {
			t.Errorf("%s: want exactly udp-only named, got:\n%s", what, s)
		}
	}
	cfg.Groups = cfg.Groups[1:]
	buf.Reset()
	WarnNoVolumeThreshold(log, cfg)
	if buf.Len() != 0 {
		t.Errorf("mbps is set, yet the log says:\n%s", buf.String())
	}
}
