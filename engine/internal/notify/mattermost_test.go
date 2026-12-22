package notify

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"
)

// fieldMap indexes a card's fields by title.
func fieldMap(a mmAttachment) map[string]mmField {
	m := make(map[string]mmField, len(a.Fields))
	for _, f := range a.Fields {
		m[f.Title] = f
	}
	return m
}

// TestMattermostNotification: a started attack reaches the webhook as one
// attachment card with the channel/username overrides, the status color,
// paired fields, the configured footer and the event time.
func TestMattermostNotification(t *testing.T) {
	got := make(chan []byte, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q, want application/json", ct)
		}
		body, _ := io.ReadAll(r.Body)
		got <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(storeFrom(t, yamlNotify("  mattermost:\n    webhook_url: \""+srv.URL+"/hooks/abc\"\n"+
		"    channel: \"noc\"\n    username: \"kapkan\"\n    footer: \"fra1 sensor\"\n")), discardLogger())
	ev := sampleEvent()
	ev.At = time.Unix(1700000000, 0)
	ev.Direction = engine.DirIncoming
	ev.Sample = &engine.AttackSample{
		Protocols:   []engine.Counter{{Key: "udp"}},
		TopSources:  []engine.Counter{{Key: "198.51.100.1"}, {Key: "198.51.100.2"}, {Key: "198.51.100.3"}, {Key: "198.51.100.4"}},
		TopASNs:     []engine.Counter{{Key: "AS64500 Example"}},
		TopSrcPorts: []engine.Counter{{Key: "53"}},
		TopDstPorts: []engine.Counter{{Key: "443"}},
	}
	ev.Classification = &engine.Classification{Type: "dns_amplification", Confidence: 0.92, SrcPort: 53}
	ban := &mitigate.Ban{
		State:  mitigate.BanActive,
		Method: config.MitigateBlackhole,
		Route:  "announce 203.0.113.50/32 next-hop 192.0.2.1 community 65000:666",
	}
	before := counterValue("mattermost", "ok")
	n.NotifyAttackStarted(context.Background(), ev, ban)

	var msg mmMessage
	select {
	case body := <-got:
		if err := json.Unmarshal(body, &msg); err != nil {
			t.Fatalf("unmarshal mattermost body: %v\n%s", err, body)
		}
		t.Logf("body: %s", body)
	case <-time.After(3 * time.Second):
		t.Fatal("mattermost webhook not called")
	}
	if msg.Channel != "noc" || msg.Username != "kapkan" {
		t.Errorf("channel/username = %q/%q, want noc/kapkan", msg.Channel, msg.Username)
	}
	if len(msg.Attachments) != 1 {
		t.Fatalf("attachments = %d, want 1", len(msg.Attachments))
	}
	a := msg.Attachments[0]
	if a.Color != mmRed {
		t.Errorf("color = %q, want %q (live attack)", a.Color, mmRed)
	}
	if a.Title != "DDoS attack STARTED [LIVE]" {
		t.Errorf("title = %q", a.Title)
	}
	if a.Fallback != "DDoS attack STARTED [LIVE]: 203.0.113.50" {
		t.Errorf("fallback = %q", a.Fallback)
	}
	if a.Footer != "fra1 sensor" || a.TS != 1700000000 {
		t.Errorf("footer/ts = %q/%d, want fra1 sensor/1700000000", a.Footer, a.TS)
	}
	f := fieldMap(a)
	want := map[string]string{
		"Target":        "`203.0.113.50`",
		"Direction":     "`incoming`",
		"Attack type":   "dns_amplification (92% confidence, reflected from port 53)",
		"Protocol":      "`udp`",
		"Trigger":       "`pps` = 200000 (threshold 80000)",
		"Rates":         "200000 pps / 1200.0 Mbps / 40000 fps",
		"Top sources":   "`198.51.100.1`, `198.51.100.2`, `198.51.100.3`",
		"Top source AS": "`AS64500 Example`",
		"Top src port":  "`53`",
		"Top dst port":  "`443`",
		"Ban":           "`active` · `blackhole`",
		"Route":         "`announce 203.0.113.50/32 next-hop 192.0.2.1 community 65000:666`",
	}
	for title, value := range want {
		if f[title].Value != value {
			t.Errorf("field %q = %q, want %q", title, f[title].Value, value)
		}
	}
	for _, fl := range a.Fields {
		if fl.Short != (fl.Title != "Route") {
			t.Errorf("field %q short = %t; only Route spans the card", fl.Title, fl.Short)
		}
	}
	if _, ok := f["Group"]; ok {
		t.Error("Group field shown for the global group")
	}

	// Delivery is counted under its own channel label.
	deadline := time.Now().Add(2 * time.Second)
	for counterValue("mattermost", "ok") == before && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if counterValue("mattermost", "ok") != before+1 {
		t.Error("mattermost delivery not counted as ok")
	}
}

// TestMattermostCardStates: the color and title say at a glance whether
// anything is being announced, and outgoing attacks are flagged.
func TestMattermostCardStates(t *testing.T) {
	base := Payload{Event: "attack_started", Scope: "host", Target: "203.0.113.50", BanState: "active"}
	tests := []struct {
		name      string
		edit      func(p *Payload)
		color     string
		title     string
		wantText  bool
		wantInBan string
	}{
		{"live start", func(*Payload) {}, mmRed, "DDoS attack STARTED [LIVE]", false, "`active`"},
		{"dry-run start", func(p *Payload) { p.DryRun = true }, mmAmber, "DDoS attack STARTED [DRY-RUN]", false, "`active`"},
		{"rejected ban", func(p *Payload) { p.BanState = "rejected" }, mmAmber, "DDoS attack STARTED [LIVE]", false, "`rejected`"},
		{"ended", func(p *Payload) { p.Event, p.BanState = "attack_ended", "withdrawn" }, mmGreen, "DDoS attack ENDED [LIVE]", false, "`withdrawn`"},
		{"outgoing", func(p *Payload) { p.Direction = "outgoing" }, mmRed, "DDoS attack STARTED [LIVE] [OUTGOING]", true, "`active`"},
		{"outgoing dry-run", func(p *Payload) { p.Direction, p.DryRun = "outgoing", true }, mmAmber, "DDoS attack STARTED [DRY-RUN] [OUTGOING]", true, "`active`"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := base
			tt.edit(&p)
			a := formatMattermost(config.Mattermost{}, p, "edge-1").Attachments[0]
			if a.Color != tt.color || a.Title != tt.title {
				t.Errorf("color/title = %q/%q, want %q/%q", a.Color, a.Title, tt.color, tt.title)
			}
			if got := strings.Contains(a.Text, "attacking others"); got != tt.wantText {
				t.Errorf("outgoing text present = %t, want %t (text %q)", got, tt.wantText, a.Text)
			}
			if got := fieldMap(a)["Ban"].Value; got != tt.wantInBan {
				t.Errorf("Ban field = %q, want %q", got, tt.wantInBan)
			}
			if a.Footer != "kapkan · edge-1" {
				t.Errorf("default footer = %q, want %q", a.Footer, "kapkan · edge-1")
			}
		})
	}
}

func TestMattermostGroupScope(t *testing.T) {
	p := Payload{Event: "attack_started", Scope: "group", Group: "pool"}
	a := formatMattermost(config.Mattermost{}, p, "").Attachments[0]
	if got := fieldMap(a)["Target"].Value; got != "hostgroup `pool` (total traffic)" {
		t.Errorf("Target = %q", got)
	}
	if a.Fallback != "DDoS attack STARTED [LIVE]: hostgroup pool" {
		t.Errorf("fallback = %q", a.Fallback)
	}
	if a.Footer != "kapkan" {
		t.Errorf("footer without a hostname = %q, want kapkan", a.Footer)
	}
	if a.TS != 0 {
		t.Errorf("ts = %d for a zero time, want it omitted", a.TS)
	}

	// A host in a named group carries the group beside the target.
	h := formatMattermost(config.Mattermost{}, Payload{Event: "attack_started", Scope: "host", Target: "203.0.113.9", Group: "web"}, "").Attachments[0]
	if got := fieldMap(h)["Group"].Value; got != "`web`" {
		t.Errorf("Group = %q, want `web`", got)
	}
}

func TestMattermostUpdateAvailable(t *testing.T) {
	p := Payload{Event: "update_available", CurrentVersion: "v1.9.0", LatestVersion: "v1.10.0",
		ReleaseURL: "https://github.com/fornex/kapkan/releases/tag/v1.10.0"}
	a := formatMattermost(config.Mattermost{}, p, "").Attachments[0]
	if a.Color != mmBlue || a.Title != "kapkan: Update available" || a.TitleLink != p.ReleaseURL {
		t.Errorf("update card = %+v", a)
	}
	f := fieldMap(a)
	if f["Current"].Value != "`v1.9.0`" || f["Latest"].Value != "`v1.10.0`" {
		t.Errorf("version fields = %+v", a.Fields)
	}
	p.Security = true
	if a := formatMattermost(config.Mattermost{}, p, "").Attachments[0]; a.Color != mmRed || !strings.Contains(a.Title, "Security") {
		t.Errorf("security update card = %+v", a)
	}
}

// TestMattermostCodeSpans: values render as code spans, so a backtick in a
// GeoIP organization name cannot close the span and let markdown through.
func TestMattermostCodeSpans(t *testing.T) {
	if got := mmCode("AS1 `evil` *org*"); got != "`AS1 'evil' *org*`" {
		t.Errorf("mmCode = %q", got)
	}
	if got := mmCode("a\r\n\nb"); got != "`a   b`" {
		t.Errorf("mmCode kept line breaks: %q", got)
	}
	if mmCode("") != "" {
		t.Error("mmCode of an empty value should stay empty")
	}
}

// TestDeliveryErrorsHideSecrets: a failed delivery is logged, and Go quotes
// the whole request URL in transport errors. Webhook paths and the Telegram
// bot path are secrets, so only scheme://host may survive.
func TestDeliveryErrorsHideSecrets(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	base := srv.URL
	srv.Close() // connection refused from here on

	n := New(storeFrom(t, yamlWith("")), discardLogger())
	for _, endpoint := range []string{
		base + "/hooks/SECRETTOKEN",
		base + "/botSECRETTOKEN/sendMessage",
		base + "/hook?token=SECRETTOKEN",
	} {
		err := n.post(context.Background(), endpoint, "application/json", []byte("{}"))
		if err == nil {
			t.Fatalf("post to a closed server succeeded")
		}
		if strings.Contains(err.Error(), "SECRETTOKEN") {
			t.Errorf("delivery error leaks the secret: %v", err)
		}
		if !strings.Contains(err.Error(), base) {
			t.Errorf("delivery error %q should still name %s", err, base)
		}
	}
	if err := redactURLError(&url.Error{Op: "parse", URL: "::bad SECRETTOKEN", Err: io.EOF}); strings.Contains(err.Error(), "SECRETTOKEN") {
		t.Errorf("unparsable URL leaks: %v", err)
	}
}
