package notify

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"

	"log/slog"
	"net/netip"
)

func yamlWith(webhookURL string) string {
	return `
listen:
  netflow: ":2055"
sampling:
  default_rate: 1000
networks:
  - "203.0.113.0/24"
protected_whitelist: []
thresholds:
  pps: 80000
  mbps: 1000
  flows_per_sec: 35000
ban:
  ttl_seconds: 600
  unban_hysteresis_seconds: 120
  max_active_bans: 50
bgp:
  local_asn: 65001
  router_id: "10.0.0.1"
  next_hop: "192.0.2.1"
  community: "65000:666"
  neighbors:
    - address: "10.0.0.254"
      remote_asn: 65000
notify:
  telegram:
    token_env: "KAPKAN_TEST_TG_TOKEN"
    chat_id: "-100123"
  webhook:
    url: "` + webhookURL + `"
api:
  listen: "127.0.0.1:8080"
`
}

func storeFrom(t *testing.T, yaml string) *config.Store {
	t.Helper()
	cfg, err := config.Parse([]byte(yaml))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return config.NewStore("", cfg)
}

func discardLogger() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func sampleEvent() engine.Event {
	return engine.Event{
		Kind:      engine.AttackStarted,
		Target:    netip.MustParseAddr("203.0.113.50"),
		Metric:    engine.MetricPPS,
		Rate:      200000,
		Threshold: 80000,
		Rates:     engine.Rates{PPS: 200000, Mbps: 1200, FlowsPerSec: 40000},
		At:        time.Now(),
	}
}

type captured struct {
	path string
	body []byte
}

func TestWebhookNotification(t *testing.T) {
	got := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- captured{path: r.URL.Path, body: body}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(storeFrom(t, yamlWith(srv.URL)), discardLogger())
	ban := &mitigate.Ban{State: mitigate.BanActive, Route: "203.0.113.50/32 next-hop 192.0.2.1 community 65000:666", DryRun: true}
	n.NotifyAttackStarted(context.Background(), sampleEvent(), ban)

	select {
	case c := <-got:
		var p Payload
		if err := json.Unmarshal(c.body, &p); err != nil {
			t.Fatalf("unmarshal webhook body: %v", err)
		}
		if p.Event != "attack_started" {
			t.Errorf("event = %q, want attack_started", p.Event)
		}
		if p.Target != "203.0.113.50" {
			t.Errorf("target = %q, want 203.0.113.50", p.Target)
		}
		if p.Metric != "pps" || p.Rate != 200000 {
			t.Errorf("metric/rate = %q/%v, want pps/200000", p.Metric, p.Rate)
		}
		if p.BanState != "active" {
			t.Errorf("ban_state = %q, want active", p.BanState)
		}
		if !p.DryRun {
			t.Error("dry_run = false, want true")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("webhook not called within timeout")
	}
}

func TestTelegramNotification(t *testing.T) {
	t.Setenv("KAPKAN_TEST_TG_TOKEN", "secret-token-123")
	got := make(chan captured, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		got <- captured{path: r.URL.Path, body: body}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	// No webhook; only telegram, pointed at the fake server.
	n := New(storeFrom(t, yamlWith("")), discardLogger())
	n.tgAPIBase = srv.URL
	n.NotifyAttackStarted(context.Background(), sampleEvent(), nil)

	select {
	case c := <-got:
		if !strings.Contains(c.path, "/botsecret-token-123/sendMessage") {
			t.Errorf("telegram path = %q, want it to contain the bot token and sendMessage", c.path)
		}
		var req map[string]any
		if err := json.Unmarshal(c.body, &req); err != nil {
			t.Fatalf("unmarshal telegram body: %v", err)
		}
		if req["chat_id"] != "-100123" {
			t.Errorf("chat_id = %v, want -100123", req["chat_id"])
		}
		text, _ := req["text"].(string)
		if !strings.Contains(text, "203.0.113.50") || !strings.Contains(text, "STARTED") {
			t.Errorf("telegram text missing target/verb: %q", text)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("telegram not called within timeout")
	}
}

func TestNoTokenNoTelegram(t *testing.T) {
	// Token env unset => telegram must not be attempted (no panic, no call).
	called := make(chan struct{}, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		called <- struct{}{}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := New(storeFrom(t, yamlWith("")), discardLogger())
	n.tgAPIBase = srv.URL
	n.NotifyAttackEnded(context.Background(), sampleEvent(), nil)

	select {
	case <-called:
		t.Fatal("telegram was called without a configured token")
	case <-time.After(300 * time.Millisecond):
		// expected: nothing sent
	}
}

func TestWebhookErrorRecorded(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	// Should not panic on a failing endpoint; just records the failure.
	n := New(storeFrom(t, yamlWith(srv.URL)), discardLogger())
	n.NotifyAttackStarted(context.Background(), sampleEvent(), nil)
	time.Sleep(200 * time.Millisecond)
}

// TestGroupEventPayload: group-scoped events name the hostgroup instead of a
// target address, in both the webhook payload and the Telegram text.
func TestGroupEventPayload(t *testing.T) {
	ev := engine.Event{
		Kind:      engine.AttackStarted,
		Scope:     engine.ScopeGroup,
		Group:     "pool",
		Metric:    engine.MetricPPS,
		Rate:      180000,
		Threshold: 150000,
		Rates:     engine.Rates{PPS: 180000, Mbps: 140, FlowsPerSec: 60000},
		At:        time.Now(),
	}
	n := New(storeFrom(t, yamlWith("")), discardLogger())
	p := n.buildPayload("attack_started", ev, nil)

	if p.Scope != "group" || p.Group != "pool" {
		t.Errorf("scope/group = %q/%q, want group/pool", p.Scope, p.Group)
	}
	if p.Target != "" {
		t.Errorf("target = %q, want empty for a group event", p.Target)
	}

	text := formatTelegram(p)
	if !strings.Contains(text, "hostgroup <code>pool</code>") {
		t.Errorf("telegram text does not name the hostgroup:\n%s", text)
	}
}

// TestHostEventInGroupNamesGroup: per-host events from a named (non-global)
// group mention the group in the Telegram text.
func TestHostEventInGroupNamesGroup(t *testing.T) {
	ev := sampleEvent()
	ev.Scope = engine.ScopeHost
	ev.Group = "web"
	n := New(storeFrom(t, yamlWith("")), discardLogger())
	text := formatTelegram(n.buildPayload("attack_started", ev, nil))
	if !strings.Contains(text, "Group: web") {
		t.Errorf("telegram text does not mention the hostgroup:\n%s", text)
	}

	ev.Group = "global"
	text = formatTelegram(n.buildPayload("attack_started", ev, nil))
	if strings.Contains(text, "Group:") {
		t.Errorf("telegram text must not mention the implicit global group:\n%s", text)
	}
}

// TestOutgoingEventFlagged: outgoing attacks are marked in the payload and
// loudly flagged in the Telegram text.
func TestOutgoingEventFlagged(t *testing.T) {
	ev := sampleEvent()
	ev.Scope = engine.ScopeHost
	ev.Direction = engine.DirOutgoing
	n := New(storeFrom(t, yamlWith("")), discardLogger())
	p := n.buildPayload("attack_started", ev, nil)
	if p.Direction != "outgoing" {
		t.Errorf("payload direction = %q, want outgoing", p.Direction)
	}
	text := formatTelegram(p)
	if !strings.Contains(text, "OUTGOING") {
		t.Errorf("telegram text does not flag the outgoing direction:\n%s", text)
	}
}

// TestSampleInPayloadAndTelegram: the attack sample flows through to the
// webhook payload untouched and is summarized in the Telegram text.
func TestSampleInPayloadAndTelegram(t *testing.T) {
	ev := sampleEvent()
	ev.Sample = &engine.AttackSample{
		Flows: []engine.SampleFlow{{Src: "198.51.100.7", Dst: "203.0.113.50", SrcPort: 123, DstPort: 53, Proto: "udp"}},
		TopSources: []engine.Counter{
			{Key: "198.51.100.7", Packets: 150000},
			{Key: "198.51.100.8", Packets: 50000},
		},
		TopSrcPorts: []engine.Counter{{Key: "123", Packets: 200000}},
		TopDstPorts: []engine.Counter{{Key: "53", Packets: 200000}},
		Protocols:   []engine.Counter{{Key: "udp", Packets: 200000}},
	}
	n := New(storeFrom(t, yamlWith("")), discardLogger())
	p := n.buildPayload("attack_started", ev, nil)
	if p.Sample == nil || len(p.Sample.TopSources) != 2 {
		t.Fatalf("payload sample = %+v, want the event's sample", p.Sample)
	}

	text := formatTelegram(p)
	for _, want := range []string{"Sample:", "udp", "198.51.100.7", "dst port 53"} {
		if !strings.Contains(text, want) {
			t.Errorf("telegram text missing %q:\n%s", want, text)
		}
	}
}

// TestPayloadKeepsShortAttribution: the API keeps up to 50 networks, countries
// and interfaces of an attack; a message carries the five largest of each.
func TestPayloadKeepsShortAttribution(t *testing.T) {
	ev := sampleEvent()
	ev.Sample = &engine.AttackSample{
		TopASNs: make([]engine.Counter, 50), TopCountries: make([]engine.Counter, 50), TopInterfaces: make([]engine.InterfaceCounter, 3),
	}
	p := New(storeFrom(t, yamlWith("")), discardLogger()).buildPayload("attack_started", ev, nil)
	if a, c, i := len(p.Sample.TopASNs), len(p.Sample.TopCountries), len(p.Sample.TopInterfaces); a != 5 || c != 5 || i != 3 {
		t.Errorf("payload lists = %d ASNs, %d countries, %d interfaces, want 5, 5, 3", a, c, i)
	}
	if len(ev.Sample.TopASNs) != 50 {
		t.Error("the event's own sample was cut")
	}
}

// TestTelegramSampleTruncatesSources: at most three sources appear in the
// one-line Telegram summary even when the sample carries five.
func TestTelegramSampleTruncatesSources(t *testing.T) {
	s := &engine.AttackSample{
		TopSources: []engine.Counter{
			{Key: "198.51.100.1"}, {Key: "198.51.100.2"}, {Key: "198.51.100.3"},
			{Key: "198.51.100.4"}, {Key: "198.51.100.5"},
		},
		Protocols: []engine.Counter{{Key: "udp"}},
	}
	text := formatSample(s)
	for _, want := range []string{"198.51.100.1", "198.51.100.2", "198.51.100.3"} {
		if !strings.Contains(text, want) {
			t.Errorf("summary missing %q: %s", want, text)
		}
	}
	for _, banned := range []string{"198.51.100.4", "198.51.100.5"} {
		if strings.Contains(text, banned) {
			t.Errorf("summary must truncate to 3 sources, found %q: %s", banned, text)
		}
	}
}

// markupPayload is an attack whose free text carries the characters HTML
// reserves. Config refuses such group names today; an AS name is whatever the
// GeoIP database says.
func markupPayload(t *testing.T) Payload {
	t.Helper()
	ev := sampleEvent()
	ev.Scope = engine.ScopeHost
	ev.Group = "web<a>&b"
	ev.Sample = &engine.AttackSample{
		TopASNs:   []engine.Counter{{Key: "AS64500 Smith & Sons <EU>", Packets: 1}},
		Protocols: []engine.Counter{{Key: "udp", Packets: 1}},
	}
	ban := &mitigate.Ban{State: mitigate.BanActive, Route: "dataplane: dst 203.0.113.66/32 udp -> discard"}
	return New(storeFrom(t, yamlWith("")), discardLogger()).buildPayload("attack_started", ev, ban)
}

// TestTelegramEscapesInsertedText: Telegram parses the message as HTML and
// refuses all of it over a stray "<" or "&", so only our own tags may survive.
func TestTelegramEscapesInsertedText(t *testing.T) {
	p := markupPayload(t)
	host := formatTelegram(p)
	p.Scope = "group"
	group := formatTelegram(p)
	update := formatTelegram(Payload{
		Event: "update_available", CurrentVersion: "v1<2", LatestVersion: "v1>2",
		ReleaseURL: "https://example.test/?a=1&b=2",
	})

	for _, tc := range []struct{ name, text, want string }{
		{"own tags", host, "<b>DDoS attack STARTED</b>"},
		{"AS name", host, "top AS AS64500 Smith &amp; Sons &lt;EU&gt;\n"},
		{"group of a host", host, "Group: web&lt;a&gt;&amp;b\n"},
		{"route", host, "udp -&gt; discard)"},
		{"group target", group, "hostgroup <code>web&lt;a&gt;&amp;b</code> (total traffic)"},
		{"current version", update, "Current: <code>v1&lt;2</code>"},
		{"latest version", update, "Latest: <code>v1&gt;2</code>"},
		{"release URL", update, "https://example.test/?a=1&amp;b=2"},
	} {
		if !strings.Contains(tc.text, tc.want) {
			t.Errorf("%s: telegram text missing %q:\n%s", tc.name, tc.want, tc.text)
		}
	}
}

// TestOtherChannelsKeepInsertedText: the plain-text channels show the same
// names as they are, and Slack escapes them once, by its own rule.
func TestOtherChannelsKeepInsertedText(t *testing.T) {
	p := markupPayload(t)
	const as, group = "AS64500 Smith & Sons <EU>", "web<a>&b"

	mail := string(emailMessage(config.Email{From: "a@b.test", To: []string{"c@d.test"}}, p))
	card := fmt.Sprintf("%+v", formatMattermost(config.Mattermost{}, p, "test"))
	for _, tc := range []struct {
		name, text string
		want       []string
	}{
		{"email", mail, []string{as, group}},
		{"mattermost", card, []string{as, group}},
		{"fastnetmon exec", fastnetmonReport(p, "ban"), []string{as}}, // names no group
		{"slack", formatSlack(p), []string{"AS64500 Smith &amp; Sons &lt;EU&gt;", "web&lt;a&gt;&amp;b"}},
	} {
		for _, want := range tc.want {
			if !strings.Contains(tc.text, want) {
				t.Errorf("%s text missing %q:\n%s", tc.name, want, tc.text)
			}
		}
	}
	if p.Sample.TopASNs[0].Key != as || p.Group != group {
		t.Errorf("payload text changed: AS %q, group %q", p.Sample.TopASNs[0].Key, p.Group)
	}
}

func withPublicURL(yaml string) string {
	return strings.Replace(yaml, "\napi:\n", "\napi:\n  public_url: \"https://kapkan.example.net/\"\n", 1)
}

// TestAttackURL: with api.public_url every channel links to the attack's page,
// the same one at the start and at the end; without it no channel does.
func TestAttackURL(t *testing.T) {
	start := sampleEvent()
	end := start
	end.StartedAt, end.At = start.At, start.At.Add(5*time.Minute)
	const base = "https://kapkan.example.net/#/attacks/"

	linked := New(storeFrom(t, withPublicURL(yamlWith(""))), discardLogger())
	bare := New(storeFrom(t, yamlWith("")), discardLogger())
	ban := &mitigate.Ban{State: mitigate.BanActive, Method: "blackhole", Route: "203.0.113.50/32"}

	want := base + start.ID()
	for name, p := range map[string]Payload{
		"started": linked.buildPayload("attack_started", start, ban),
		"ended":   linked.buildPayload("attack_ended", end, nil),
	} {
		if p.AttackURL != want {
			t.Errorf("%s: attack_url = %q, want %q", name, p.AttackURL, want)
		}
		for channel, text := range map[string]string{
			"telegram": formatTelegram(p), "slack": formatSlack(p),
			"email": string(emailMessage(config.Email{}, p)),
		} {
			line := "\n" + want
			if channel == "email" {
				line = "\r\nDetails: " + want + "\r\n"
			}
			if !strings.Contains(text, line) {
				t.Errorf("%s %s does not link to the attack on a line of its own:\n%s", name, channel, text)
			}
		}
		if got := mattermostCard(p).TitleLink; got != want {
			t.Errorf("%s mattermost title_link = %q", name, got)
		}
	}

	p := bare.buildPayload("attack_started", start, ban)
	body, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body)+formatTelegram(p)+formatSlack(p)+string(emailMessage(config.Email{}, p)), "#/attacks/") ||
		strings.Contains(string(body), "attack_url") {
		t.Errorf("a link without api.public_url: %s", body)
	}
}
