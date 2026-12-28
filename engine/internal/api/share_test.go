package api

import (
	"encoding/json"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"
)

const (
	shareTokensYAML = "  listen: \"127.0.0.1:8080\"\n  tokens:\n" +
		"    - {name: ops, token_env: K_OPS, role: operator}\n" +
		"    - {name: ro, token_env: K_RO, role: viewer}\n" +
		"    - {name: ta, token_env: K_TA, role: operator, tenant: custA}\n"
	shareGroupsYAML = "hostgroups:\n  - name: secret-group\n    tenant: custA\n    networks: [\"203.0.113.0/26\"]\n"
)

func shareServer(t *testing.T, apiExtra string) *Server {
	t.Helper()
	t.Setenv("K_OPS", "ops-secret")
	t.Setenv("K_RO", "ro-secret")
	t.Setenv("K_TA", "ta-secret")
	y := strings.Replace(apiYAML, "  listen: \"127.0.0.1:8080\"\n", shareTokensYAML+apiExtra, 1) + shareGroupsYAML
	return testServer(t, storeFromYAML(t, y))
}

// shareEvent is a host attack whose sample carries what a link must not show.
func shareEvent(target string, at time.Time) engine.Event {
	return engine.Event{
		Kind: engine.AttackStarted, Scope: engine.ScopeHost, Target: netip.MustParseAddr(target), Group: "secret-group",
		Direction: engine.DirIncoming, Metric: "pps", Rate: 9000, Threshold: 1000, Rates: engine.Rates{PPS: 9000}, At: at,
		Classification: &engine.Classification{Type: "udp_flood"},
		Reason:         &engine.Reason{ThresholdSource: "static"},
		Sample: &engine.AttackSample{
			TotalPackets:  10,
			Flows:         []engine.SampleFlow{{Src: "198.51.100.7", Dst: target, Proto: "udp", Packets: 1}},
			TopSources:    []engine.Counter{{Key: "198.51.100.7", Packets: 10}},
			TopInterfaces: []engine.InterfaceCounter{{Exporter: "192.0.2.1", ExporterName: "secret-router", Packets: 10}},
		},
	}
}

type shareMade struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	URL       string    `json:"url"`
	ExpiresAt time.Time `json:"expires_at"`
}

func makeShare(t *testing.T, s *Server, bearer, attackID string) shareMade {
	t.Helper()
	rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+attackID+`"}`, bearer, "application/json")
	if rec.Code != http.StatusCreated {
		t.Fatalf("create = %d %s", rec.Code, rec.Body)
	}
	var m shareMade
	if err := json.Unmarshal(rec.Body.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func openShare(t *testing.T, s *Server, token string) (int, sharedAttack, string) {
	t.Helper()
	rec := reqWith(s.Handler(), http.MethodGet, "/api/v1/shared/attack", "", token, "")
	var got struct {
		Attack sharedAttack `json:"attack"`
	}
	if rec.Code == http.StatusOK {
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
	}
	return rec.Code, got.Attack, rec.Body.String()
}

// TestShareOpensOneAttackOnly: the link shows its attack and nothing about the
// deployment around it, and its token opens no other route.
func TestShareOpensOneAttackOnly(t *testing.T) {
	s := shareServer(t, "  public_url: \"https://kapkan.example.net\"\n")
	aud := &fakeAuditWriter{}
	s.SetStorageWriter(aud)
	ev := shareEvent("203.0.113.10", time.Now())
	s.RecordAttackStarted(ev, nil)
	s.RecordAttackStarted(shareEvent("203.0.113.11", time.Now()), nil)

	m := makeShare(t, s, "ops-secret", ev.ID())
	if m.URL != "https://kapkan.example.net/#/shared/"+m.Token {
		t.Errorf("url = %q", m.URL)
	}
	if d := time.Until(m.ExpiresAt); d < 71*time.Hour || d > 73*time.Hour {
		t.Errorf("default lifetime = %v, want 72h", d)
	}
	code, a, body := openShare(t, s, m.Token)
	if code != http.StatusOK || a.Target != "203.0.113.10" || !a.Active || a.Sample == nil || len(a.Sample.Flows) != 1 {
		t.Fatalf("shared attack = %d %s", code, body)
	}
	for _, leak := range []string{"secret-group", "custA", "secret-router", "192.0.2.1", "203.0.113.11", "reason", m.Token, shareHash(m.Token)} {
		if strings.Contains(body, leak) {
			t.Errorf("the shared page leaks %q: %s", leak, body)
		}
	}
	for _, p := range []string{"/api/v1/status", "/api/v1/attacks", "/api/v1/hosts", "/api/v1/bans", "/api/v1/shares", "/api/v1/audit"} {
		if rec := reqWith(s.Handler(), http.MethodGet, p, "", m.Token, ""); rec.Code != http.StatusUnauthorized {
			t.Errorf("GET %s with a link's token = %d, want 401", p, rec.Code)
		}
	}
	if rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+ev.ID()+`"}`, "ro-secret", "application/json"); rec.Code != http.StatusForbidden {
		t.Errorf("viewer makes a link = %d, want 403", rec.Code)
	}
	// The list and the audit log name the link, never its token.
	list := reqWith(s.Handler(), http.MethodGet, "/api/v1/shares", "", "ops-secret", "").Body.String()
	if !strings.Contains(list, m.ID) || strings.Contains(list, m.Token) || strings.Contains(list, shareHash(m.Token)) {
		t.Errorf("list = %s", list)
	}
	if rec := reqWith(s.Handler(), http.MethodDelete, "/api/v1/shares/"+m.ID, "", "ops-secret", ""); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d %s", rec.Code, rec.Body)
	}
	if code, _, _ := openShare(t, s, m.Token); code != http.StatusUnauthorized {
		t.Errorf("revoked link = %d, want 401", code)
	}
	if len(aud.rows) != 2 || aud.rows[0].Action != "attack_share" || aud.rows[1].Action != "attack_share_revoke" || aud.rows[0].Operator != "ops" || aud.rows[0].Target != "203.0.113.10" {
		t.Fatalf("audit = %+v", aud.rows)
	}
	for _, r := range aud.rows {
		if strings.Contains(r.Reason, m.Token) {
			t.Error("the audit log holds the token")
		}
	}
}

// TestShareTenant: a scoped operator shares, sees and revokes its own only.
func TestShareTenant(t *testing.T) {
	s := shareServer(t, "")
	own, other := shareEvent("203.0.113.10", time.Now()), shareEvent("203.0.113.200", time.Now())
	s.RecordAttackStarted(own, nil)
	s.RecordAttackStarted(other, nil)
	makeShare(t, s, "ta-secret", own.ID())
	theirs := makeShare(t, s, "ops-secret", other.ID())
	h := s.Handler()
	if rec := reqWith(h, http.MethodPost, "/api/v1/shares", `{"attack_id":"`+other.ID()+`"}`, "ta-secret", "application/json"); rec.Code != http.StatusNotFound {
		t.Errorf("a foreign attack = %d, want 404", rec.Code)
	}
	if body := reqWith(h, http.MethodGet, "/api/v1/shares", "", "ta-secret", "").Body.String(); strings.Contains(body, theirs.ID) {
		t.Errorf("a foreign link is listed: %s", body)
	}
	if rec := reqWith(h, http.MethodDelete, "/api/v1/shares/"+theirs.ID, "", "ta-secret", ""); rec.Code != http.StatusNotFound {
		t.Errorf("revoking a foreign link = %d, want 404", rec.Code)
	}
	if code, _, _ := openShare(t, s, theirs.Token); code != http.StatusOK {
		t.Errorf("the foreign link stopped working: %d", code)
	}
}

// TestShareWideAttacks: a group's or a prefix's page names no other host of it.
func TestShareWideAttacks(t *testing.T) {
	s := shareServer(t, "")
	g := shareEvent("203.0.113.10", time.Now())
	g.Scope, g.Target = engine.ScopeGroup, netip.Addr{}
	p := shareEvent("203.0.113.10", time.Now())
	p.Scope, p.Target, p.Prefix = engine.ScopePrefix, netip.MustParseAddr("203.0.113.0"), "203.0.113.0/24"
	for _, ev := range []engine.Event{g, p} {
		s.RecordAttackStarted(ev, nil)
		_, a, body := openShare(t, s, makeShare(t, s, "ops-secret", ev.ID()).Token)
		if strings.Contains(body, "secret-group") || strings.Contains(body, "203.0.113.10") || a.Sample == nil || len(a.Sample.TopSources) != 1 {
			t.Errorf("%s: %s", ev.Scope, body)
		}
		if a.Target != ev.Prefix {
			t.Errorf("%s: target = %q, want %q", ev.Scope, a.Target, ev.Prefix)
		}
	}
}

// TestShareOutlivesTheList: the link keeps the attack after it left the recent
// ring and after a restart, and the file holds no token.
func TestShareOutlivesTheList(t *testing.T) {
	path := filepath.Join(t.TempDir(), "shares.json")
	extra := "  state_file: \"" + path + "\"\n"
	s := shareServer(t, extra)
	began := time.Now().Add(-time.Minute)
	ev := shareEvent("203.0.113.10", began)
	s.RecordAttackStarted(ev, nil)
	m := makeShare(t, s, "ops-secret", ev.ID())
	closed := makeShare(t, s, "ops-secret", ev.ID())
	if rec := reqWith(s.Handler(), http.MethodDelete, "/api/v1/shares/"+closed.ID, "", "ops-secret", ""); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	end := ev
	end.Kind, end.StartedAt, end.At = engine.AttackEnded, began, time.Now()
	s.RecordAttackEnded(end, &mitigate.Ban{State: mitigate.BanWithdrawn, Method: "blackhole"})
	for i := 0; i < maxRecentAttacks; i++ {
		s.RecordAttackEnded(shareEvent("203.0.113.12", began.Add(-time.Duration(i+1)*time.Second)), nil)
	}
	if _, ok := s.attackByID(ev.ID()); ok {
		t.Fatal("the attack is still in the ring: the test proves nothing")
	}
	if err := s.shares.save(); err != nil { // the event saved in the background
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil || strings.Contains(string(raw), m.Token) {
		t.Fatalf("state file: err %v, holds the token: %v", err, err == nil)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Errorf("state file mode = %v", fi.Mode())
	}
	for name, srv := range map[string]*Server{"same process": s, "after a restart": shareServer(t, extra)} {
		code, a, body := openShare(t, srv, m.Token)
		if code != http.StatusOK || a.Active || a.EndedAt == nil || a.Method != "blackhole" || a.Target != "203.0.113.10" {
			t.Errorf("%s: %d %s", name, code, body)
		}
		if code, _, _ := openShare(t, srv, closed.Token); code != http.StatusUnauthorized {
			t.Errorf("%s: the revoked link = %d, want 401", name, code)
		}
	}
}

// TestShareExpiryAndRefusals covers the lifetime, the off switch, the open API
// and a file that belongs to something else.
func TestShareExpiryAndRefusals(t *testing.T) {
	s := shareServer(t, "  share_ttl_hours: 1\n")
	ev := shareEvent("203.0.113.10", time.Now())
	s.RecordAttackStarted(ev, nil)
	m := makeShare(t, s, "ops-secret", ev.ID())
	if _, ok := s.shares.find(m.Token, time.Now().Add(59*time.Minute)); !ok {
		t.Error("the link died early")
	}
	if _, ok := s.shares.find(m.Token, time.Now().Add(61*time.Minute)); ok {
		t.Error("the link outlived api.share_ttl_hours")
	}
	if got := s.shares.list(time.Now().Add(61 * time.Minute)); len(got) != 0 {
		t.Errorf("expired links are kept: %d", len(got))
	}
	if code, _, body := openShare(t, s, m.Token); code != http.StatusUnauthorized || !strings.Contains(body, "expired") {
		t.Errorf("swept link = %d %s", code, body)
	}

	off := shareServer(t, "  share_ttl_hours: 0\n")
	off.RecordAttackStarted(ev, nil)
	if rec := reqWith(off.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+ev.ID()+`"}`, "ops-secret", "application/json"); rec.Code != http.StatusConflict {
		t.Errorf("links off = %d, want 409", rec.Code)
	}
	_, token, err := off.shares.add(attackShare{AttackID: ev.ID(), ExpiresAt: time.Now().Add(time.Hour)}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if code, _, _ := openShare(t, off, token); code != http.StatusUnauthorized {
		t.Errorf("an open link with links turned off = %d, want 401", code)
	}

	open := testServer(t, storeFromYAML(t, apiYAML))
	open.RecordAttackStarted(ev, nil)
	if rec := reqWith(open.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+ev.ID()+`"}`, "", "application/json"); rec.Code != http.StatusConflict {
		t.Errorf("an open API = %d, want 409", rec.Code)
	}

	path := filepath.Join(t.TempDir(), "bans.json")
	if err := os.WriteFile(path, []byte(`{"bans":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	foreign := shareServer(t, "  state_file: \""+path+"\"\n")
	foreign.RecordAttackStarted(ev, nil)
	makeShare(t, foreign, "ops-secret", ev.ID())
	if raw, _ := os.ReadFile(path); string(raw) != `{"bans":[]}` {
		t.Errorf("a file of something else was overwritten: %s", raw)
	}

	for i := 0; i < maxShares; i++ {
		_, _, _ = s.shares.add(attackShare{AttackID: ev.ID(), ExpiresAt: time.Now().Add(time.Hour)}, time.Now())
	}
	if rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+ev.ID()+`"}`, "ops-secret", "application/json"); rec.Code != http.StatusConflict {
		t.Errorf("past the limit = %d, want 409", rec.Code)
	}
}

// TestShareRevokeUnsaved: a revocation the file did not take says so, and asking
// again completes it.
func TestShareRevokeUnsaved(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "shares.json")
	extra := "  state_file: \"" + path + "\"\n"
	s := shareServer(t, extra)
	ev := shareEvent("203.0.113.10", time.Now())
	s.RecordAttackStarted(ev, nil)
	m := makeShare(t, s, "ops-secret", ev.ID())
	// A directory in the temp file's place: every write fails, the file stays.
	if err := os.Mkdir(path+".tmp", 0o700); err != nil {
		t.Fatal(err)
	}
	revoke := func() int {
		return reqWith(s.Handler(), http.MethodDelete, "/api/v1/shares/"+m.ID, "", "ops-secret", "").Code
	}
	if code := revoke(); code != http.StatusInternalServerError {
		t.Errorf("unsaved revocation = %d, want 500", code)
	}
	if code, _, _ := openShare(t, s, m.Token); code != http.StatusUnauthorized {
		t.Errorf("the link still opens: %d", code)
	}
	if err := os.RemoveAll(path + ".tmp"); err != nil {
		t.Fatal(err)
	}
	if code := revoke(); code != http.StatusOK {
		t.Errorf("revoking again = %d, want 200", code)
	}
	if code, _, _ := openShare(t, shareServer(t, extra), m.Token); code != http.StatusUnauthorized {
		t.Errorf("the revoked link opens after a restart: %d", code)
	}
}

// TestShareFileIsReadAtStartup: a reload that names another file does not move
// the links, so one revoked since cannot come back with the first file.
func TestShareFileIsReadAtStartup(t *testing.T) {
	path, other := filepath.Join(t.TempDir(), "a.json"), filepath.Join(t.TempDir(), "b.json")
	extra := "  state_file: \"" + path + "\"\n"
	s := shareServer(t, extra)
	ev := shareEvent("203.0.113.10", time.Now())
	s.RecordAttackStarted(ev, nil)
	m := makeShare(t, s, "ops-secret", ev.ID())
	s.store.Get().API.StateFile = other // what a reload would leave
	if rec := reqWith(s.Handler(), http.MethodDelete, "/api/v1/shares/"+m.ID, "", "ops-secret", ""); rec.Code != http.StatusOK {
		t.Fatalf("revoke = %d", rec.Code)
	}
	if _, err := os.Stat(other); !os.IsNotExist(err) {
		t.Errorf("the links moved to the new file: %v", err)
	}
	if code, _, _ := openShare(t, shareServer(t, extra), m.Token); code != http.StatusUnauthorized {
		t.Errorf("the revoked link opens again: %d", code)
	}
}

// TestShareKeepsTheEndingMethod: what the attack ended with stays on its page
// when the address is banned again, and a ban lifted before the end is not it.
func TestShareKeepsTheEndingMethod(t *testing.T) {
	s := shareServer(t, "")
	ev := shareEvent("203.0.113.10", time.Now().Add(-time.Minute))
	s.RecordAttackStarted(ev, &mitigate.Ban{State: mitigate.BanActive}) // the alert rung: no method yet
	m := makeShare(t, s, "ops-secret", ev.ID())
	end := ev
	end.Kind, end.StartedAt, end.At = engine.AttackEnded, ev.At, time.Now()
	s.RecordAttackEnded(end, &mitigate.Ban{State: mitigate.BanWithdrawn, Method: "flowspec"})
	if rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/ban", `{"ip":"203.0.113.10"}`, "ops-secret", "application/json"); rec.Code != http.StatusOK {
		t.Fatalf("ban = %d %s", rec.Code, rec.Body)
	}
	if _, a, _ := openShare(t, s, m.Token); a.Method != "flowspec" {
		t.Errorf("method = %q, want the one the attack ended with", a.Method)
	}
	lifted := shareEvent("203.0.113.11", ev.At)
	s.RecordAttackStarted(lifted, &mitigate.Ban{State: mitigate.BanActive, Method: "blackhole"})
	m = makeShare(t, s, "ops-secret", lifted.ID())
	lifted.Kind, lifted.StartedAt, lifted.At = engine.AttackEnded, lifted.At, time.Now()
	s.RecordAttackEnded(lifted, nil) // the mitigator holds no ban any more
	if _, a, _ := openShare(t, s, m.Token); a.Method != "none" {
		t.Errorf("lifted before the end: method = %q, want none", a.Method)
	}
}

// TestShareTenantShareOfTheBook: one tenant cannot use up every link, and is not
// told which of the deployment's tokens shared its attack.
func TestShareTenantShareOfTheBook(t *testing.T) {
	s := shareServer(t, "")
	ev := shareEvent("203.0.113.10", time.Now())
	s.RecordAttackStarted(ev, nil)
	makeShare(t, s, "ops-secret", ev.ID())
	for i := 0; i < maxSharesPerTenant; i++ {
		makeShare(t, s, "ta-secret", ev.ID())
	}
	if rec := reqWith(s.Handler(), http.MethodPost, "/api/v1/shares", `{"attack_id":"`+ev.ID()+`"}`, "ta-secret", "application/json"); rec.Code != http.StatusConflict {
		t.Errorf("past the tenant's part = %d, want 409", rec.Code)
	}
	makeShare(t, s, "ops-secret", ev.ID())
	if body := reqWith(s.Handler(), http.MethodGet, "/api/v1/shares", "", "ta-secret", "").Body.String(); strings.Contains(body, `"ops"`) || !strings.Contains(body, `"ta"`) {
		t.Errorf("creators as a tenant sees them: %s", body)
	}
}
