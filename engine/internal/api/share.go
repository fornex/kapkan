package api

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/mitigate"
)

// A share is a temporary read-only link to ONE attack, for someone who has no
// API token: the owner of the address, an upstream's NOC. Its secret is a
// random token of its own kind. It is not an API token, and no other route
// accepts it. Kapkan keeps the token's SHA-256 only, so neither the state file
// nor a memory dump of it opens a page.

const (
	// shareTokenPrefix tells a share's token from an API token in a leak scan.
	shareTokenPrefix = "kps_"
	// maxShares bounds the live links: each keeps a copy of its attack.
	maxShares         = 200
	maxShareBodyBytes = 4 << 10
	shareStateKind    = "kapkan-attack-shares"
	shareStateVersion = 1
	// shareRefused is the one answer to every token that opens nothing, so it
	// does not tell an expired link from one that never was.
	shareRefused = "this link has expired, was revoked or never existed"
)

// sharedAttack is everything a share shows. It is an ALLOWLIST with its own
// fields, never the Attack record itself, so a field added to that record
// stays private until someone decides otherwise here. Left out on purpose: the
// hostgroup, the tenant, the detection's reason (the learned baseline), the
// routers' interfaces, routes, communities and scrubbing nodes.
type sharedAttack struct {
	Scope engine.Scope `json:"scope"`
	// Target is the attacked address, or the prefix of a carpet attack. Empty
	// for a group attack: a group's name is the operator's own.
	Target         string                 `json:"target,omitempty"`
	Direction      engine.Direction       `json:"direction"`
	Metric         engine.Metric          `json:"metric"`
	Rate           float64                `json:"rate"`
	Threshold      float64                `json:"threshold"`
	Rates          engine.Rates           `json:"rates"`
	Active         bool                   `json:"active"`
	StartedAt      time.Time              `json:"started_at"`
	EndedAt        *time.Time             `json:"ended_at,omitempty"`
	Classification *engine.Classification `json:"classification,omitempty"`
	// Method is the mitigation in effect, or the one the attack ended with:
	// none | blackhole | flowspec | dataplane | divert.
	Method string `json:"method"`
	// DryRun: the mitigation was only simulated, traffic was not touched.
	DryRun bool          `json:"dry_run"`
	Sample *sharedSample `json:"sample,omitempty"`
	// AsOf is when this was true. It stays behind the clock when the attack is
	// no longer in Kapkan's memory and its last copy is shown.
	AsOf time.Time `json:"as_of"`
}

// sharedSample is the sample's part of the same allowlist.
type sharedSample struct {
	Flows        []engine.SampleFlow `json:"flows,omitempty"`
	TopSources   []engine.Counter    `json:"top_sources,omitempty"`
	TopSrcPorts  []engine.Counter    `json:"top_src_ports,omitempty"`
	TopDstPorts  []engine.Counter    `json:"top_dst_ports,omitempty"`
	Protocols    []engine.Counter    `json:"protocols,omitempty"`
	TopASNs      []engine.Counter    `json:"top_asns,omitempty"`
	TopCountries []engine.Counter    `json:"top_countries,omitempty"`
	TotalPackets uint64              `json:"total_packets"`
}

// attackShare is one live link as it is kept, in memory and in the state file.
type attackShare struct {
	// ID names the link for the list and for revoking it. Not a secret.
	ID        string    `json:"id"`
	TokenHash string    `json:"token_sha256"`
	AttackID  string    `json:"attack_id"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// Scope, Target and Group decide which operators see the link.
	Scope  engine.Scope `json:"scope"`
	Target netip.Addr   `json:"target"`
	Group  string       `json:"group,omitempty"`
	// Attack is the last copy, shown when the attack has left the recent list
	// or Kapkan has restarted since.
	Attack sharedAttack `json:"attack"`
}

// attack is the share's attack as visibleAttack judges it.
func (sh attackShare) attack() Attack {
	return Attack{Scope: sh.Scope, Target: sh.Target, Group: sh.Group}
}

func (sh attackShare) valid() bool {
	return sh.ID != "" && len(sh.TokenHash) == 2*sha256.Size && sh.AttackID != "" && !sh.ExpiresAt.IsZero()
}

type shareState struct {
	Kind    string        `json:"kind"`
	Version int           `json:"version"`
	Shares  []attackShare `json:"shares"`
}

// shareBook holds the live links, by token hash. Its lock is a leaf: nothing
// is called under it that takes Server.mu.
type shareBook struct {
	mu     sync.Mutex
	shares map[string]*attackShare
	// revoked remembers the links closed by hand until they would have expired,
	// so a state file read later cannot open them again.
	revoked map[string]time.Time
	// path is api.state_file ("" = memory only); unusable says its content is
	// not ours and must not be overwritten.
	path     string
	unusable bool
	log      *slog.Logger
}

func newShareBook(log *slog.Logger) *shareBook {
	return &shareBook{
		shares: map[string]*attackShare{}, revoked: map[string]time.Time{},
		log: log.With("component", "attack-shares"),
	}
}

var errShareLimit = errors.New("too many live links")

func shareHash(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// setPath points the book at api.state_file, reading it once per path and
// merging its links with the ones in memory (a reload may set the path).
func (b *shareBook) setPath(path string, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if path == b.path {
		return
	}
	b.path, b.unusable = path, false
	if path == "" {
		return
	}
	raw, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist), err == nil && len(bytes.TrimSpace(raw)) == 0:
	case err != nil:
		b.unusable = true
		b.log.Error("api.state_file unreadable; links to attacks last until the next restart", "path", path, "err", err)
		return
	default:
		var st shareState
		if json.Unmarshal(raw, &st) != nil || st.Kind != shareStateKind || st.Version != shareStateVersion {
			b.unusable = true
			b.log.Error("api.state_file is not a file of attack links; refusing to overwrite it, links last until the next restart", "path", path)
			return
		}
		for i := range st.Shares {
			sh := st.Shares[i]
			_, gone := b.revoked[sh.TokenHash]
			if _, have := b.shares[sh.TokenHash]; sh.valid() && !gone && !have {
				b.shares[sh.TokenHash] = &sh
			}
		}
	}
	b.sweepLocked(now)
	_ = b.saveLocked()
}

// sweepLocked drops what has expired and reports whether anything did.
func (b *shareBook) sweepLocked(now time.Time) bool {
	swept := false
	for h, sh := range b.shares {
		if !now.Before(sh.ExpiresAt) {
			delete(b.shares, h)
			swept = true
		}
	}
	for h, until := range b.revoked {
		if !now.Before(until) {
			delete(b.revoked, h)
		}
	}
	return swept
}

// saveLocked writes the whole book. Memory only and a file that is not ours are
// not errors: in both a restart forgets every link, which is the safe side.
func (b *shareBook) saveLocked() error {
	if b.path == "" || b.unusable {
		return nil
	}
	st := shareState{Kind: shareStateKind, Version: shareStateVersion, Shares: b.listLocked()}
	raw, err := json.Marshal(st)
	if err == nil {
		err = writePrivateFile(b.path, append(raw, '\n'))
	}
	if err != nil {
		b.log.Error("saving attack links failed", "path", b.path, "err", err)
	}
	return err
}

// listLocked copies the links, newest first.
func (b *shareBook) listLocked() []attackShare {
	out := make([]attackShare, 0, len(b.shares))
	for _, sh := range b.shares {
		out = append(out, *sh)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func (b *shareBook) list(now time.Time) []attackShare {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sweepLocked(now) {
		_ = b.saveLocked()
	}
	return b.listLocked()
}

// add keeps a new link and returns its token, which exists nowhere else.
func (b *shareBook) add(sh attackShare, now time.Time) (attackShare, string, error) {
	var secret [32]byte
	var id [8]byte
	if _, err := rand.Read(secret[:]); err != nil {
		return sh, "", err
	}
	if _, err := rand.Read(id[:]); err != nil {
		return sh, "", err
	}
	token := shareTokenPrefix + base64.RawURLEncoding.EncodeToString(secret[:])
	sh.ID, sh.TokenHash = hex.EncodeToString(id[:]), shareHash(token)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	if len(b.shares) >= maxShares {
		return sh, "", errShareLimit
	}
	b.shares[sh.TokenHash] = &sh
	_ = b.saveLocked() // logged; the link works until a restart all the same
	return sh, token, nil
}

// find returns the live link a token opens.
func (b *shareBook) find(token string, now time.Time) (attackShare, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	sh := b.shares[shareHash(token)]
	if sh == nil || !now.Before(sh.ExpiresAt) {
		return attackShare{}, false
	}
	return *sh, true
}

// revoke closes the link for good. An error means the state file still holds
// it: closed now, but a restart would open it again.
func (b *shareBook) revoke(hash string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if sh := b.shares[hash]; sh != nil {
		b.revoked[hash] = sh.ExpiresAt
		delete(b.shares, hash)
	}
	return b.saveLocked()
}

// has reports whether any live link shows the attack.
func (b *shareBook) has(attackID string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, sh := range b.shares {
		if sh.AttackID == attackID {
			return true
		}
	}
	return false
}

// keep stores the attack's last copy on each of its links.
func (b *shareBook) keep(attackID string, v sharedAttack, now time.Time) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sweepLocked(now)
	for _, sh := range b.shares {
		if sh.AttackID == attackID {
			sh.Attack = v
		}
	}
	_ = b.saveLocked()
}

// attackByID finds an attack among the live and the recent ones.
func (s *Server) attackByID(id string) (Attack, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, a := range s.active {
		if a.ID == id {
			return *a, true
		}
	}
	for i := len(s.recent) - 1; i >= 0; i-- {
		if s.recent[i].ID == id {
			return s.recent[i], true
		}
	}
	return Attack{}, false
}

// sharedView builds what a link shows of an attack Kapkan still remembers.
func (s *Server) sharedView(a Attack, now time.Time) sharedAttack {
	if a.Active {
		s.refreshRates(&a)
	}
	v := sharedAttack{
		Scope: a.Scope, Direction: a.Direction, Metric: a.Metric, Rate: a.Rate, Threshold: a.Threshold,
		Rates: a.Rates, Active: a.Active, StartedAt: a.StartedAt, Classification: a.Classification, AsOf: now.UTC(),
	}
	if !a.Active {
		ended := a.EndedAt
		v.EndedAt = &ended
	}
	switch a.Scope {
	case engine.ScopeGroup:
	case engine.ScopePrefix:
		v.Target = attackPrefix(a.ID)
	default:
		v.Target = a.Target.String()
	}
	v.Method, v.DryRun = s.sharedMitigation(a)
	if smp := a.Sample; smp != nil {
		v.Sample = &sharedSample{
			TopSources: smp.TopSources, TopSrcPorts: smp.TopSrcPorts, TopDstPorts: smp.TopDstPorts, Protocols: smp.Protocols,
			TopASNs: smp.TopASNs, TopCountries: smp.TopCountries, TotalPackets: smp.TotalPackets,
		}
		// The raw flows of a group or a prefix name its other hosts.
		if a.Scope == engine.ScopeHost {
			v.Sample.Flows = smp.Flows
		}
	}
	return v
}

// attackPrefix reads the prefix of a carpet attack out of its ID; the record
// itself keeps only the prefix's first address.
func attackPrefix(id string) string {
	subject, _, _ := strings.Cut(strings.TrimPrefix(id, "prefix:"), "/"+string(engine.DirIncoming)+"/")
	return subject
}

// sharedMitigation says what is, or was, done about the attack: its ban's
// method now, which climbs the ladder while the attack record's does not.
func (s *Server) sharedMitigation(a Attack) (method string, dryRun bool) {
	const none = "none"
	if a.Scope == engine.ScopeGroup {
		return none, false
	}
	prefix := attackPrefix(a.ID)
	var ban *mitigate.Ban
	all := s.mit.Snapshot()
	for i := range all {
		b := &all[i]
		if a.Scope == engine.ScopePrefix {
			if b.Prefix.String() != prefix {
				continue
			}
		} else if b.Target != a.Target || !b.Prefix.IsSingleIP() {
			continue
		}
		// A live attack has the live ban, whenever it began; an ended one has
		// the ban that began with it.
		if a.Active && b.State == mitigate.BanActive ||
			!a.Active && !b.StartedAt.Before(a.StartedAt.Add(-5*time.Second)) && !b.StartedAt.After(a.EndedAt) {
			if ban == nil || b.StartedAt.After(ban.StartedAt) {
				ban = b
			}
		}
	}
	switch {
	case ban != nil && ban.State != mitigate.BanRejected:
		method, dryRun = string(ban.Method), ban.DryRun
	case ban == nil && !a.Active && a.BanState != mitigate.BanRejected:
		method, dryRun = string(a.Method), a.DryRun
	}
	if method == "" {
		return none, false
	}
	// A data plane in watch-only counts what its rules match and drops nothing.
	if method == string(config.MitigateDataplane) && !dryRun {
		if r := s.dp.Load(); r != nil {
			dryRun = (*r).DataplaneStatus().DryRun
		}
	}
	return method, dryRun
}

// shareEnded gives the links to an ended attack its final copy: the attack may
// leave the recent list long before they expire.
func (s *Server) shareEnded(id string) {
	if !s.shares.has(id) {
		return
	}
	if a, ok := s.attackByID(id); ok {
		now := time.Now()
		s.shares.keep(id, s.sharedView(a, now), now)
	}
}

func shareSubject(sh attackShare) (target, targetType string) {
	switch sh.Scope {
	case engine.ScopeGroup:
		return sh.Group, "group"
	case engine.ScopePrefix:
		return attackPrefix(sh.AttackID), "prefix"
	}
	return sh.Target.String(), "host"
}

// shareInfo is a link as an operator sees it: never its token, which is shown
// once, nor the token's hash.
type shareInfo struct {
	ID        string    `json:"id"`
	AttackID  string    `json:"attack_id"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (sh attackShare) info() shareInfo {
	return shareInfo{ID: sh.ID, AttackID: sh.AttackID, CreatedBy: sh.CreatedBy, CreatedAt: sh.CreatedAt, ExpiresAt: sh.ExpiresAt}
}

// handleShareCreate makes a link. The attack's ID travels in the body: it has
// slashes in it.
func (s *Server) handleShareCreate(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	cfg := s.store.Get()
	now := time.Now().UTC()
	s.shares.setPath(cfg.API.StateFile, now)
	var req struct {
		AttackID string `json:"attack_id"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxShareBodyBytes)).Decode(&req); err != nil || req.AttackID == "" {
		writeError(w, http.StatusBadRequest, "invalid JSON body: attack_id is required")
		return
	}
	if cfg.API.ShareTTLHours == 0 {
		writeError(w, http.StatusConflict, "links to attacks are turned off (api.share_ttl_hours: 0)")
		return
	}
	// Without tokens the whole API is open to whoever reaches it: a link that
	// "opens only one attack" would be a promise nothing keeps.
	if len(cfg.API.TokenSpecs) == 0 {
		writeError(w, http.StatusConflict, "the API has no tokens, so everyone who can open this link can already open the whole console; set api.tokens first")
		return
	}
	a, ok := s.attackByID(req.AttackID)
	if !ok || !visibleAttack(c, cfg, a) {
		writeError(w, http.StatusNotFound, "no such attack in the list")
		return
	}
	sh, token, err := s.shares.add(attackShare{
		AttackID: a.ID, Scope: a.Scope, Target: a.Target, Group: a.Group, CreatedBy: c.token,
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(cfg.API.ShareTTLHours) * time.Hour), Attack: s.sharedView(a, now),
	}, now)
	if errors.Is(err, errShareLimit) {
		writeError(w, http.StatusConflict, fmt.Sprintf("%d links are open already; revoke some first", maxShares))
		return
	}
	if err != nil {
		writeError(w, http.StatusInternalServerError, "could not make a link")
		return
	}
	// The attack may have ended between the copy and the add; shareEnded saw no
	// link then.
	if a.Active {
		if cur, ok := s.attackByID(a.ID); ok && !cur.Active {
			s.shareEnded(a.ID)
		}
	}
	target, kind := shareSubject(sh)
	s.writeAudit(auditRow(c, "attack_share", "created", target, kind,
		"link "+sh.ID+" to "+sh.AttackID+" until "+sh.ExpiresAt.Format(time.RFC3339), "", false))
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, struct {
		shareInfo
		Token string `json:"token"`
		URL   string `json:"url,omitempty"`
	}{sh.info(), token, cfg.API.SharedURL(token)})
}

// handleShareList lists the live links to the attacks the caller may see.
func (s *Server) handleShareList(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	cfg := s.store.Get()
	now := time.Now().UTC()
	s.shares.setPath(cfg.API.StateFile, now)
	out := []shareInfo{}
	for _, sh := range s.shares.list(now) {
		if visibleAttack(c, cfg, sh.attack()) {
			out = append(out, sh.info())
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"shares": out, "ttl_hours": cfg.API.ShareTTLHours})
}

// handleShareRevoke closes a link at once.
func (s *Server) handleShareRevoke(w http.ResponseWriter, r *http.Request) {
	c := callerFrom(r)
	cfg := s.store.Get()
	now := time.Now().UTC()
	s.shares.setPath(cfg.API.StateFile, now)
	id := r.PathValue("id")
	for _, sh := range s.shares.list(now) {
		if sh.ID != id || !visibleAttack(c, cfg, sh.attack()) {
			continue
		}
		err := s.shares.revoke(sh.TokenHash)
		target, kind := shareSubject(sh)
		result := "revoked"
		if err != nil {
			result = "error"
		}
		s.writeAudit(auditRow(c, "attack_share_revoke", result, target, kind, "link "+sh.ID+" to "+sh.AttackID, "", false))
		if err != nil {
			writeError(w, http.StatusInternalServerError, "the link is closed, but api.state_file could not be rewritten: a restart would open it again")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"revoked": sh.ID})
		return
	}
	writeError(w, http.StatusNotFound, "no such link")
}

// handleSharedAttack is the one route a share's token opens. The token comes in
// the Authorization header, so no proxy or access log records it.
func (s *Server) handleSharedAttack(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.Get()
	now := time.Now().UTC()
	s.shares.setPath(cfg.API.StateFile, now)
	w.Header().Set("Cache-Control", "no-store")
	token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	var sh attackShare
	if ok && cfg.API.ShareTTLHours > 0 {
		sh, ok = s.shares.find(token, now)
	} else {
		ok = false
	}
	if !ok {
		w.Header().Set("WWW-Authenticate", "Bearer")
		writeError(w, http.StatusUnauthorized, shareRefused)
		return
	}
	v := sh.Attack
	a, known := s.attackByID(sh.AttackID)
	if known {
		v = s.sharedView(a, now)
	}
	// stale: the last copy says the attack was going on, and Kapkan, restarted
	// since, cannot tell how it went.
	writeJSONCompressed(w, r, map[string]any{"attack": v, "expires_at": sh.ExpiresAt, "stale": v.Active && !known})
}
