package api

// The steering witness (edge-spec §8, E7.4): the brain's reading of each edge
// node's steering claim (EdgeReportSteering, edge_steer_wire.go), and nothing
// more:
//
//   - the inventory's requested column, its unread warning and its stale mark
//     (edgeSteerStatusOf);
//   - steer_changed, an edge event per verdict change between two reports of
//     a node — one for the addresses that made the same change in one report
//     — where the first report after a brain start is a silent baseline, as
//     for every report-diff kind (steerChanges, called from diffReports);
//   - the common-cause advice: when at least two, and at least half, of the
//     alive nodes whose current claims steer one address ask their speakers
//     to take it out for one reason, a steer_advice event, a Warn line and
//     the inventory's steer_advice — raised once, and cleared once it has
//     gone unsupported for edgeSteerClearAfter (edgeSteerEvaluate, after each
//     report and each presence tick).
//
// Advice only. Kapkan never speaks BGP on an edge node, and the brain never
// steers: nothing here bans, routes, audits, touches the zone document or
// changes the presence and the reports it reads, and its events reach the
// history through the history's writer alone. edge_steer_gate_test.go pins
// that shape, reading the code by name: no write route and no document
// builder reaches what is read here; nothing holding it takes a func, chan
// or map parameter, or reaches an action, a Server field the witness does
// not keep, a method of the presence, the reports or the history but the
// read methods it uses, or a write through a parameter; and package api
// keeps no mutable package-level state. It does not see reflection, a
// callback kept in a struct field or a package-level variable and called
// later, a goroutine fed through state it does not follow, a write through
// what a read method or the config store hands a holder, what observe
// writes into the history, or another package's function writing through
// what it is handed; TestSteerWithdrawnFleetMovesNothing drives the report
// path and the presence tick over seeded state and checks that nothing
// moved. A claim is a node's word: the brain reads at most
// config.MaxSteeringVIPs of its addresses, holds at most edgeSteerAdviceMax
// advice whatever addresses the claims name, and a fault while judging one
// is logged, never fatal.

import (
	"cmp"
	"fmt"
	"net/netip"
	"runtime/debug"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/storage"
)

const (
	// edgeSteerUnreadAfter is how long a verdict may go unread by its node's
	// speaker before the inventory names it unread.
	edgeSteerUnreadAfter = 30 * time.Second
	// The settle. After a brain start the reports come back one node at a
	// time, and advice judged on the first few would be raised for nothing:
	// from its first evaluation the witness judges nothing until every
	// configured node has reported to this brain and edgeSteerSettle has
	// passed — every live node has polled again by then — or, while a node
	// never reports, until edgeSteerSettleMax has passed and edgeSteerSettle
	// past the longest report interval a node states has passed since the
	// first report the witness found, so a fleet whose nodes state one
	// interval is judged whole after a slow or a late start; never before
	// some node has reported (edgeSteerSettled).
	edgeSteerSettle    = 30 * time.Second
	edgeSteerSettleMax = 2 * time.Minute
	// edgeSteerClaimFresh is the least time a claim stands once the brain has
	// it (steerClaimBound). A claim past its time is stale: the inventory
	// says so, and the advice counts it as it counts a lost node's — not at
	// all.
	edgeSteerClaimFresh = time.Minute
	// edgeSteerIntervalMax bounds the report interval the witness takes from
	// a report (steerInterval): a claim stands at most three of it, and the
	// settle waits at most edgeSteerSettle past it after the first report.
	edgeSteerIntervalMax = time.Hour
	// edgeSteerClearAfter is how long an advice goes unsupported before it
	// clears: a node flapping around the threshold neither clears it nor
	// raises it again.
	edgeSteerClearAfter = time.Minute
	// edgeSteerNotRaisedEvery is how often at most the witness logs the
	// advice it found no room for (edgeSteerAdviceMax).
	edgeSteerNotRaisedEvery = time.Minute
	// edgeSteerReasonMax bounds a claim's reason where the advice keys, logs
	// and shows it.
	edgeSteerReasonMax = 64
)

// edgeSteerWitness is the advice's state. Its lock is taken before the
// presence's, the reports' and the history's own, never after.
type edgeSteerWitness struct {
	mu sync.Mutex
	// started is the first evaluation, heardAt the first that found some
	// configured node reported, and settled whether the settle is over; last
	// is the latest instant judged — an evaluation that took the lock late
	// judges that instant, never an earlier one.
	started, heardAt, last time.Time
	settled                bool
	// raised is the advice in force, at most edgeSteerAdviceMax of it.
	raised map[edgeSteerKey]edgeSteerRaised
	// waiting is the advice the last evaluation found no room for: part of
	// what one evaluation's claims call for, which the configuration bounds
	// (steerAdviceOf). notRaised counts the advice that found no room since
	// the last Warn line that said so, each once while it waits; notRaisedAt
	// is when that line was written.
	waiting     map[edgeSteerKey]bool
	notRaised   int
	notRaisedAt time.Time
	// failed is set by the first evaluation that panicked, which is logged.
	failed atomic.Bool
}

// edgeSteerRaised is one advice in force, and since when it has gone
// unsupported (zero while the claims support it).
type edgeSteerRaised struct {
	advice  EdgeSteerAdvice
	missing time.Time
}

// edgeSteerKey is one advice: an address, and the verdict and reason the
// nodes share.
type edgeSteerKey struct{ address, verdict, reason string }

// edgeSteerClaim is one alive node's current steering claim.
type edgeSteerClaim struct {
	node     string
	steering *EdgeReportSteering
}

// steerVIPs is the part of a claim the brain reads — its first
// config.MaxSteeringVIPs addresses, the most a node steers — and how many it
// ignores past them.
func steerVIPs(rs *EdgeReportSteering) ([]EdgeReportSteerVIP, int) {
	if len(rs.VIPs) <= config.MaxSteeringVIPs {
		return rs.VIPs, 0
	}
	return rs.VIPs[:config.MaxSteeringVIPs], len(rs.VIPs) - config.MaxSteeringVIPs
}

// steerInterval is the report interval a report states, at most
// edgeSteerIntervalMax; zero when it states none, as a node older than E7.4
// does, or one that is not positive.
func steerInterval(seconds int) time.Duration {
	if seconds <= 0 {
		return 0
	}
	return time.Duration(min(seconds, int(edgeSteerIntervalMax/time.Second))) * time.Second
}

// steerClaimBound is how long the claim in a node's stored report stands
// once the brain has it: three of the report intervals the report states,
// and at least edgeSteerClaimFresh — the node's first report on this brain
// included, so a fleet that reports every few minutes is judged whole after
// a brain start, and a catch-up report straight after a late one does not
// cut its claim short. A report that states no interval goes by the gap
// before it on this brain instead: three of it, and at least
// edgeSteerClaimFresh; the node's first report here has no gap yet and
// stands edgeSteerSettleMax.
func steerClaimBound(e storedEdgeReport) time.Duration {
	if iv := steerInterval(e.report.ReportIntervalSeconds); iv > 0 {
		return max(edgeSteerClaimFresh, 3*iv)
	}
	if e.gap <= 0 {
		return edgeSteerSettleMax
	}
	return max(edgeSteerClaimFresh, 3*e.gap)
}

// steerClaimStands reports whether the claim in a node's stored report still
// stands at now (steerClaimBound).
func steerClaimStands(e storedEdgeReport, now time.Time) bool {
	return now.Sub(e.at) <= steerClaimBound(e)
}

// edgeSteerStatusOf is the inventory's reading of the claim in a node's
// stored report, read at now: nil without a claim. Unread ages each address
// from the speaker's last read of it, or, never read, from the start of the
// node's steering (started_at), against the claim's own at: all on the
// node's clock, so a node whose clock is off is judged as fairly as any. The
// node's readers are empty after every start, and a speaker's first read
// under its name may come a period or two later: counted from the start, a
// healthy node is not named unread in its first reports. A claim without at
// or started_at, or whose started_at is after its at (the node's clock
// stepped back since the start), names a never-read address at once. The
// reading's instants
// are moved onto the brain's clock by the node's offset when the brain
// received the report (zero when the claim has no at to measure it by).
func edgeSteerStatusOf(e storedEdgeReport, now time.Time) *EdgeSteerStatus {
	rs, at := e.report.Steering, e.at
	if rs == nil {
		return nil
	}
	st := &EdgeSteerStatus{Enabled: rs.Enabled}
	if !rs.Enabled {
		return st
	}
	st.Stale = !steerClaimStands(e, now)
	onBrain := func(t time.Time) time.Time {
		if t.IsZero() || rs.At.IsZero() {
			return time.Time{}
		}
		return at.Add(t.Sub(rs.At)).UTC()
	}
	vips, ignored := steerVIPs(rs)
	st.Ignored = ignored
	for _, v := range vips {
		st.Requested = append(st.Requested, EdgeSteerRequest{
			Address: v.Address, Verdict: v.Verdict, Reason: v.Reason,
			Since: onBrain(v.Since), ConsumedAt: onBrain(v.ConsumedAt),
		})
		last := v.ConsumedAt
		if last.IsZero() && !rs.At.IsZero() && !rs.StartedAt.After(rs.At) {
			last = rs.StartedAt
		}
		if last.IsZero() || rs.At.Sub(last) > edgeSteerUnreadAfter {
			st.Unread = append(st.Unread, v.Address)
		}
	}
	if read := onBrain(rs.ConsumedAt); rs.Consumer != nil && !read.IsZero() {
		c := *rs.Consumer
		st.Consumer, st.ConsumedAt = &c, read
	}
	return st
}

// steerChanges is the steer_changed events between two claims of a node. An
// address whose verdict changed — a different one, or the same one entered
// again (both since known and different) — makes one event, and the
// addresses that made the same change for the same reason in one report
// share one, so a node restarting with 64 addresses writes one row, not 64.
// An address missing from either claim, and a claim missing or off, is a
// baseline: silent. Each address counts by its first occurrence.
func steerChanges(node string, prev, cur *EdgeReportSteering, now time.Time) []storage.EdgeEventRow {
	if prev == nil || cur == nil || !prev.Enabled || !cur.Enabled {
		return nil
	}
	pv, _ := steerVIPs(prev)
	before := make(map[string]EdgeReportSteerVIP, len(pv))
	for _, v := range pv {
		if _, dup := before[v.Address]; !dup {
			before[v.Address] = v
		}
	}
	type change struct{ from, to, reason string }
	var order []change
	moved := make(map[change][]EdgeReportSteerVIP)
	cv, _ := steerVIPs(cur)
	seen := make(map[string]bool, len(cv))
	for _, v := range cv {
		if seen[v.Address] {
			continue
		}
		seen[v.Address] = true
		p, ok := before[v.Address]
		if !ok {
			continue
		}
		reentered := !p.Since.IsZero() && !v.Since.IsZero() && !p.Since.Equal(v.Since)
		if p.Verdict == v.Verdict && !reentered {
			continue
		}
		c := change{p.Verdict, v.Verdict, v.Reason}
		if _, ok := moved[c]; !ok {
			order = append(order, c)
		}
		moved[c] = append(moved[c], v)
	}
	var out []storage.EdgeEventRow
	for _, c := range order {
		vs := moved[c]
		var detail string
		if len(vs) == 1 {
			detail = fmt.Sprintf("address=%s from=%s to=%s reason=%s", vs[0].Address, c.from, c.to, c.reason)
			if !vs[0].Since.IsZero() {
				detail += " since=" + vs[0].Since.UTC().Format(time.RFC3339)
			}
		} else {
			addrs := make([]string, len(vs))
			for i, v := range vs {
				addrs[i] = v.Address
			}
			detail = fmt.Sprintf("addresses=%d from=%s to=%s reason=%s: %s", len(vs), c.from, c.to, c.reason, strings.Join(addrs, ","))
		}
		out = append(out, historyEvent(now, node, "", EventSteerChanged, detail))
	}
	return out
}

// steerAddressKey is the address an advice groups a target under: a VIP's
// canonical text (unmapped, without a zone), or EdgeSteerNodeTarget; ok is
// false for anything else, which no advice counts.
func steerAddressKey(a string) (string, bool) {
	if a == EdgeSteerNodeTarget {
		return a, true
	}
	ip, err := netip.ParseAddr(a)
	if err != nil {
		return "", false
	}
	return ip.Unmap().WithZone("").String(), true
}

// steerReason is a claim's reason cut to edgeSteerReasonMax bytes at a rune
// boundary.
func steerReason(r string) string {
	if len(r) <= edgeSteerReasonMax {
		return r
	}
	n := edgeSteerReasonMax
	for n > 0 && !utf8.RuneStart(r[n]) {
		n--
	}
	return r[:n]
}

// steerAdviceOf is the advice the claims call for, Since unset: per address,
// the nodes whose claim lists it (n), and per verdict and reason among
// withdraw and drain the nodes asking it (k); advice where k >= max(2,
// ceil(n/2)). One node is never a common cause, and a claim names at most
// config.MaxSteeringVIPs addresses, so the claims call for at most
// config.MaxSteeringVIPs advice per two of them.
func steerAdviceOf(claims []edgeSteerClaim) map[edgeSteerKey]EdgeSteerAdvice {
	carrying := make(map[string]int)
	asking := make(map[edgeSteerKey][]string)
	for _, c := range claims {
		vips, _ := steerVIPs(c.steering)
		listed := make(map[string]bool, len(vips))
		for _, v := range vips {
			addr, ok := steerAddressKey(v.Address)
			if !ok || listed[addr] {
				continue
			}
			listed[addr] = true
			carrying[addr]++
			if v.Verdict == EdgeSteerWithdraw || v.Verdict == EdgeSteerDrain {
				k := edgeSteerKey{addr, v.Verdict, steerReason(v.Reason)}
				asking[k] = append(asking[k], c.node)
			}
		}
	}
	out := make(map[edgeSteerKey]EdgeSteerAdvice)
	for k, nodes := range asking {
		n := carrying[k.address]
		if len(nodes) < max(2, (n+1)/2) {
			continue
		}
		sort.Strings(nodes)
		out[k] = EdgeSteerAdvice{Address: k.address, Verdict: k.verdict, Reason: k.reason, Nodes: nodes, Carrying: n}
	}
	return out
}

// edgeSteerSettled reports whether the settle is over at now; the caller
// holds the witness's lock. It is over once every configured node has
// reported to this brain and edgeSteerSettle has passed since the witness's
// first evaluation (started); or, while a node has not, once
// edgeSteerSettleMax has passed since started and edgeSteerSettle past the
// longest report interval a configured node states has passed since heardAt:
// the first evaluation that found some node reported, which it records.
// After a restart the first report comes within a report interval, so at the
// default 10 s heardAt is about started; timed from heardAt, the wait still
// gives the rest of the fleet its whole length when the first report reaches
// the brain long after its start. So a fleet whose nodes state one interval
// is judged whole after a slow or a late start. A fleet of mixed intervals
// is judged by the nodes that have reported by then: longest is the longest
// a reported node states, and a slower node that has not reported is not
// waited for. The settle is once per brain start: a node a reload adds
// afterwards gets no settle of its own, and its claims count from its first
// report.
// While no node has reported there is nothing to judge and no interval to
// wait by, so the settle goes on.
func (s *Server) edgeSteerSettled(cfg *config.Config, now time.Time) bool {
	w := &s.edgeSteer
	reported, heard, longest := true, false, time.Duration(0)
	if cfg.Edge != nil {
		for i := range cfg.Edge.Nodes {
			e, ok := s.edgeReports.entry(cfg.Edge.Nodes[i].Name)
			if !ok {
				reported = false
				continue
			}
			heard = true
			longest = max(longest, steerInterval(e.report.ReportIntervalSeconds))
		}
	}
	if heard && w.heardAt.IsZero() {
		w.heardAt = now
	}
	waited := now.Sub(w.started)
	switch {
	case waited < edgeSteerSettle:
		return false
	case reported:
		return true
	}
	return heard && waited >= edgeSteerSettleMax && now.Sub(w.heardAt) >= edgeSteerSettle+longest
}

// edgeSteerAdviceMax is the most advice the witness holds at once: twice
// config.MaxSteeringVIPs per configured edge node, counting at least two
// nodes. The claims call for a quarter of it at most (steerAdviceOf); the
// rest is room for the advice that has lost its support and stays its
// minute. Whatever addresses the claims name — a node's word, or that of an
// agent token in the wrong hands — the witness raises no more advice than
// this before older advice clears.
func edgeSteerAdviceMax(cfg *config.Config) int {
	n := 0
	if cfg.Edge != nil {
		n = len(cfg.Edge.Nodes)
	}
	return 2 * config.MaxSteeringVIPs * max(2, n)
}

// edgeSteerEvaluate judges the advice at now over every configured node that
// is alive (a poll parked, or seen within stale_after) and whose last report
// carries steering on in a claim that still stands. The advice in force goes
// first: kept while the claims support it, cleared a minute after they stop.
// Then the advice the claims newly call for is raised in address order while
// the witness holds less than edgeSteerAdviceMax; the rest waits for room,
// and a Warn line says how much, at most once a minute. It logs and records
// each advice raised or cleared once, before it lets go of the witness's
// lock, so no two evaluations write their lines out of order. A fault in it
// is logged once and never reaches the caller: the presence ticker evaluates
// claims the nodes wrote.
func (s *Server) edgeSteerEvaluate(cfg *config.Config, now time.Time) {
	w := &s.edgeSteer
	defer func() {
		if r := recover(); r != nil && !w.failed.Swap(true) {
			s.log.Error("edge steering witness failed; the advice is not judged while it fails (logged once)",
				"panic", fmt.Sprint(r), "stack", string(debug.Stack()))
		}
	}()
	w.mu.Lock()
	defer w.mu.Unlock()
	if now.Before(w.last) {
		now = w.last
	}
	w.last = now
	if w.started.IsZero() {
		w.started = now
	}
	if !w.settled {
		if !s.edgeSteerSettled(cfg, now) {
			return
		}
		w.settled = true
	}
	var claims []edgeSteerClaim
	if cfg.Edge != nil {
		stale := edgeStaleAfter(cfg)
		for i := range cfg.Edge.Nodes {
			name := cfg.Edge.Nodes[i].Name
			last, holding := s.edgePresence.seen(name)
			if !holding && (last.IsZero() || now.Sub(last) > stale) {
				continue
			}
			e, ok := s.edgeReports.entry(name)
			if !ok || e.report.Steering == nil || !e.report.Steering.Enabled || !steerClaimStands(e, now) {
				continue
			}
			claims = append(claims, edgeSteerClaim{node: name, steering: e.report.Steering})
		}
	}
	cur := steerAdviceOf(claims)
	if w.raised == nil {
		w.raised = make(map[edgeSteerKey]edgeSteerRaised)
	}
	// The advice in force first, so the room an advice that clears leaves is
	// there for the new.
	var raised, cleared []EdgeSteerAdvice
	for k, r := range w.raised {
		if a, ok := cur[k]; ok {
			a.Since = r.advice.Since
			w.raised[k] = edgeSteerRaised{advice: a}
			continue
		}
		switch {
		case r.missing.IsZero():
			r.missing = now
			w.raised[k] = r
		case now.Sub(r.missing) >= edgeSteerClearAfter:
			delete(w.raised, k)
			cleared = append(cleared, r.advice)
		}
	}
	// Then the new advice, in address order, so which of it the room takes
	// never depends on a map's order.
	var fresh []edgeSteerKey
	for k := range cur {
		if _, ok := w.raised[k]; !ok {
			fresh = append(fresh, k)
		}
	}
	slices.SortFunc(fresh, func(a, b edgeSteerKey) int {
		return cmp.Or(strings.Compare(a.address, b.address), strings.Compare(a.verdict, b.verdict), strings.Compare(a.reason, b.reason))
	})
	limit := edgeSteerAdviceMax(cfg)
	var waiting map[edgeSteerKey]bool
	for _, k := range fresh {
		if len(w.raised) < limit {
			a := cur[k]
			a.Since = now.UTC()
			w.raised[k] = edgeSteerRaised{advice: a}
			raised = append(raised, a)
			continue
		}
		// No room: the advice waits, counted once while it does.
		if !w.waiting[k] {
			w.notRaised++
		}
		if waiting == nil {
			waiting = make(map[edgeSteerKey]bool)
		}
		waiting[k] = true
	}
	w.waiting = waiting
	s.edgeSteerWrite(now, raised, cleared)
	if w.notRaised > 0 && (w.notRaisedAt.IsZero() || now.Sub(w.notRaisedAt) >= edgeSteerNotRaisedEvery) {
		s.log.Warn("edge steering advice not raised: the witness found no room for it (it holds at most max advice, set by edge.nodes, and raises more only as older advice clears); claims that change this fast may come from an agent token in the wrong hands (at most one line a minute; not_raised counts the advice that found no room since the previous line, held the advice held now)",
			"not_raised", w.notRaised, "held", len(w.raised), "max", limit)
		w.notRaised, w.notRaisedAt = 0, now
	}
}

// edgeSteerWrite logs and records the advice raised and cleared at now: one
// line and one event per group of addresses that share a verdict, a reason
// and their nodes — one shared cause, one line.
func (s *Server) edgeSteerWrite(now time.Time, raised, cleared []EdgeSteerAdvice) {
	hw := s.edgeHist.writer()
	for _, g := range steerAdviceGroups(raised) {
		a, addrs := g[0], steerAdviceAddrs(g)
		s.log.Warn("edge steering advice: most nodes steering an address ask their speakers to take it out for one reason; look for a cause they share (advice only: Kapkan changes nothing)",
			"addresses", strings.Join(addrs, ","), "verdict", a.Verdict, "reason", a.Reason,
			"nodes", strings.Join(a.Nodes, ","), "withdrawn", len(a.Nodes), "carrying", a.Carrying)
		if hw != nil {
			hw.WriteEdgeEvent(historyEvent(now, "", "", EventSteerAdvice, fmt.Sprintf("raised: %s verdict=%s reason=%s nodes=%d/%d %s%s",
				steerAddrsHead(addrs), a.Verdict, a.Reason, len(a.Nodes), a.Carrying, strings.Join(a.Nodes, ","), steerAddrsTail(addrs))))
		}
	}
	for _, g := range steerAdviceGroups(cleared) {
		a, addrs := g[0], steerAdviceAddrs(g)
		s.log.Info("edge steering advice cleared", "addresses", strings.Join(addrs, ","), "verdict", a.Verdict, "reason", a.Reason)
		if hw != nil {
			hw.WriteEdgeEvent(historyEvent(now, "", "", EventSteerAdvice, fmt.Sprintf("cleared: %s verdict=%s reason=%s%s",
				steerAddrsHead(addrs), a.Verdict, a.Reason, steerAddrsTail(addrs))))
		}
	}
}

// steerAdviceGroups splits advice into groups that share a verdict, a reason,
// their nodes and their count, in address order.
func steerAdviceGroups(list []EdgeSteerAdvice) [][]EdgeSteerAdvice {
	type group struct {
		verdict, reason, nodes string
		carrying               int
	}
	sortSteerAdvice(list)
	var out [][]EdgeSteerAdvice
	at := make(map[group]int)
	for _, a := range list {
		k := group{a.Verdict, a.Reason, strings.Join(a.Nodes, ","), a.Carrying}
		i, ok := at[k]
		if !ok {
			i = len(out)
			at[k] = i
			out = append(out, nil)
		}
		out[i] = append(out[i], a)
	}
	return out
}

// steerAdviceAddrs is a group's addresses.
func steerAdviceAddrs(g []EdgeSteerAdvice) []string {
	out := make([]string, len(g))
	for i, a := range g {
		out[i] = a.Address
	}
	return out
}

// steerAddrsHead and steerAddrsTail frame an event detail's addresses: one is
// named up front; several are counted up front and listed last, so the
// 200-byte clip shortens the list and never the count.
func steerAddrsHead(addrs []string) string {
	if len(addrs) == 1 {
		return "address=" + addrs[0]
	}
	return fmt.Sprintf("addresses=%d", len(addrs))
}

func steerAddrsTail(addrs []string) string {
	if len(addrs) == 1 {
		return ""
	}
	return ": " + strings.Join(addrs, ",")
}

// advice is the advice in force, sorted, each node list a copy.
func (w *edgeSteerWitness) advice() []EdgeSteerAdvice {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.raised) == 0 {
		return nil
	}
	out := make([]EdgeSteerAdvice, 0, len(w.raised))
	for _, r := range w.raised {
		a := r.advice
		a.Nodes = slices.Clone(a.Nodes)
		out = append(out, a)
	}
	sortSteerAdvice(out)
	return out
}

// sortSteerAdvice orders advice by address, verdict, reason.
func sortSteerAdvice(list []EdgeSteerAdvice) {
	sort.Slice(list, func(i, j int) bool {
		a, b := list[i], list[j]
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		if a.Verdict != b.Verdict {
			return a.Verdict < b.Verdict
		}
		return a.Reason < b.Reason
	})
}
