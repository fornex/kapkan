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
// steers: nothing here bans, routes, audits or touches the zone document, and
// edge_steer_gate_test.go pins that no write route and no document builder
// reaches what is read here. A claim is a node's word: the brain reads at
// most config.MaxSteeringVIPs of its addresses, and a fault while judging
// one is logged, never fatal.

import (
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
	// never reports, until edgeSteerSettleMax has.
	edgeSteerSettle    = 30 * time.Second
	edgeSteerSettleMax = 2 * time.Minute
	// edgeSteerClaimFresh is the least time a claim stands once the brain has
	// it (steerClaimStands). A claim past its time is stale: the inventory
	// says so, and the advice counts it as it counts a lost node's — not at
	// all.
	edgeSteerClaimFresh = time.Minute
	// edgeSteerClearAfter is how long an advice goes unsupported before it
	// clears: a node flapping around the threshold neither clears it nor
	// raises it again.
	edgeSteerClearAfter = time.Minute
	// edgeSteerReasonMax bounds a claim's reason where the advice keys, logs
	// and shows it.
	edgeSteerReasonMax = 64
)

// edgeSteerWitness is the advice's state. Its lock is taken before the
// presence's, the reports' and the history's own, never after.
type edgeSteerWitness struct {
	mu sync.Mutex
	// started is the first evaluation and settled whether the settle is over;
	// last is the latest instant judged — an evaluation that took the lock
	// late judges that instant, never an earlier one.
	started, last time.Time
	settled       bool
	// raised is the advice in force.
	raised map[edgeSteerKey]edgeSteerRaised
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

// steerClaimStands reports whether a claim the brain received at at still
// stands at now: for edgeSteerClaimFresh, or for three of its node's report
// gaps (gap: between its last two reports on this brain) when the node
// reports less often. A node's first report here has no gap yet and stands
// edgeSteerSettleMax.
func steerClaimStands(at time.Time, gap time.Duration, now time.Time) bool {
	bound := max(edgeSteerClaimFresh, 3*gap)
	if gap <= 0 {
		bound = edgeSteerSettleMax
	}
	return now.Sub(at) <= bound
}

// edgeSteerStatusOf is the inventory's reading of a claim the brain received
// at at, gap after the one before, read at now: nil without a claim. Unread
// ages each read against the claim's own at, both on the node's clock, so a
// node whose clock is off is judged as fairly as any; the reading's instants
// are moved onto the brain's clock by the node's offset at at (zero when the
// claim has no at to measure it by).
func edgeSteerStatusOf(rs *EdgeReportSteering, at time.Time, gap time.Duration, now time.Time) *EdgeSteerStatus {
	if rs == nil {
		return nil
	}
	st := &EdgeSteerStatus{Enabled: rs.Enabled}
	if !rs.Enabled {
		return st
	}
	st.Stale = !steerClaimStands(at, gap, now)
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
		if v.ConsumedAt.IsZero() || rs.At.Sub(v.ConsumedAt) > edgeSteerUnreadAfter {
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
// ceil(n/2)). One node is never a common cause.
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

// edgeSteerSettled reports whether the settle is over waited after the
// witness's first evaluation.
func (s *Server) edgeSteerSettled(cfg *config.Config, waited time.Duration) bool {
	if waited >= edgeSteerSettleMax {
		return true
	}
	if waited < edgeSteerSettle {
		return false
	}
	if cfg.Edge != nil {
		for i := range cfg.Edge.Nodes {
			if _, ok := s.edgeReports.entry(cfg.Edge.Nodes[i].Name); !ok {
				return false
			}
		}
	}
	return true
}

// edgeSteerEvaluate judges the advice at now over every configured node that
// is alive (a poll parked, or seen within stale_after) and whose last report
// carries steering on in a claim that still stands. It logs and records each
// advice raised or cleared once, before it lets go of the witness's lock, so
// no two evaluations write their lines out of order. A fault in it is logged
// once and never reaches the caller: the presence ticker evaluates claims
// the nodes wrote.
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
		if !s.edgeSteerSettled(cfg, now.Sub(w.started)) {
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
			if !ok || e.report.Steering == nil || !e.report.Steering.Enabled || !steerClaimStands(e.at, e.gap, now) {
				continue
			}
			claims = append(claims, edgeSteerClaim{node: name, steering: e.report.Steering})
		}
	}
	cur := steerAdviceOf(claims)
	if w.raised == nil {
		w.raised = make(map[edgeSteerKey]edgeSteerRaised)
	}
	var raised, cleared []EdgeSteerAdvice
	for k, a := range cur {
		if r, ok := w.raised[k]; ok {
			a.Since = r.advice.Since
		} else {
			a.Since = now.UTC()
			raised = append(raised, a)
		}
		w.raised[k] = edgeSteerRaised{advice: a}
	}
	for k, r := range w.raised {
		if _, ok := cur[k]; ok {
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
	s.edgeSteerWrite(now, raised, cleared)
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
