package engine

import (
	"net/netip"
	"sort"
	"strconv"

	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/flow"
	"github.com/kapkan-io/kapkan/internal/geoip"
)

// topK is how many entries each aggregate in an attack sample keeps.
const topK = 5

// topAttribution is how many entries the "where from" aggregates keep: source
// ASNs, source countries and entry interfaces. They are longer than topK
// because a distributed attack has no dominant five, and the list is read to
// decide whom to contact or what to filter upstream.
const topAttribution = 50

// sampleEntry is one slot of a shard's recent-flows ring.
type sampleEntry struct {
	f flow.Flow
	// rate is the sampling rate the detector counted f with: an interface
	// sampled in both directions counts at half of f.SamplingRate (see
	// config.InboundRate), and the sample's shares must agree with it.
	rate  uint64
	epoch int64
	dir   int8
}

// SampleFlow is one captured flow record in an attack sample. Bytes and
// Packets are raw (pre-sampling-correction), as exported by the router;
// SamplingRate is attached so consumers can correct them.
type SampleFlow struct {
	Src          string `json:"src"`
	Dst          string `json:"dst"`
	SrcPort      uint16 `json:"src_port"`
	DstPort      uint16 `json:"dst_port"`
	Proto        string `json:"proto"`
	TCPFlags     uint8  `json:"tcp_flags,omitempty"`
	Fragment     bool   `json:"fragment,omitempty"`
	Bytes        uint64 `json:"bytes"`
	Packets      uint64 `json:"packets"`
	SamplingRate uint64 `json:"sampling_rate"`
	// SrcASN/SrcOrg/SrcCountry attribute the source address when a GeoIP
	// database is configured; omitted (zero) when geo is off or the source
	// could not be placed.
	SrcASN     uint32 `json:"src_asn,omitempty"`
	SrcOrg     string `json:"src_org,omitempty"`
	SrcCountry string `json:"src_country,omitempty"`
}

// Counter is one aggregated key of an attack sample. Packets and Bytes are
// sampling-corrected totals over the flows seen in the buffer window.
type Counter struct {
	Key     string `json:"key"`
	Packets uint64 `json:"packets"`
	Bytes   uint64 `json:"bytes"`
}

// InterfaceCounter is the part of an attack that crossed one interface of one
// flow exporter: the input interface for an incoming attack, the output
// interface for an outgoing one. The names come from the exporters block of the
// config as it was at detection, "" when it has none. IfIndex 0 means the
// exporter did not report the interface.
type InterfaceCounter struct {
	Exporter     string `json:"exporter"`
	ExporterName string `json:"exporter_name,omitempty"`
	IfIndex      uint32 `json:"if_index"`
	Interface    string `json:"interface,omitempty"`
	Packets      uint64 `json:"packets"`
	Bytes        uint64 `json:"bytes"`
}

// AttackSample summarizes the buffered flows behind a detection at the
// moment the threshold tripped: dominant sources, ports and protocols, plus
// up to flows_per_attack raw records. Host samples list raw flows newest
// first; group samples interleave per-member captures, so order carries no
// recency meaning there. For outgoing attacks the "sources" are the victims
// the host is attacking.
type AttackSample struct {
	Flows       []SampleFlow `json:"flows,omitempty"`
	TopSources  []Counter    `json:"top_sources,omitempty"`
	TopSrcPorts []Counter    `json:"top_src_ports,omitempty"`
	TopDstPorts []Counter    `json:"top_dst_ports,omitempty"`
	Protocols   []Counter    `json:"protocols,omitempty"`
	// TopASNs ranks the dominant source autonomous systems ("from which AS")
	// by sampling-corrected packets. Populated only when a GeoIP/ASN database
	// is configured; keys are "AS<num> <org>" (or "unknown" for sources the
	// database could not place), so shares over all sources stay honest.
	TopASNs []Counter `json:"top_asns,omitempty"`
	// TopCountries ranks the source countries the same way, by ISO 3166-1
	// alpha-2 code (or "unknown"). Populated only when a country database is
	// configured.
	TopCountries []Counter `json:"top_countries,omitempty"`
	// TopInterfaces ranks the router interfaces the attack came through. A
	// packet sampled at two routers is counted at both, unless
	// sampling.boundary removes the second.
	TopInterfaces []InterfaceCounter `json:"top_interfaces,omitempty"`
	// TotalPackets is the untruncated sampling-corrected packet total of
	// every matched flow — the denominator for shares, since the top-K
	// lists above drop lighter keys.
	TotalPackets uint64 `json:"total_packets"`
}

// Brief returns a copy whose attribution lists are cut to the topK of the other
// aggregates, for messages: an alert names the main sources, the full lists are
// in the API. The receiver is not modified; nil stays nil.
func (s *AttackSample) Brief() *AttackSample {
	if s == nil {
		return nil
	}
	b := *s
	b.TopASNs = b.TopASNs[:min(topK, len(b.TopASNs))]
	b.TopCountries = b.TopCountries[:min(topK, len(b.TopCountries))]
	b.TopInterfaces = b.TopInterfaces[:min(topK, len(b.TopInterfaces))]
	return &b
}

// protoName renders an IP protocol number for samples.
func protoName(p uint8) string {
	switch p {
	case 1:
		return "icmp"
	case 6:
		return "tcp"
	case 17:
		return "udp"
	case 58:
		return "icmpv6"
	default:
		return strconv.Itoa(int(p))
	}
}

// sampleAggregator accumulates matching flows into an AttackSample. When geo
// is non-nil it enriches captured raw flows with source ASN/country, and
// aggregates per source ASN and per country when that database is loaded;
// memo caches lookups so a flood from one address (or /24) hits the database
// once.
type sampleAggregator struct {
	maxFlows     int
	flows        []SampleFlow
	sources      map[string]*Counter
	srcPorts     map[string]*Counter
	dstPorts     map[string]*Counter
	protocols    map[string]*Counter
	asns         map[string]*Counter // nil without an ASN database
	countries    map[string]*Counter // nil without a country database
	interfaces   map[ifaceKey]*InterfaceCounter
	totalPackets uint64

	names *config.Config // names the exporters and their interfaces
	geo   geoip.Resolver
	memo  map[netip.Addr]geoip.Info
}

// ifaceKey identifies one interface of one exporter.
type ifaceKey struct {
	exporter netip.Addr
	ifIndex  uint32
}

func newSampleAggregator(maxFlows int, geo geoip.Resolver, names *config.Config) *sampleAggregator {
	a := &sampleAggregator{
		names:      names,
		interfaces: make(map[ifaceKey]*InterfaceCounter),
		maxFlows:   maxFlows,
		sources:    make(map[string]*Counter),
		srcPorts:   make(map[string]*Counter),
		dstPorts:   make(map[string]*Counter),
		protocols:  make(map[string]*Counter),
		geo:        geo,
	}
	if geo != nil {
		a.memo = make(map[netip.Addr]geoip.Info)
		// Only build a breakdown its database can fill; it would otherwise
		// bucket every source under "unknown".
		if geo.HasASN() {
			a.asns = make(map[string]*Counter)
		}
		if geo.HasCountry() {
			a.countries = make(map[string]*Counter)
		}
	}
	return a
}

func bump(m map[string]*Counter, key string, packets, bytes uint64) {
	c := m[key]
	if c == nil {
		c = &Counter{Key: key}
		m[key] = c
	}
	c.Packets += packets
	c.Bytes += bytes
}

// lookup resolves addr through the configured database, memoizing the result
// for the lifetime of this aggregation. Callers must only call it when geo is
// set. The boolean (whether the address was placed) is recoverable from the
// returned Info — a zero Info means unplaced.
func (a *sampleAggregator) lookup(addr netip.Addr) geoip.Info {
	if info, ok := a.memo[addr]; ok {
		return info
	}
	info, _ := a.geo.Lookup(addr)
	a.memo[addr] = info
	return info
}

// countryKey is asnKey for the country list.
func countryKey(info geoip.Info) string {
	if info.Country == "" {
		return "unknown"
	}
	return info.Country
}

// sflowNoInterface is the first value of a compact sFlow v5 interface field that
// is not an ifIndex: 0x3FFFFFFF stands for the device itself, and the two top
// bits mark a discarded packet or one sent out of several interfaces.
const sflowNoInterface = 0x3FFFFFFF

// bumpInterface credits the interface the flow crossed at the network's edge.
func (a *sampleAggregator) bumpInterface(f *flow.Flow, dir int8, packets, bytes uint64) {
	if !f.Exporter.IsValid() {
		return
	}
	k := ifaceKey{exporter: f.Exporter.Unmap(), ifIndex: f.InIf}
	if dir == dirOut {
		k.ifIndex = f.OutIf
	}
	if f.Wire == flow.ProtoSFlow5 && k.ifIndex >= sflowNoInterface {
		k.ifIndex = 0
	}
	c := a.interfaces[k]
	if c == nil {
		c = &InterfaceCounter{Exporter: k.exporter.String(), IfIndex: k.ifIndex}
		c.ExporterName, c.Interface = a.names.InterfaceName(k.exporter, k.ifIndex)
		a.interfaces[k] = c
	}
	c.Packets += packets
	c.Bytes += bytes
}

// asnKey renders one ASN bucket label for the top-ASN list. Sources the
// database could not place fall into a single "unknown" bucket so percentage
// shares cover all traffic, not just the resolvable part.
func asnKey(info geoip.Info) string {
	if info.ASN == 0 {
		return "unknown"
	}
	k := "AS" + strconv.FormatUint(uint64(info.ASN), 10)
	if info.Org != "" {
		k += " " + info.Org
	}
	return k
}

// add accumulates one matching flow into the aggregates and, when capture
// is set and the cap allows, into the raw flow list. dir tells which
// endpoint is the remote side: for incoming attacks the remote is the
// source, for outgoing attacks it is the destination.
func (a *sampleAggregator) add(se *sampleEntry, capture bool) {
	f, dir := &se.f, se.dir
	packets := f.Packets * se.rate
	bytes := f.Bytes * se.rate

	a.totalPackets += packets
	remote := f.SrcAddr
	if dir == dirOut {
		remote = f.DstAddr
	}
	bump(a.sources, remote.String(), packets, bytes)
	bump(a.srcPorts, strconv.Itoa(int(f.SrcPort)), packets, bytes)
	bump(a.dstPorts, strconv.Itoa(int(f.DstPort)), packets, bytes)
	bump(a.protocols, protoName(f.IPProto), packets, bytes)
	// Attribute the attribution endpoint (the same "source" as TopSources:
	// the remote attacker for incoming, the victim for outgoing) to its ASN
	// and country.
	if a.asns != nil {
		bump(a.asns, asnKey(a.lookup(remote)), packets, bytes)
	}
	if a.countries != nil {
		bump(a.countries, countryKey(a.lookup(remote)), packets, bytes)
	}
	a.bumpInterface(f, dir, packets, bytes)

	if capture && len(a.flows) < a.maxFlows {
		sf := SampleFlow{
			Src:          f.SrcAddr.String(),
			Dst:          f.DstAddr.String(),
			SrcPort:      f.SrcPort,
			DstPort:      f.DstPort,
			Proto:        protoName(f.IPProto),
			TCPFlags:     f.TCPFlags,
			Fragment:     f.Fragment,
			Bytes:        f.Bytes,
			Packets:      f.Packets,
			SamplingRate: f.SamplingRate,
		}
		// Enrich the literal source address of the captured flow (the "src"
		// column in the raw-flow view), independent of direction.
		if a.geo != nil {
			info := a.lookup(f.SrcAddr)
			sf.SrcASN = info.ASN
			sf.SrcOrg = info.Org
			sf.SrcCountry = info.Country
		}
		a.flows = append(a.flows, sf)
	}
}

// top returns the k heaviest counters by packets, descending; nil for a nil map
// (an aggregate this deployment has no database for).
func top(m map[string]*Counter, k int) []Counter {
	if m == nil {
		return nil
	}
	out := make([]Counter, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		return out[i].Key < out[j].Key // deterministic order for ties
	})
	if len(out) > k {
		out = out[:k]
	}
	return out
}

// topInterfaces is top for the interface counters.
func topInterfaces(m map[ifaceKey]*InterfaceCounter, k int) []InterfaceCounter {
	out := make([]InterfaceCounter, 0, len(m))
	for _, c := range m {
		out = append(out, *c)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Packets != out[j].Packets {
			return out[i].Packets > out[j].Packets
		}
		if out[i].Exporter != out[j].Exporter {
			return out[i].Exporter < out[j].Exporter
		}
		return out[i].IfIndex < out[j].IfIndex
	})
	return out[:min(k, len(out))]
}

// sample finalizes the aggregation. It returns nil when nothing matched.
func (a *sampleAggregator) sample() *AttackSample {
	if len(a.flows) == 0 && len(a.sources) == 0 {
		return nil
	}
	return &AttackSample{
		Flows:         a.flows,
		TopSources:    top(a.sources, topK),
		TopSrcPorts:   top(a.srcPorts, topK),
		TopDstPorts:   top(a.dstPorts, topK),
		Protocols:     top(a.protocols, topK),
		TopASNs:       top(a.asns, topAttribution),
		TopCountries:  top(a.countries, topAttribution),
		TopInterfaces: topInterfaces(a.interfaces, topAttribution),
		TotalPackets:  a.totalPackets,
	}
}

// scanRing walks one shard's ring newest-first, calling visit for every
// entry recorded at or after sinceEpoch. Callers hold the shard's lock.
//
// Entries are written in arrival order, so the backwards walk sees epochs
// in (almost) non-increasing order and can stop early instead of scanning
// the whole ring: at the first never-written slot (epoch 0 — zeros only
// exist past the oldest entry of a not-yet-wrapped ring), or once entries
// are a full second older than the window. The one-second slack covers
// epochs being read before the shard lock is taken in Process, which lets
// neighboring entries disagree by up to a second across a tick boundary.
func scanRing(sh *shard, sinceEpoch int64, visit func(*sampleEntry)) {
	if len(sh.ring) == 0 {
		return
	}
	for i := 0; i < len(sh.ring); i++ {
		idx := sh.pos - 1 - i
		if idx < 0 {
			idx += len(sh.ring)
		}
		e := &sh.ring[idx]
		if e.epoch == 0 || e.epoch < sinceEpoch-1 {
			return
		}
		if e.epoch < sinceEpoch {
			continue
		}
		visit(e)
	}
}

// collectHostSample builds the sample for a (host, direction) attack from
// the host's own shard ring. The caller already holds sh's lock — the ring
// containing the host's flows lives in the same shard as its counters.
func (e *Engine) collectHostSample(sh *shard, target netip.Addr, dir int, sinceEpoch int64) *AttackSample {
	if len(sh.ring) == 0 {
		return nil
	}
	agg := newSampleAggregator(e.sampleFlows, e.geo, e.store.Get())
	d := int8(dir)
	scanRing(sh, sinceEpoch, func(se *sampleEntry) {
		if se.dir != d {
			return
		}
		if dir == dirOut {
			if se.f.SrcAddr != target {
				return
			}
		} else if se.f.DstAddr != target {
			return
		}
		agg.add(se, true)
	})
	return agg.sample()
}

// collectGroupSample builds the sample for a (total group, direction)
// attack by scanning every shard's ring for flows whose monitored endpoint
// belongs to the group. Callers must NOT hold any shard lock.
//
// Group members spread across shards, so the raw-flow cap is allotted
// across shards by groupQuotas (counted in a first pass); otherwise the
// first scanned shard would exhaust the cap and the sample would show a
// single member host. Aggregates always cover every match.
//
// Shard locks are released between the two passes, so record() keeps
// overwriting ring slots in the gap and pass 2 may see a slightly
// different match set than was counted — quotas are best-effort, the
// global cap in add() is the hard bound. This staleness is accepted by
// design; do not "fix" it by holding all shard locks at once.
func (e *Engine) collectGroupSample(cfg *config.Config, gi int, dir int, sinceEpoch int64) *AttackSample {
	d := int8(dir)
	return e.collectByMatch(sinceEpoch, func(se *sampleEntry) bool {
		if se.dir != d {
			return false
		}
		monitored := se.f.DstAddr
		if dir == dirOut {
			monitored = se.f.SrcAddr
		}
		return cfg.GroupIndexFor(monitored) == gi
	})
}

// collectPrefixSample builds the sample for a carpet-bombing (prefix, incoming)
// attack by scanning every shard's ring for flows whose monitored endpoint
// falls inside the aggregation prefix. Callers must NOT hold any shard lock.
func (e *Engine) collectPrefixSample(prefix netip.Prefix, dir int, sinceEpoch int64) *AttackSample {
	d := int8(dir)
	return e.collectByMatch(sinceEpoch, func(se *sampleEntry) bool {
		if se.dir != d {
			return false
		}
		monitored := se.f.DstAddr
		if dir == dirOut {
			monitored = se.f.SrcAddr
		}
		return prefix.Contains(monitored)
	})
}

// collectByMatch runs the two-pass cross-shard sample scan for any match
// predicate (shared by the group- and prefix-scoped collectors). The raw-flow
// cap is allotted across shards by groupQuotas (counted in a first pass);
// otherwise the first scanned shard would exhaust the cap. Shard locks are
// released between passes, so the match set may shift slightly — quotas are
// best-effort and the global cap in add() is the hard bound; this is accepted
// by design (do not hold all shard locks at once). Callers hold no shard lock.
func (e *Engine) collectByMatch(sinceEpoch int64, match func(*sampleEntry) bool) *AttackSample {
	var counts [numShards]int
	total := 0
	for i, sh := range e.shards {
		sh.mu.Lock()
		scanRing(sh, sinceEpoch, func(se *sampleEntry) {
			if match(se) {
				counts[i]++
				total++
			}
		})
		sh.mu.Unlock()
	}
	if total == 0 {
		return nil
	}

	quotas := groupQuotas(counts[:], total, e.sampleFlows)

	agg := newSampleAggregator(e.sampleFlows, e.geo, e.store.Get())
	for i, sh := range e.shards {
		if counts[i] == 0 {
			continue
		}
		taken := 0
		sh.mu.Lock()
		scanRing(sh, sinceEpoch, func(se *sampleEntry) {
			if !match(se) {
				return
			}
			capture := taken < quotas[i]
			if capture {
				taken++
			}
			agg.add(se, capture)
		})
		sh.mu.Unlock()
	}
	return agg.sample()
}

// groupQuotas splits a raw-flow budget across shards proportionally to
// their match counts, deterministically, with sum(quotas) <= budget exactly.
// The budget's worth of heaviest shards are guaranteed one slot each first
// (so minority group members stay visible next to a dominant one), then the
// remainder is distributed by largest fractional share. Ties break toward
// the heavier shard, then the lower index.
func groupQuotas(counts []int, total, budget int) []int {
	type share struct{ idx, count int }
	shards := make([]share, 0, 64)
	for i, c := range counts {
		if c > 0 {
			shards = append(shards, share{i, c})
		}
	}
	sort.Slice(shards, func(a, b int) bool {
		if shards[a].count != shards[b].count {
			return shards[a].count > shards[b].count
		}
		return shards[a].idx < shards[b].idx
	})
	if len(shards) > budget {
		shards = shards[:budget] // can't represent more shards than slots
	}

	quotas := make([]int, len(counts))
	remaining := budget
	for _, s := range shards { // guaranteed representation
		quotas[s.idx] = 1
		remaining--
	}
	for remaining > 0 { // largest-remainder rounds, heaviest first
		granted := 0
		for _, s := range shards {
			if remaining == 0 {
				break
			}
			extra := budget*s.count/total - quotas[s.idx]
			if extra <= 0 {
				continue
			}
			quotas[s.idx]++
			remaining--
			granted++
		}
		if granted == 0 {
			// Proportional shares exhausted (rounding leftovers): hand the
			// rest out one by one, heaviest shard first.
			for _, s := range shards {
				if remaining == 0 {
					break
				}
				if quotas[s.idx] < s.count {
					quotas[s.idx]++
					remaining--
					granted++
				}
			}
			if granted == 0 {
				break // budget exceeds total matches; nothing left to take
			}
		}
	}
	return quotas
}
