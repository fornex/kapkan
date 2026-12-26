package api

// The steering witness's wire (edge-spec §8, E7.4): what an edge node's
// self-report says about its steering — what it asks its own BGP speaker to
// do with each steered address — and the inventory's reading of it. The brain
// only witnesses: nothing that reads these types bans, routes, audits or
// changes the zone document (edge_steer.go; edge_steer_gate_test.go pins it).
// The node fills EdgeReportSteering (internal/edge/node, report_steering.go);
// the console reads EdgeSteerStatus and EdgeSteerAdvice.

import "time"

// The verdicts a steering claim names: the node's steer.State, by name. Only
// withdraw and drain take an address out; unknown holds.
const (
	EdgeSteerAnnounce = "announce"
	EdgeSteerWithdraw = "withdraw"
	EdgeSteerDrain    = "drain"
	EdgeSteerUnknown  = "unknown"
	// EdgeSteerNodeTarget is the address a claim gives the node's own verdict:
	// its one target when steering.vips is empty (steer.NodeKey).
	EdgeSteerNodeTarget = "node"
)

// EdgeSteerReasons are the reasons a running node's verdict can carry. The
// console labels exactly these and shows any other as sent.
var EdgeSteerReasons = []string{"ok", "refused", "not_tls", "unbound", "drained", "new_node", "starting", "stale"}

// The edge event kinds of the steering witness (edge_history.go has the rest).
const (
	// EventSteerChanged: a steered address's verdict changed between two
	// reports of one node.
	EventSteerChanged = "steer_changed"
	// EventSteerAdvice: common-cause advice raised or cleared; the detail
	// starts "raised: " or "cleared: ".
	EventSteerAdvice = "steer_advice"
)

// EdgeReportSteering is a node's steering claim: a named subset of its
// /healthz steering object, never a zone name or a prefix. A node with
// steering off sends {"enabled":false}; a node older than E7.4 sends nothing.
// Bounded — at most 64 addresses, a 256-byte drain reason, a 64-byte consumer
// name — so the node never cuts it to fit the body limit; the brain reads the
// first 64 addresses and no more.
type EdgeReportSteering struct {
	Enabled bool `json:"enabled"`
	// At is when the node built this block, on its own clock: the instant the
	// read times are aged against, so the unread reading never mixes clocks.
	At time.Time `json:"at,omitzero"`
	// StartedAt is when the node's steering started, on its own clock: an
	// address its speaker has not read since is aged from it.
	StartedAt time.Time `json:"started_at,omitzero"`
	// Drained is the node-wide drain in force: the operator's node drain, or
	// new_node while the node's first entry is pending.
	Drained *EdgeReportSteerDrain `json:"drained,omitempty"`
	// VIPs are the steered targets, in edge.yaml's order.
	VIPs []EdgeReportSteerVIP `json:"vips,omitempty"`
	// ConsumedAt and Consumer are the newest read of any target by the node's
	// speaker — the reader named as edge.yaml's steering.consumer says — and
	// never a read under any other name.
	ConsumedAt time.Time                `json:"consumed_at,omitzero"`
	Consumer   *EdgeReportSteerConsumer `json:"consumer,omitempty"`
}

// EdgeReportSteerDrain is a node-wide drain: the drain file's reason ("" for
// a bare touch, "new_node" for the first entry) and since when.
type EdgeReportSteerDrain struct {
	Reason string    `json:"reason,omitempty"`
	Since  time.Time `json:"since,omitzero"`
}

// EdgeReportSteerVIP is one target's verdict as GET /steer served it when the
// node built the report.
type EdgeReportSteerVIP struct {
	// Address is the VIP's canonical text, or EdgeSteerNodeTarget.
	Address string `json:"address"`
	// Verdict is announce, withdraw, drain or unknown; Reason says why.
	Verdict string `json:"verdict"`
	Reason  string `json:"reason,omitempty"`
	// Since is when the target entered Verdict; RejoinAt is when a running
	// hold-down lets it back in.
	Since    time.Time `json:"since,omitzero"`
	RejoinAt time.Time `json:"rejoin_at,omitzero"`
	// Flaps counts the withdrawals from announce not yet forgiven: the
	// hold-down's level.
	Flaps int `json:"flaps,omitempty"`
	// ConsumedAt is the speaker's newest read of this target.
	ConsumedAt time.Time `json:"consumed_at,omitzero"`
}

// EdgeReportSteerConsumer names the speaker's newest read and its mode: a dry
// consumer logs what it would do and changes nothing.
type EdgeReportSteerConsumer struct {
	Name string `json:"name"`
	Dry  bool   `json:"dry"`
}

// EdgeSteerStatus is the inventory's reading of a node's claim
// (nodes[].steering in GET /api/v1/edge/nodes). Its instants are on the
// brain's clock: the node's own, moved by the node's offset when it built the
// claim, so they age against one clock with reported_at and last_seen.
type EdgeSteerStatus struct {
	Enabled bool `json:"enabled"`
	// Stale is set when the claim no longer stands: the brain received it
	// longer ago than three of the report intervals the report states
	// (report_interval_seconds, counted up to an hour), or than a minute when
	// that is longer — the node's first report on this brain included. A
	// report that states no interval goes by the gap since the node's
	// previous report on this brain instead: three of it, or a minute when
	// that is longer, and two minutes for the node's first report here. The
	// advice does not count a stale claim.
	Stale bool `json:"stale,omitempty"`
	// Requested is what the node asks its own speaker to do with each address
	// — never what any router carries: Kapkan reads no routing table.
	Requested []EdgeSteerRequest `json:"requested,omitempty"`
	// Unread names the addresses the node's speaker had not read for more
	// than steer_unread_after_seconds when the node built its report, counted
	// from its last read of the address, or from the start of the node's
	// steering (started_at) when it had not read it since. A claim that lacks
	// at or started_at, or whose started_at is after its at, names a
	// never-read address at once.
	Unread []string `json:"unread,omitempty"`
	// Ignored counts the claim's addresses past the 64 a node may steer,
	// which the brain does not read.
	Ignored int `json:"ignored,omitempty"`
	// Consumer and ConsumedAt are the speaker's newest read, both or neither.
	Consumer   *EdgeReportSteerConsumer `json:"consumer,omitempty"`
	ConsumedAt time.Time                `json:"consumed_at,omitzero"`
}

// EdgeSteerRequest is one address of EdgeSteerStatus.Requested, as claimed,
// its instants on the brain's clock.
type EdgeSteerRequest struct {
	Address    string    `json:"address"`
	Verdict    string    `json:"verdict"`
	Reason     string    `json:"reason,omitempty"`
	Since      time.Time `json:"since,omitzero"`
	ConsumedAt time.Time `json:"consumed_at,omitzero"`
}

// EdgeSteerAdvice is common-cause advice in force (steer_advice in GET
// /api/v1/edge/nodes): at least two, and at least half, of the alive nodes
// whose current claims steer one address ask their speakers to take it out
// for one reason. Raised once, cleared once it has gone unsupported for a
// minute. Advice only: Kapkan changes nothing because of it.
type EdgeSteerAdvice struct {
	// Address is canonical; EdgeSteerNodeTarget for the nodes' own verdicts.
	Address string `json:"address"`
	// Verdict is withdraw or drain; Reason is the one the nodes share.
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
	// Nodes are the nodes that ask it, sorted; Carrying counts the alive
	// nodes whose current claim steers the address. Both as last judged.
	Nodes    []string `json:"nodes"`
	Carrying int      `json:"carrying"`
	// Since is when this brain raised it, on the brain's clock.
	Since time.Time `json:"since"`
}
