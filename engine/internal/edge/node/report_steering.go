package node

// The self-report's steering block (E7.4): this node's testimony as the
// brain's inventory shows it — what it asks its own speaker to do with each
// steered address, when that speaker last read it, and since when the node
// steers, which the brain ages a never-read address from. A named subset of
// SteeringStatus, field by field: nothing is copied by embedding or by
// reflection, so a field added to the status object reaches the brain only
// by a line here (TestSteerReportFieldMap pins the split). The reads counted
// are the speaker's alone — the one reader steering.consumer names — never
// any reader's: a monitor polling /steer must not pass for a live consumer.

import (
	"time"

	"github.com/kapkan-io/kapkan/internal/api"
)

// The reader names Kapkan's own consumers send (GET /steer?consumer=).
const (
	// SteerConsumerBird is the shipped bird2 consumer's, and the speaker's
	// name while steering.consumer is unset.
	SteerConsumerBird = "kapkan-steer-bird"
	// SteerConsumerCLI is `kapkan edge -steer`'s, unless -consumer names
	// another. A speaker driven through -steer names it — or the name it
	// passes with -consumer — in steering.consumer.
	SteerConsumerCLI = "kapkan-edge-steer"
)

// SteerSpeaker is the speaker's reader name: steering.consumer when set,
// else the shipped consumer's. The report counts that name's reads alone,
// and `kapkan edge -s drain|undrain -wait` waits for its read unless
// -consumer names another: one rule, so the two never disagree on whose read
// is the speaker's.
func SteerSpeaker(consumer string) string {
	if consumer != "" {
		return consumer
	}
	return SteerConsumerBird
}

// steerReportOf is the report's steering block from the status object st,
// counting speaker's reads alone, built at now on this node's clock. Off, it
// is {"enabled":false} and nothing else.
func steerReportOf(st SteeringStatus, speaker string, now time.Time) *api.EdgeReportSteering {
	if !st.Enabled {
		return &api.EdgeReportSteering{}
	}
	out := &api.EdgeReportSteering{Enabled: true, At: now.UTC(), StartedAt: st.StartedAt.UTC()}
	if d := st.Drained; d != nil {
		out.Drained = &api.EdgeReportSteerDrain{Reason: d.Reason, Since: d.Since}
	}
	var newest *SteerReader
	for _, t := range st.Targets {
		v := api.EdgeReportSteerVIP{
			Address: t.Target, Verdict: t.Verdict.String(), Reason: string(t.Reason),
			Since: t.Since, RejoinAt: t.RejoinAt, Flaps: t.HoldDown.Level,
		}
		for i := range t.Readers {
			r := &t.Readers[i]
			if r.Consumer != speaker {
				continue
			}
			if r.At.After(v.ConsumedAt) {
				v.ConsumedAt = r.At
			}
			if newest == nil || r.At.After(newest.At) {
				newest = r
			}
		}
		out.VIPs = append(out.VIPs, v)
	}
	if newest != nil {
		out.ConsumedAt = newest.At
		out.Consumer = &api.EdgeReportSteerConsumer{Name: newest.Consumer, Dry: newest.Dry}
	}
	return out
}
