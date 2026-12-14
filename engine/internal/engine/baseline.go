package engine

import (
	"math"

	"github.com/kapkan-io/kapkan/internal/config"
)

// baselineState is the continuously learned normal traffic level of one
// (host or total group, direction). It is only touched on the evaluation
// tick, under the same protection as the owning state.
type baselineState struct {
	pps, mbps, fps float64
	// firstSeen is the Unix second of the first learning sample, set once
	// seen is; baseline gating activates only warmup_seconds after it.
	// Until valid, a pause clears seen, so the sample after it sets
	// firstSeen afresh (see learn and pause).
	firstSeen int64
	seen      bool
	// valid reports that pps/mbps/fps hold a learned level. It trails
	// firstSeen by one window (see learn).
	valid bool
}

// learn folds one per-second measurement, the average over the trailing
// windowSec seconds, into the EWMA. Two poisoning bounds apply: callers must
// not invoke learn while the subject is under attack, and each input is
// clamped to baseline*factor so a slow attacker ramp can raise the baseline
// at most geometrically with the half-life period — never instantly.
//
// The EWMA starts from the first sample whose window shares no second with
// the first sample's. That one normally holds the subject's first traffic,
// with seconds from before it that read as empty, and the second the traffic
// arrived in may be observed only in part (a restart, traffic starting
// mid-second): the first samples climb to the real level over one window, a
// fifth of it, two fifths, ... with 5 seconds. Started from the first of
// them, the baseline would stay near it through warm-up — far shorter than
// the half-life, and the clamp above holds each sample to factor times the
// baseline — and a subject steady since it was first seen would cross
// baseline*factor the moment warm-up ended: every steady host, after every
// restart. Warm-up still counts from the first sample.
//
// Callers skip seconds without traffic and seconds under attack, and report
// them with pause. A pause before the level is learned starts the wait, and
// warm-up, again from the next sample: that sample's window climbs into the
// traffic just the same (a direction that carried one flow, went quiet and
// then turned steady; a host whose first seconds were an attack), and a
// warm-up counted from the first, long-gone sample would let a level learned
// from it gate detection at once. A missing second is not a pause: the
// evaluation ticker can skip one (a late or dropped tick) while traffic
// flows on, and the wait must not restart for that.
func (b *baselineState) learn(r Rates, bc *config.BaselineSettings, nowSec, windowSec int64) {
	if !b.valid {
		if !b.seen {
			b.firstSeen, b.seen = nowSec, true
		}
		if nowSec-b.firstSeen < windowSec {
			return
		}
		b.pps, b.mbps, b.fps = r.PPS, r.Mbps, r.FlowsPerSec
		b.valid = true
		return
	}
	up := func(cur, sample float64) float64 {
		if cap := cur * bc.Factor; cap > 0 && sample > cap {
			sample = cap
		}
		return cur + bc.Alpha*(sample-cur)
	}
	b.pps = up(b.pps, r.PPS)
	b.mbps = up(b.mbps, r.Mbps)
	b.fps = up(b.fps, r.FlowsPerSec)
}

// pause records a second the caller did not learn from because the subject
// carried no traffic or was under attack. Before the level is learned it
// restarts the wait for a full window, and warm-up, at the next sample; a
// learned level is kept as it is.
func (b *baselineState) pause() {
	if !b.valid {
		b.seen = false
	}
}

// warmedUp reports whether the baseline has observed enough history to
// gate detection.
func (b *baselineState) warmedUp(bc *config.BaselineSettings, nowSec int64) bool {
	return b.valid && nowSec-b.firstSeen >= int64(bc.WarmupSeconds)
}

// rates exposes the learned normal for the API (base trio only).
func (b *baselineState) rates() *Rates {
	if !b.valid {
		return nil
	}
	return &Rates{PPS: b.pps, Mbps: b.mbps, FlowsPerSec: b.fps}
}

// effectiveThresholds tightens the base trio of th to the learned
// baseline*factor, bounded below by the configured floor and above by the
// static thresholds (the ceiling: a poisoned or fast-grown baseline can
// never raise the bar past the operator's static limit). Per-protocol
// thresholds are returned untouched. Before warm-up the static thresholds
// apply unchanged.
func effectiveThresholds(th config.Thresholds, b *baselineState, bc *config.BaselineSettings, nowSec int64) config.Thresholds {
	if bc == nil || !b.warmedUp(bc, nowSec) {
		return th
	}
	adj := func(static uint64, base float64, floor uint64) uint64 {
		// Clamp in float space before the uint64 conversion: a non-finite
		// or overflowing base*factor would otherwise convert
		// implementation-dependently (0 on arm64, 1<<63 on amd64).
		prod := base * bc.Factor
		switch {
		case math.IsNaN(prod) || prod >= float64(static):
			// Broken factor or above the ceiling: the static limit wins —
			// never collapse a misconfiguration to the hair-trigger floor.
			return static
		case prod < float64(floor):
			return floorClampedToStatic(floor, static)
		default:
			return uint64(prod)
		}
	}
	th.PPS = adj(th.PPS, b.pps, bc.Floor.PPS)
	th.Mbps = adj(th.Mbps, b.mbps, bc.Floor.Mbps)
	th.FlowsPerSec = adj(th.FlowsPerSec, b.fps, bc.Floor.FlowsPerSec)
	return th
}

// floorClampedToStatic returns the floor but never above the static
// ceiling, preserving "static always wins" even if an operator misconfigures
// the floor above a static threshold.
func floorClampedToStatic(floor, static uint64) uint64 {
	if floor > static {
		return static
	}
	return floor
}
