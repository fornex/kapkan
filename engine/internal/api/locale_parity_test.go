package api

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"testing"
)

// Locale parity gate for the operator console.
//
// console/locales/{en,de,ru,fr,es}.js are hand-maintained with no sync tooling,
// and i18n.js resolves any key a catalog is missing against the English one
// (see t(), label(), labelShort(), plural()). A forgotten key therefore renders
// perfectly — in English — so the bug ships invisibly and nothing in the build
// notices. This file is the only guard: it compares the key sets of every
// catalog against en.js and fails with the exact missing/extra keys.
//
// It reads the CANONICAL console/ source, never the generated copy that the
// engine embeds from internal/api/static/ (gitignored, refreshed by `make
// console-sync`) — a stale copy would let the gate pass on the wrong bytes.
//
// Because those inputs live outside the module, `go test` can serve a cached
// PASS after a locale file changes. `make -C engine test` passes -count=1, so
// the gate is honest there and in CI; add -count=1 when running it by hand.

const (
	localesDir = "../../../console/locales"
	i18nPath   = "../../../console/i18n.js"

	// baseLocale is the catalog i18n.js falls back to, i.e. the one that
	// defines the complete key set every other locale has to match.
	baseLocale = "en"
)

// parityDepth caps how many levels of a top-level catalog object take part in
// the comparison. 0 walks all the way down to the leaves; the only exception is
// plurals, whose form names are language grammar rather than translator choice
// (ru carries one/few/many, en/de/fr/es only one/other). Its *keys* still have
// to match — TestLocaleParityPluralForms checks the forms instead.
var parityDepth = map[string]int{"plurals": 1}

// cldrForms are the plural categories Intl.PluralRules can select.
var cldrForms = map[string]bool{
	"zero": true, "one": true, "two": true, "few": true, "many": true, "other": true,
}

// ---------------------------------------------------------------------------
// tests
// ---------------------------------------------------------------------------

// TestLocaleParityKeySets is the gate. Every catalog must expose the same
// top-level objects as en.js, and within each one the same key paths.
func TestLocaleParityKeySets(t *testing.T) {
	cats := loadCatalogs(t)
	base := cats[baseLocale]
	codes := otherCodes(cats)

	// 1. same top-level objects. A catalog missing "enumsShort" entirely does
	// not fail per-key below (there is nothing to compare), so check it first.
	baseTop := base.paths("", 1)
	for _, code := range codes {
		missing, extra := diffKeys(baseTop, cats[code].paths("", 1))
		if len(missing)+len(extra) > 0 {
			t.Error(report(code, "<top level>", len(baseTop), missing, extra))
		}
	}

	// 2. same keys inside each object.
	for _, obj := range baseTop {
		depth := parityDepth[obj]
		child := base.fields[obj]
		if child == nil {
			t.Fatalf("%s.js: top-level %q is not an object", baseLocale, obj)
		}
		want := child.paths("", depth)
		for _, code := range codes {
			got := cats[code].fields[obj]
			if got == nil {
				continue // already reported in step 1
			}
			missing, extra := diffKeys(want, got.paths("", depth))
			if len(missing)+len(extra) > 0 {
				t.Error(report(code, obj, len(want), missing, extra))
			}
		}
	}
}

// TestLocaleParityPluralForms covers what the key-set gate deliberately skips.
// i18n.plural() does `forms[cat] || forms.other`, so "other" is the one form
// that must exist in every catalog; anything outside the CLDR set is a typo
// that can never be selected.
func TestLocaleParityPluralForms(t *testing.T) {
	cats := loadCatalogs(t)
	for _, code := range allCodes(cats) {
		plurals := cats[code].fields["plurals"]
		if plurals == nil {
			continue // reported by TestLocaleParityKeySets
		}
		for _, key := range plurals.keys {
			forms := plurals.fields[key]
			if forms == nil {
				t.Errorf("%s.js: plurals.%s is not an object", code, key)
				continue
			}
			if _, ok := forms.fields["other"]; !ok {
				t.Errorf("%s.js: plurals.%s has no \"other\" form — i18n.plural() falls back to it", code, key)
			}
			for _, form := range forms.keys {
				if !cldrForms[form] {
					t.Errorf("%s.js: plurals.%s.%s is not a CLDR plural category — Intl.PluralRules can never select it", code, key, form)
				}
			}
		}
	}
}

// TestLocaleParityRegistered pins the AVAILABLE list in i18n.js against the
// catalogs on disk. A locale offered in the switcher with no catalog renders
// 100% English and reads as a broken translation rather than a missing file.
func TestLocaleParityRegistered(t *testing.T) {
	cats := loadCatalogs(t)
	src, err := os.ReadFile(i18nPath)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("%s not present — see loadCatalogs", i18nPath)
		}
		t.Fatalf("read %s: %v", i18nPath, err)
	}
	// AVAILABLE is an array literal, not an object, so it is matched rather
	// than parsed; the entries are a fixed `code: "xx"` shape.
	var declared []string
	for _, m := range regexp.MustCompile(`\bcode:\s*"([a-zA-Z-]+)"`).FindAllSubmatch(src, -1) {
		declared = append(declared, string(m[1]))
	}
	if len(declared) == 0 {
		t.Fatalf("%s: found no `code: \"xx\"` entries — AVAILABLE changed shape, update this test", i18nPath)
	}
	missing, extra := diffKeys(declared, allCodes(cats))
	for _, code := range missing {
		t.Errorf("%s offers locale %q but %s/%s.js does not exist — the switcher would serve English", i18nPath, code, localesDir, code)
	}
	for _, code := range extra {
		t.Errorf("%s/%s.js exists but %q is not in AVAILABLE in %s — the catalog is unreachable", localesDir, code, code, i18nPath)
	}
}

// TestLocaleParityParserSelfCheck validates the parser against a hand count of
// en.js, so a parser that silently swallowed half the catalog cannot make the
// gate above pass vacuously. The counts were taken with:
//
//	cd console/locales
//	awk '/^    strings: \{/{f=1;next} /^    \},?$/{f=0} f' en.js |
//	    grep -oE '"[^"]+"[[:space:]]*:' | sort -u | wc -l    # → 265 strings
//
// and by counting the enum members by hand (direction 2, scope 2, method 4,
// banState 3, action 5, calc 2, attackType 12, metric 13 = 43 across 8 groups).
// Bump these when the catalog legitimately grows.
//
// The data plane added: 3 strings (dryrun.dp.{simulating,enforcing,also}), one
// member to enums.method, one to enums.action, and one to enumsShort.action.
//
// Measured in-kernel drops added 22 more strings, all of them new keys and none
// of them renamed: col.dropped, the seven dp.*/ac.inkernel keys the bans table
// and the drawer panel render, and the fourteen se.dp.* keys of the Settings
// card (243 + 22 = 265).
//
// The filter-bypass alarm added 4: dp.bypass.{banner,act,card,tip}, the text of
// the "packets were passed with no rule evaluated" warning on Overview and on
// the data-plane card (265 + 4 = 269).
//
// The scrubbing Nodes view added 23: nav.nodes, col.node, and the twenty-one
// nd.* keys of the inventory table, its states, its provenance labels and its
// error/empty notes (269 + 23 + 32 = 324).
//
// The Edge view's HTTP/3 cell (E5.5) added 12 strings — ed.h3 (the column),
// ed.h3.{on,off}, the four ed.h3.state.* readings a node's terminator.h3 can
// report, and the five ed.h3.tip.* tooltips (324 + 12 = 336) — plus two plural
// keys, edgeH3ReadyNodes and edgeH3StillServing (10 + 2 = 12 keys; in en, 20 +
// 4 = 24 forms).
//
// The fleet console (E6.7) added 34 strings: nine ed.* for the zones table's
// tenant chips, its placement cell and the three readings a file-seeded row
// can carry where a rung cannot be read off, plus nav.edgenodes and 24 en.*
// for the Edge nodes view (336 + 34 = 370), and one plural key,
// edgeUnboundTokens (12 + 1 = 13 keys; in en, 24 + 2 = 26 forms).
//
// The Edge view's zone-history card (E6.7) added 36 strings — the nineteen
// ed.hist.* of the card itself (its title, the three range ids, the chart and
// stats labels, and its loading / error / gone / empty / storage-off states),
// the seven ed.srcs.* of the "who would have been challenged over the period"
// table (its own error state included: a sources read can fail while the
// charts' read succeeds), ed.state.{denied,challenged} (the two states the
// stored history has and a ten-second window does not), and the eight ed.ev.*
// of the fleet-events card (336 + 34 + 36 = 406) — plus a NINTH enum group,
// edgeEventKind, whose sixteen members are the event kinds the write path
// emits (43 + 16 = 59): an enum rather than sixteen strings so a newer
// kapkan's seventeenth kind renders as its raw name instead of vanishing.
// TestLocaleEdgeEventKindsMatchWritePath pins that group to the Go list.
//
// The lever (E6.8) added 34 strings, all ed.lever.*: the two buttons with
// their tooltips, the running override's badge and its own tooltip, the two
// rungs with a line each saying what they do, the dialog's title, subtitle,
// two field labels, four TTL presets, the reason field with its placeholder,
// the confirm and its working state, the two notes it shows before the lever
// is pulled, the three strings of the end-dialog, three success toasts and the
// four refusals the route can answer (406 + 34 = 440).
//
// The duty light (the brand's DutyLight chip, which replaced the top bar's mode
// badge) added 4: duty.{on,watch,live} for "On duty · watch-only" and
// "· live", and duty.offline, the "no connection" badge shown in its place
// when a poll fails (440 + 4 = 444).
//
// The console redesign's top bar (section pills instead of a sidebar) took 13
// away — the sidebar's two section labels and its collapse button, the
// counters strip's three unused labels, the duty light's three words and its
// long title, the locale menu's two "soon" strings, and the never-read
// live.updated — and added 18: the bar's label, the brand's "to the overview",
// More (the phone's tab bar), the Bans and General tab names, the watch-only
// chip's short label and hint, the clock's two titles, the reload button's
// title, and Settings' language-and-theme card with its theme switch (eight)
// (444 − 13 + 18 = 449).
//
// The redesigned Overview (overview.js) retired the old one's 14 strings — its
// posture banner, stat cards, traffic strip and recent-attacks table — and its
// three count plurals, and added 111 strings: the hero in both states with
// its protection ring and attack plan, the chronicle, the inbound chart, the
// four counts, the active-attacks list and the health card, plus five
// action names in plain words (ov.act.*), what each step will do and is
// doing (ov.plan.*, ov.now.*) — and eight plurals: the hero's title (by
// address or by attack), the hosts and networks it watches, the other
// groups' ladders, the traffic ratio, the BGP announcements and the hosts
// with traffic (449 − 14 + 111 = 546; 13 − 3 + 8 = 18 plurals).
//
// Its diagram of how the protection is wired added 33 strings (ov.sch.*: the
// nodes of the pipe, what each says about itself, the drop badges, the
// control lines' labels and the legend) and six plurals: the attacked
// addresses, networks and hosts on the pipe, those the attack still reaches,
// those a blackhole leaves unreachable and those diverted to the packet
// filters (546 + 33 = 579; 18 + 6 = 24 plurals).
//
// The Attacks screens (attacks.js) — the list with its filters and cards, the
// table of the attacks that ended, and an attack's own page in place of the
// side drawer — retired 62 strings: the old attack card's and the drawer's
// ac.* labels and its detection-reason box, the old filters and recent-attacks
// table, the posture's "mitigating", and the sources plural. They added 155
// (at.*: the filters, a card, the ended table and how each attack ended, the
// page's force chart, why it fired, what Kapkan did, the mitigation in place,
// where the attack comes from, the sampled flows and the copied summary) and
// four plurals: the attacks going on, those ended in the last day, the ended
// count and the sampled flow records (579 − 62 + 155 = 672; 24 − 1 + 4 = 27).
//
// The Mitigation page (mitigation.js, one page in place of the bans and
// packet-filter tabs) and the Hosts page (hosts.js) retired 52 strings: the
// old bans tables, manual form and their tab, the old host rows, the packet
// filters' table, and three hosts strings nothing read any more. They added
// 105: a refusal for another tenant's address, what is in effect now and how
// it is announced, the manual mitigation and the plan it confirms, the packet
// filters as a card, the withdrawn and refused bans (mi.*), and the hosts
// table with its chart, its normal, its state and the per-protocol breakdown
// (hs.*) — and four plurals: the further rules of a ban, the attacked
// addresses nothing protects yet, the addresses diverted to a packet filter
// and the hosts watched (672 − 52 + 105 = 725; 27 + 4 = 31).
//
// The review of the redesign added 12 more: the connection coming back (said
// to a screen reader), how to leave watch-only (Settings), a manual
// mitigation that only extends one in effect, why a host has no normal (its
// group keeps one in total; outgoing not watched), two ways an attack's ban
// ended (whitelisted, every packet filter lost), a protection that exists
// only on paper, XDP that only watches, the outgoing attacks on the diagram,
// and two reasons for a fallback (725 + 12 = 737). Its control round added
// four: a live attack whose ban was lifted, which Kapkan does not mitigate
// again while it lasts, and how XDP rules read while the kernel only
// watches — the note, a rule's count and the total (737 + 4 = 741).
//
// The Attacks table and the charts' scales retired four strings and added
// thirteen (741 − 4 + 13 = 750).
//
// Steering's witness (E7.4) added two members to edgeEventKind,
// steer_changed and steer_advice (59 + 2 = 61); then the Request filters
// view's Requested column and its advice banners added twenty en.steer*
// strings (750 + 20 = 770) — the column and its states, the node-wide marks
// for a speaker that reads none of them, the consumer's dry mode, a claim's
// age and the "more" line, and a hint per reason an address is taken out
// for — one plural key, edgeSteerAdvice (31 + 1 = 32 keys; in en,
// 62 + 2 = 64 forms), and two enum groups, steerVerdict (four members) and
// steerReason (eight) (9 + 2 = 11 groups; 61 + 12 = 73).
//
// An attack's networks, countries and routers added seven at.src.* strings
// (770 + 7 = 777).
//
// The sign-in and its row in Settings added twelve si.* strings, and the page of
// an attack that has left the list two; the card they
// share with language and theme lost its subtitle (777 + 14 + 2 − 1 = 792).
// The temporary links to one attack brought 27 (sh.*).
func TestLocaleParityParserSelfCheck(t *testing.T) {
	en := loadCatalogs(t)[baseLocale]
	for _, tc := range []struct {
		object string
		depth  int // 0 = leaves
		want   int
	}{
		{"units", 0, 4},
		{"plurals", 1, 32},
		{"plurals", 0, 64},  // 32 keys × {one, other}: recentAttacks + edgeNodesUp, edgeWatchOnlyNodes, edgeReportingNodes, edgeActiveOnNodes, edgeBitingNodes + edgeH3ReadyNodes, edgeH3StillServing (E5.5) + edgeUnboundTokens (E6.7) + fourteen ov* (the Overview and its diagram) + four at* (the Attacks screens) + three mi* and hsWatched (Mitigation and Hosts) + edgeSteerAdvice (E7.4)
		{"strings", 0, 819}, // +23: nav.nodes, col.node, nd.*; +32: nav.edge, ed.* (E4.5); +12: ed.h3* (E5.5); +34: ed.tenant/placement + nav.edgenodes + en.* (E6.7 fleet); +36: ed.hist/srcs/ev/state (E6.7 history); +34: ed.lever.* (E6.8); +4: duty.* (the duty light); −13 +18: the redesigned top bar, tabs and theme; −14 +111 +33: the redesigned Overview and its diagram; −62 +155: the Attacks screens and an attack's page; −52 +105: the Mitigation and Hosts pages; +12 +4: the redesign's review; −4 +13: the Attacks table and the charts' scales; +20: en.steer* (E7.4); +7: at.src.* (an attack's networks, countries and routers); +14: si.* (the sign-in) and at.p.gone.in/out; +2: at.p.gone.*.scoped; −1: look.sub; +27: sh.* (temporary links)
		{"enums", 1, 11},
		{"enums", 0, 73}, // +16: edgeEventKind (E6.7); +2 edgeEventKind, +4 steerVerdict, +8 steerReason (E7.4)
		{"enumsShort", 1, 1},
		{"enumsShort", 0, 5},
	} {
		obj := en.fields[tc.object]
		if obj == nil {
			t.Errorf("%s.js: no top-level %q", baseLocale, tc.object)
			continue
		}
		if got := len(obj.paths("", tc.depth)); got != tc.want {
			t.Errorf("%s.js: %s at depth %d: parsed %d keys, hand count says %d — the parser is wrong, or the catalog grew and this count needs bumping",
				baseLocale, tc.object, tc.depth, got, tc.want)
		}
	}
}

// TestLocaleEdgeEventKindsMatchWritePath pins the console's edgeEventKind enum
// to the kinds the write path actually emits (edgeEventKindList).
//
// The console renders an unknown kind as its raw name on purpose, so a newer
// kapkan's kind is never dropped from the fleet-events table — which also means
// a kind added here with no locale entry ships as `report_cut` in five
// languages with every other gate green. The parity gate cannot see it: it
// compares the catalogs against one another, and en.js is the one being
// forgotten. The reverse, a label for a kind the brain no longer emits, is dead
// weight a translator keeps re-translating, so both directions fail.
func TestLocaleEdgeEventKindsMatchWritePath(t *testing.T) {
	en := loadCatalogs(t)[baseLocale]
	enums := en.fields["enums"]
	if enums == nil {
		t.Fatalf("%s.js: no top-level %q", baseLocale, "enums")
	}
	kinds := enums.fields["edgeEventKind"]
	if kinds == nil {
		t.Fatalf("%s.js: enums.edgeEventKind is missing — the fleet-events card would label every kind with its raw name", baseLocale)
	}
	missing, extra := diffKeys(edgeEventKindList, kinds.paths("", 0))
	for _, k := range missing {
		t.Errorf("%s/%s.js: enums.edgeEventKind has no entry for %q, which the write path emits — the card renders the raw kind name in every language",
			localesDir, baseLocale, k)
	}
	for _, k := range extra {
		t.Errorf("%s/%s.js: enums.edgeEventKind labels %q, which edgeEventKindList does not emit — a renamed or dropped kind leaves a label nothing can reach",
			localesDir, baseLocale, k)
	}
}

// TestLocaleSteerEnumsMatchWire pins the console's steering labels to the
// steering wire (edge_steer_wire.go): enums.steerVerdict to the four verdicts
// a claim names, enums.steerReason to EdgeSteerReasons.
//
// The Requested column and the advice banners show a value they have no label
// for as sent, so a verdict or a reason added on the Go side with no label
// ships as its raw token in five languages with every other gate green; a
// label for a value the wire no longer carries is dead weight a translator
// keeps re-translating, so both directions fail. These groups are the
// console's one list of the values it labels: a value added to the wire with
// its labels shows labelled.
//
// The banners' hints are computed keys (en.steer.hint.<reason>), which
// TestLocaleKeysUsedExist sees only as their prefix, so the reasons
// views2.js's STEER_HINTS gives a hint for are read from it and checked here
// both ways: each is a reason of the wire and has its string, and each such
// string has its reason there — one without would never be shown.
func TestLocaleSteerEnumsMatchWire(t *testing.T) {
	en := loadCatalogs(t)[baseLocale]
	enums := en.fields["enums"]
	if enums == nil {
		t.Fatalf("%s.js: no top-level %q", baseLocale, "enums")
	}
	for _, g := range []struct {
		group string
		wire  []string
	}{
		{"steerVerdict", []string{EdgeSteerAnnounce, EdgeSteerWithdraw, EdgeSteerDrain, EdgeSteerUnknown}},
		{"steerReason", EdgeSteerReasons},
	} {
		labels := enums.fields[g.group]
		if labels == nil {
			t.Errorf("%s.js: enums.%s is missing — the Requested column and the advice banners would show every value as its raw name", baseLocale, g.group)
			continue
		}
		missing, extra := diffKeys(g.wire, labels.paths("", 0))
		for _, k := range missing {
			t.Errorf("%s/%s.js: enums.%s has no entry for %q, which a node's steering claim carries — the console renders the raw name in every language",
				localesDir, baseLocale, g.group, k)
		}
		for _, k := range extra {
			t.Errorf("%s/%s.js: enums.%s labels %q, which edge_steer_wire.go does not carry — a renamed or dropped value leaves a label nothing can reach",
				localesDir, baseLocale, g.group, k)
		}
	}

	strs := en.fields["strings"]
	if strs == nil {
		t.Fatalf("%s.js: no top-level %q", baseLocale, "strings")
	}
	have := make(map[string]bool)
	for _, k := range strs.paths("", 0) {
		have[k] = true
	}
	hints := steerHintReasons(t)
	for _, r := range hints {
		if !slices.Contains(EdgeSteerReasons, r) {
			t.Errorf("%s/views2.js: STEER_HINTS names %q, which edge_steer_wire.go does not carry — its hint can never be shown",
				consoleDir, r)
		}
		if key := "en.steer.hint." + r; !have[key] {
			t.Errorf("%s/%s.js: strings has no %q — an advice banner for reason %q would end without its hint, in every language",
				localesDir, baseLocale, key, r)
		}
	}
	for _, k := range strs.paths("", 0) {
		if r, ok := strings.CutPrefix(k, "en.steer.hint."); ok && !slices.Contains(hints, r) {
			t.Errorf("%s/%s.js: strings has %q, but %s/views2.js's STEER_HINTS has no %q — no advice banner ever shows it",
				localesDir, baseLocale, k, consoleDir, r)
		}
	}
}

// steerHintReasons are the keys of views2.js's STEER_HINTS: the reasons an
// advice banner gives a hint for, as en.steer.hint.<reason>.
func steerHintReasons(t *testing.T) []string {
	t.Helper()
	path := filepath.Join(consoleDir, "views2.js")
	src, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			t.Skipf("%s not present — the advice banners' hints cannot be checked from this checkout", path)
		}
		t.Fatalf("read %s: %v", path, err)
	}
	const decl = "var STEER_HINTS ="
	i := bytes.Index(src, []byte(decl))
	if i < 0 {
		t.Fatalf("%s: no %q — STEER_HINTS changed shape, update this test", path, decl)
	}
	p := &jsParser{src: src, pos: i + len(decl), name: "views2.js"}
	p.skipSpace()
	obj, err := p.parseObject()
	if err != nil {
		t.Fatalf("parse STEER_HINTS: %v", err)
	}
	if len(obj.keys) == 0 {
		t.Fatalf("%s: STEER_HINTS is empty — the test is reading the wrong shape", path)
	}
	return obj.keys
}

// ---------------------------------------------------------------------------
// loading
// ---------------------------------------------------------------------------

// loadCatalogs parses every console/locales/*.js. Locales are discovered from
// the directory rather than hard-coded so a sixth language is covered the day
// it lands.
func loadCatalogs(t *testing.T) map[string]*jsObject {
	t.Helper()
	entries, err := os.ReadDir(localesDir)
	if err != nil {
		if os.IsNotExist(err) {
			// console/ is checked in, so this only happens in a partial
			// checkout (engine/ checked out on its own).
			t.Skipf("%s not present — locale parity cannot be checked from this checkout", localesDir)
		}
		t.Fatalf("read %s: %v", localesDir, err)
	}
	cats := make(map[string]*jsObject)
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".js") {
			continue
		}
		code := strings.TrimSuffix(name, ".js")
		path := filepath.Join(localesDir, name)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		obj, err := parseCatalog(name, code, src)
		if err != nil {
			t.Fatalf("parse %s: %v", path, err)
		}
		cats[code] = obj
	}
	if cats[baseLocale] == nil {
		t.Fatalf("%s/%s.js is missing — there is no catalog to compare against", localesDir, baseLocale)
	}
	return cats
}

func allCodes(cats map[string]*jsObject) []string {
	codes := make([]string, 0, len(cats))
	for code := range cats {
		codes = append(codes, code)
	}
	sort.Strings(codes)
	return codes
}

func otherCodes(cats map[string]*jsObject) []string {
	var codes []string
	for _, code := range allCodes(cats) {
		if code != baseLocale {
			codes = append(codes, code)
		}
	}
	return codes
}

// ---------------------------------------------------------------------------
// reporting
// ---------------------------------------------------------------------------

// diffKeys returns what `want` has that `got` lacks, and vice versa, sorted so
// the failure output diffs cleanly.
func diffKeys(want, got []string) (missing, extra []string) {
	in := func(list []string) map[string]bool {
		set := make(map[string]bool, len(list))
		for _, s := range list {
			set[s] = true
		}
		return set
	}
	wantSet, gotSet := in(want), in(got)
	for _, k := range want {
		if !gotSet[k] {
			missing = append(missing, k)
		}
	}
	for _, k := range got {
		if !wantSet[k] {
			extra = append(extra, k)
		}
	}
	sort.Strings(missing)
	sort.Strings(extra)
	return missing, extra
}

func report(code, object string, total int, missing, extra []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "locale %s.js is out of sync with %s.js in %q (%d keys expected)",
		code, baseLocale, object, total)
	if len(missing) > 0 {
		fmt.Fprintf(&b, "\n  missing from %s.js (%d):\n    %s", code, len(missing), strings.Join(missing, "\n    "))
	}
	if len(extra) > 0 {
		fmt.Fprintf(&b, "\n  not in %s.js (%d):\n    %s", baseLocale, len(extra), strings.Join(extra, "\n    "))
	}
	b.WriteString("\n  fix " + localesDir + "/" + code + ".js")
	switch {
	case len(missing) > 0 && len(extra) > 0:
		b.WriteString(" — likely a misspelled key: the missing one renders in English, the extra one is dead weight.")
	case len(missing) > 0:
		b.WriteString(" — a missing key silently renders the English string.")
	default:
		b.WriteString(" — the key is unreachable; either it is misspelled or en.js dropped it.")
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// a very small JS object-literal reader
// ---------------------------------------------------------------------------
//
// The catalogs are plain nested object literals inside an IIFE, so a scanner is
// enough and keeps the engine free of a JS-parser dependency. It is written as
// a scanner rather than a regex on purpose: it tracks string literals and both
// comment forms, which a line-oriented regex cannot. Translated values contain
// apostrophes, quotes, commas, braces from {var} placeholders and — in fr/es —
// colons ("FlowSpec : limitation"), every one of which fools the obvious
// `/"key":/` pattern. TestLocaleParityParserSelfCheck pins the result against a
// hand count.

// jsObject is a parsed object literal: keys in source order, and for each key
// either a nested object or nil for a primitive (every catalog leaf is a
// string).
type jsObject struct {
	keys   []string
	fields map[string]*jsObject
}

// paths returns every key path in the object, joined with "/". maxDepth limits
// how far down it walks; 0 (or below) means all the way to the leaves.
func (o *jsObject) paths(prefix string, maxDepth int) []string {
	var out []string
	for _, k := range o.keys {
		path := k
		if prefix != "" {
			path = prefix + "/" + k
		}
		child := o.fields[k]
		if child == nil || maxDepth == 1 {
			out = append(out, path)
			continue
		}
		next := maxDepth
		if next > 0 {
			next--
		}
		out = append(out, child.paths(path, next)...)
	}
	return out
}

type jsParser struct {
	src  []byte
	pos  int
	name string // file name, for error messages
}

// parseCatalog returns the object assigned to w.KAPKAN_LOCALES.<code>.
func parseCatalog(name, code string, src []byte) (*jsObject, error) {
	marker := []byte("KAPKAN_LOCALES." + code)
	for off := 0; ; {
		i := bytes.Index(src[off:], marker)
		if i < 0 {
			return nil, fmt.Errorf("%s: no assignment to w.KAPKAN_LOCALES.%s found "+
				"(the catalog must register itself under its own file name)", name, code)
		}
		p := &jsParser{src: src, pos: off + i + len(marker), name: name}
		off = p.pos
		if p.pos < len(src) && isIdentByte(src[p.pos]) {
			continue // a longer code, e.g. .en matching .enUS
		}
		p.skipSpace()
		if p.pos >= len(src) || src[p.pos] != '=' {
			continue
		}
		if p.pos+1 < len(src) && src[p.pos+1] == '=' {
			continue // a comparison, not the assignment
		}
		p.pos++
		p.skipSpace()
		return p.parseObject()
	}
}

func (p *jsParser) parseObject() (*jsObject, error) {
	if p.pos >= len(p.src) || p.src[p.pos] != '{' {
		return nil, p.fail("expected '{'")
	}
	p.pos++
	obj := &jsObject{fields: make(map[string]*jsObject)}
	for {
		p.skipSpace()
		if p.pos >= len(p.src) {
			return nil, p.fail("unterminated object literal")
		}
		switch p.src[p.pos] {
		case '}':
			p.pos++
			return obj, nil
		case ',':
			p.pos++
			continue
		}
		key, err := p.parseKey()
		if err != nil {
			return nil, err
		}
		p.skipSpace()
		if p.pos >= len(p.src) || p.src[p.pos] != ':' {
			return nil, p.fail("key %q: expected ':'", key)
		}
		p.pos++
		p.skipSpace()
		var child *jsObject
		if p.pos < len(p.src) && p.src[p.pos] == '{' {
			if child, err = p.parseObject(); err != nil {
				return nil, err
			}
		} else if err := p.skipValue(); err != nil {
			return nil, err
		}
		if _, dup := obj.fields[key]; dup {
			// A duplicated key is legal JS (last wins) and would otherwise
			// hide a lost translation behind a matching key count.
			return nil, p.fail("duplicate key %q", key)
		}
		obj.keys = append(obj.keys, key)
		obj.fields[key] = child
	}
}

// parseKey reads a quoted or bare-identifier object key. Both appear in the
// catalogs: "nav.overview" is quoted, ntp_amplification is not.
func (p *jsParser) parseKey() (string, error) {
	if p.pos >= len(p.src) {
		return "", p.fail("expected an object key, got end of file")
	}
	if isQuote(p.src[p.pos]) {
		return p.readString()
	}
	start := p.pos
	for p.pos < len(p.src) && isIdentByte(p.src[p.pos]) {
		p.pos++
	}
	if p.pos == start {
		return "", p.fail("expected an object key, got %q", string(p.src[p.pos]))
	}
	return string(p.src[start:p.pos]), nil
}

// skipValue consumes a non-object value up to the ',' or '}' that ends it,
// stepping over quoted strings and bracketed groups so punctuation inside a
// translation cannot terminate it early.
func (p *jsParser) skipValue() error {
	depth := 0
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case isQuote(c):
			if _, err := p.readString(); err != nil {
				return err
			}
			continue
		case c == '/' && p.pos+1 < len(p.src) && (p.src[p.pos+1] == '/' || p.src[p.pos+1] == '*'):
			p.skipSpace()
			continue
		case c == '[' || c == '(' || c == '{':
			depth++
		case c == ']' || c == ')':
			depth--
		case c == '}':
			if depth == 0 {
				return nil
			}
			depth--
		case c == ',':
			if depth == 0 {
				return nil
			}
		}
		p.pos++
	}
	return p.fail("unterminated value")
}

// readString consumes a quoted literal and returns its raw contents. Backslash
// escapes are honoured so an escaped quote cannot end the token early.
func (p *jsParser) readString() (string, error) {
	quote := p.src[p.pos]
	p.pos++
	start := p.pos
	for p.pos < len(p.src) {
		switch p.src[p.pos] {
		case '\\':
			p.pos += 2
			continue
		case quote:
			s := string(p.src[start:p.pos])
			p.pos++
			return s, nil
		}
		p.pos++
	}
	return "", p.fail("unterminated string literal")
}

// skipSpace advances past whitespace and both comment forms.
func (p *jsParser) skipSpace() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		switch {
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			p.pos++
		case c == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '/':
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
		case c == '/' && p.pos+1 < len(p.src) && p.src[p.pos+1] == '*':
			end := bytes.Index(p.src[p.pos+2:], []byte("*/"))
			if end < 0 {
				p.pos = len(p.src)
				return
			}
			p.pos += 2 + end + 2
		default:
			return
		}
	}
}

func (p *jsParser) fail(format string, a ...any) error {
	return fmt.Errorf("%s:%d: %s", p.name, 1+bytes.Count(p.src[:p.pos], []byte("\n")), fmt.Sprintf(format, a...))
}

func isQuote(c byte) bool { return c == '"' || c == '\'' || c == '`' }

func isIdentByte(c byte) bool {
	return c == '_' || c == '$' ||
		(c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}
