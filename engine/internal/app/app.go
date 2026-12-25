// Package app wires the kapkan components — ingest, engine, mitigation,
// notification and the API — into a single startable/stoppable unit. Both the
// command binary and the end-to-end test construct an App, so the wiring is
// exercised exactly as it runs in production.
package app

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"

	"github.com/kapkan-io/kapkan/internal/api"
	"github.com/kapkan-io/kapkan/internal/buildinfo"
	"github.com/kapkan-io/kapkan/internal/config"
	"github.com/kapkan-io/kapkan/internal/dataplane"
	"github.com/kapkan-io/kapkan/internal/engine"
	"github.com/kapkan-io/kapkan/internal/fpplane"
	"github.com/kapkan-io/kapkan/internal/geoip"
	"github.com/kapkan-io/kapkan/internal/ingest"
	"github.com/kapkan-io/kapkan/internal/metrics"
	"github.com/kapkan-io/kapkan/internal/mitigate"
	"github.com/kapkan-io/kapkan/internal/notify"
	"github.com/kapkan-io/kapkan/internal/storage"
	"github.com/kapkan-io/kapkan/internal/update"
)

// App holds the wired components and their lifecycle handles.
type App struct {
	Store    *config.Store
	Engine   *engine.Engine
	Ingest   *ingest.Ingester
	Mitigate *mitigate.Mitigator
	Notify   *notify.Notifier
	API      *api.Server
	Storage  storage.Writer
	GeoIP    *geoip.DB
	Update   *update.Checker // nil when update_check is disabled
	// Dataplane is the in-kernel XDP filter, nil when dataplane.enabled is
	// false or absent. Non-nil means the program is attached and static policy
	// is being enforced; Health().Degraded says whether every configured
	// interface is actually filtering.
	Dataplane *dataplane.Manager

	// dpReport adapts Dataplane to the API's contract and owns the metrics
	// scrape. nil exactly when Dataplane is nil.
	dpReport *dataplaneReporter
	// dpCounters measures each active data-plane ban's in-kernel drop counters
	// and publishes them onto the ban records. nil exactly when Dataplane is nil.
	dpCounters *banCounterScraper
	// fpReader drains the fingerprint copy ring and source-blocks JA4-blocklisted
	// clients. nil unless dataplane.fingerprint.enabled. Closed before the
	// data-plane maps it reads, so its Run goroutine joins cleanly at shutdown.
	fpReader    *fpplane.Reader
	log         *slog.Logger
	cancel      context.CancelFunc
	storeCancel context.CancelFunc
	wg          sync.WaitGroup
	trustedMu   sync.Mutex // serializes applyTrusted
	apiErr      chan error
}

// New builds all components from the configuration store. It does not bind
// sockets or start goroutines; call Start for that.
func New(store *config.Store, log *slog.Logger) (*App, error) {
	a := &App{Store: store, log: log, apiErr: make(chan error, 1)}
	cfg := store.Get()

	// The XDP data plane, when configured. Started before the mitigator and the
	// ingest path so that static policy is already in the kernel by the time the
	// first packet is counted — an operator's static drop that only starts
	// working a second after the daemon does is a second of an attack getting
	// through.
	dp, err := startDataplane(cfg, log)
	if err != nil {
		return nil, fmt.Errorf("init dataplane: %w", err)
	}
	a.Dataplane = dp

	// GeoIP/ASN enrichment is optional. Config validation already rejected a
	// missing path or a directory at load time; a remaining open failure here
	// (a corrupt/unreadable .mmdb, or one removed between load and open) is
	// logged and the detector runs without attribution rather than refusing to
	// start over a non-critical data file.
	engineOpts := []engine.Option{engine.WithLogger(log)}
	if gc := cfg.GeoIPCfg; gc.Enabled {
		db, err := geoip.Open(gc.ASNPath, gc.CountryPath)
		if err != nil {
			log.Warn("geoip disabled: could not open database", "err", err)
		} else {
			a.GeoIP = db
			engineOpts = append(engineOpts, engine.WithGeoIP(db))
			log.Info("geoip enabled", "asn_database", gc.ASNPath, "country_database", gc.CountryPath)
		}
	}
	a.Engine = engine.New(store, engineOpts...)
	a.applyTrusted()

	// The mitigator, holding the data plane as its backend for `action:
	// dataplane` rungs.
	//
	// ORDER IS LOAD-BEARING IN BOTH DIRECTIONS. Construction: the Manager must
	// already be open here, because Mitigate.Start rehydrates persisted bans and
	// re-announces them, and a dataplane ban's re-announce INSTALLS RULES — with
	// no backend it would fail and degrade a surgical filter to a blackhole on
	// every restart. Teardown: Stop closes the data plane only after
	// Mitigate.Stop, so nothing is installing into maps that are being closed.
	//
	// dataplane.NewInstaller exists on every platform (the non-Linux one refuses
	// loudly), which is why this line needs no build tag and the darwin developer
	// loop compiles the same wiring that ships. A nil Manager yields no option at
	// all, so a deployment with the data plane off gets a mitigator whose dp
	// backend is nil — and installDataplaneLocked then FAILS such a rung rather
	// than silently treating it as alert-only.
	// ONE Installer, shared between the mitigator (which writes rules) and the
	// counter scraper (which reads their counters). Not two: the policy-id
	// bindings ARE the Installer's state, and a second instance would have an
	// empty map — every Counters() call would report "nothing installed here" for
	// victims the first one had just installed.
	var (
		dpInstaller *dataplane.Installer
		mopts       []mitigate.Option
	)
	if a.Dataplane != nil {
		dpInstaller = dataplane.NewInstaller(a.Dataplane, log)
		mopts = append(mopts, mitigate.WithDataplane(dpInstaller))
	}
	mit, err := mitigate.New(store, log, mopts...)
	if err != nil {
		return nil, fmt.Errorf("init mitigation: %w", err)
	}
	a.Mitigate = mit

	a.Notify = notify.New(store, log)

	ing, err := ingest.New(store, a.Engine.Process, log)
	if err != nil {
		return nil, fmt.Errorf("init ingest: %w", err)
	}
	a.Ingest = ing

	a.API = api.New(store, a.Engine, mit, log)
	a.API.SetQuerier(storage.NewQuerier(store.Get().StorageCfg, log))
	a.Storage = storage.NewWriter(store.Get().StorageCfg, log)
	// The audit trail and the edge history write through the API only when
	// storage is on: with it off nothing is persisted, and the history's
	// drop counters must stay silent rather than count what nobody keeps.
	if store.Get().StorageCfg.Enabled {
		a.API.SetStorageWriter(a.Storage)
	}
	// /healthz reports the data plane's degraded state in its body, /api/v1/status
	// renders it in full for an admin, and /metrics is fed from the same reading —
	// see dataplaneReporter. An API or SIGHUP reload has to be pushed into the
	// kernel maps rather than picked up on the next tick, hence the reload hook.
	if a.Dataplane != nil {
		a.dpReport = newDataplaneReporter(a.Dataplane, log)
		a.API.SetDataplane(a.dpReport)
		a.dpCounters = newBanCounterScraper(dpInstaller, mit, log, a.dpReport)
	}
	// The fingerprint plane (E2): drains the copy ring and source-blocks
	// JA4-blocklisted clients. nil unless dataplane.fingerprint.enabled. A
	// failure to open the ring the operator asked for is fatal, like the data
	// plane itself — a plane that silently does not run is the thing to avoid.
	if a.fpReader, err = startFingerprintReader(a.Dataplane, mit, store, a.Storage, log); err != nil {
		return nil, fmt.Errorf("start fingerprint plane: %w", err)
	}
	a.API.SetReloadHook(a.ApplyReload)

	// Always expose the running version as a zero-egress info metric.
	metrics.RecordBuildInfo(buildinfo.Version(), buildinfo.Commit())

	// The update check is opt-in (no egress unless enabled). When on, the API
	// surfaces its result on /api/v1/status; Start launches the poll loop.
	if uc := store.Get().UpdateCheck; uc.Enabled {
		ucfg := update.Config{
			Enabled:  true,
			Interval: time.Duration(uc.IntervalSeconds) * time.Second,
			Channel:  uc.Channel,
			URL:      uc.URL,
			Current:  buildinfo.Version(),
		}
		// When update_check.notify is set, fan a newly-seen release out through
		// the configured notification channels (Telegram/webhook/Slack/Mattermost/email).
		if uc.Notify {
			notifier := a.Notify
			ucfg.OnAvailable = func(st update.Status) {
				notifier.NotifyUpdateAvailable(context.Background(), buildinfo.Version(), st.LatestVersion, st.Security, st.URL)
			}
		}
		a.Update = update.New(ucfg, log)
		a.API.SetUpdateChecker(a.Update)
	}

	// flows_per_sec is mandatory in config (validate requires it > 0) but is
	// meaningless for sFlow: sFlow exports one sample per packet, so the engine
	// reports flows_per_sec=0 for sFlow-sourced hosts (counting samples as flows
	// would make it a duplicate of pps). Warn once at startup so an operator on
	// sFlow knows the metric is inert for that traffic and relies on
	// pps/tcp_syn_pps/udp_pps instead.
	if store.Get().Listen.SFlow != "" {
		log.Warn("flows_per_sec does not apply to sFlow traffic: sFlow exports one sample per packet (no flow aggregation), so sFlow-sourced hosts report flows_per_sec=0; only NetFlow/IPFIX hosts are evaluated against the flows_per_sec threshold. Use pps/tcp_syn_pps/udp_pps to catch sampled-packet floods.")
	}
	return a, nil
}

// Start brings up the BGP speaker, binds the UDP listeners and the API, and
// launches the engine evaluation loop and the event consumer. It returns once
// everything is started; use APIError to observe a fatal API failure.
func (a *App) Start(ctx context.Context) error {
	runCtx, cancel := context.WithCancel(ctx)
	a.cancel = cancel

	if err := a.Mitigate.Start(runCtx); err != nil {
		cancel()
		return fmt.Errorf("start mitigation: %w", err)
	}
	if err := a.Ingest.Start(); err != nil {
		cancel()
		return fmt.Errorf("start ingest: %w", err)
	}
	// Storage gets its own context, cancelled only in Stop after every
	// producer goroutine has joined — so its shutdown drain runs strictly
	// last and captures the final attack/traffic rows instead of racing the
	// producers for them.
	storeCtx, storeCancel := context.WithCancel(context.Background())
	a.storeCancel = storeCancel
	a.Storage.Start(storeCtx)

	go func() { a.apiErr <- a.API.ListenAndServe(runCtx) }()

	a.wg.Add(4)
	go func() { defer a.wg.Done(); a.Engine.Run(runCtx) }()
	go func() { defer a.wg.Done(); a.consumeEvents(runCtx) }()
	go func() { defer a.wg.Done(); a.consumeOngoing(runCtx) }()
	go func() { defer a.wg.Done(); a.persistTraffic(runCtx) }()

	// The data-plane metrics scrape, on the same 1 Hz tick as the engine loop and
	// the mitigator sweep. Joined through wg so it cannot still be reading kernel
	// maps when Stop closes them — a Stats() racing Close would read from a closed
	// fd, and unlike a dropped sample that is a real error surfacing at shutdown.
	if a.dpReport != nil {
		a.wg.Add(1)
		go func() { defer a.wg.Done(); a.dpReport.scrape(runCtx) }()
	}
	// The per-ban drop counters, on their own slower cadence. Joined through wg
	// for the same reason: it reads the same kernel maps, and a read racing
	// Close() would hit a closed fd. It starts AFTER Mitigate.Start above, so
	// rehydrated bans already carry their persisted lifetime totals and the first
	// scrape continues those counts instead of seeding from zero.
	if a.dpCounters != nil {
		a.wg.Add(1)
		go func() { defer a.wg.Done(); a.dpCounters.run(runCtx) }()
	}

	// The fingerprint-plane reader. Joined through wg so its Run has returned
	// before closeDataplane closes the ring it reads; Stop calls fpReader.Close
	// first to unblock the blocking ring Read (cancelling runCtx does not).
	if a.fpReader != nil {
		a.wg.Add(1)
		go func() { defer a.wg.Done(); a.fpReader.Run(runCtx) }()
	}

	// Update check (opt-in): detached, never on the startup path, stops on ctx.
	// No shutdown drain — it holds no state that must be flushed.
	if a.Update != nil {
		go a.Update.Run(runCtx)
	}

	// Everything is up: flip /healthz to 200 so a supervisor or update script can
	// distinguish "fully started" from the bare "process forked" that Type=simple
	// would otherwise report.
	a.API.SetReady()
	return nil
}

// APIError returns a channel that yields the API server's terminal error (or
// nil on clean shutdown).
func (a *App) APIError() <-chan error { return a.apiErr }

// Stop tears down ingest, the engine loop and the BGP speaker in the safe
// order: stop accepting flows first, then drain. Storage is torn down last,
// and only after every producer goroutine has joined, so its final drain
// truly captures the last attack/traffic rows they enqueued.
func (a *App) Stop() {
	a.Ingest.Stop()
	if a.cancel != nil {
		a.cancel()
	}
	a.closeFPReader() // unblock the ring Read so its goroutine joins wg.Wait below
	a.wg.Wait()       // engine, consumeEvents and persistTraffic have stopped producing
	a.finalBanCounterScrape()
	a.Mitigate.Stop()
	// After the mitigator: nothing installs rules any more, so honouring
	// dataplane.on_exit here cannot race a rule install. "" means the configured
	// behaviour (keep by default, so static policy survives the process).
	a.closeDataplane("")
	if a.storeCancel != nil {
		a.storeCancel() // now trigger the storage drain+flush
	}
	a.Storage.Stop()
	// The engine has stopped collecting samples (wg.Wait above), so the mmap
	// is no longer read; release it last.
	if a.GeoIP != nil {
		_ = a.GeoIP.Close()
	}
}

// StopForRestart shuts down like Stop but asks BGP peers to RETAIN kapkan's
// mitigation routes as stale while the session is down (see
// Mitigator.SignalRestart), so an upgrade restart does not flush active
// blackholes the instant the session drops. The caller is expected to exit the
// process promptly afterwards. Note this bridges only the session gap: until
// active bans are rehydrated and re-announced on startup, a stock peer purges
// the retained routes once the new instance signals End-of-RIB. All other
// teardown (ingest, engine, storage flush, geoip) is identical to Stop.
func (a *App) StopForRestart() {
	a.Ingest.Stop()
	if a.cancel != nil {
		a.cancel()
	}
	a.closeFPReader()
	a.wg.Wait()
	a.finalBanCounterScrape()
	a.Mitigate.SignalRestart(context.Background())
	// An upgrade restart KEEPS the program attached whatever on_exit says, for
	// the same reason SignalRestart asks peers to retain routes: the gap is
	// measured in seconds and detaching would forward every packet the operator
	// asked to drop for the whole of it. The next process re-adopts the pins.
	a.closeDataplane(config.OnExitKeep)
	if a.storeCancel != nil {
		a.storeCancel()
	}
	a.Storage.Stop()
	if a.GeoIP != nil {
		_ = a.GeoIP.Close()
	}
}

// finalBanCounterScrape takes one last measurement before the mitigator drains
// its state file.
//
// Without it, up to one scrape interval of drops is lost from every ban's
// persisted lifetime total on every restart — and a restart is exactly when the
// number matters, because it is the only moment the count has to survive
// somewhere other than a kernel map. It runs between wg.Wait (the scrape
// goroutine has stopped, so nothing races it) and Mitigate.Stop (whose
// drainPersist writes the result), with the maps still open.
func (a *App) finalBanCounterScrape() {
	if a.dpCounters == nil {
		return
	}
	a.dpCounters.tick()
}

// closeDataplane shuts the data plane down with the given on_exit behaviour
// ("" for the configured one), logging rather than propagating a failure: by the
// time this runs the process is going away and there is nobody left to handle an
// error.
func (a *App) closeDataplane(onExit string) {
	if a.Dataplane == nil {
		return
	}
	if err := a.Dataplane.Close(onExit); err != nil {
		a.log.Error("shutting down the XDP data plane", "err", err)
	}
}

// closeFPReader stops the fingerprint reader. It MUST run before a.wg.Wait (the
// reader's Run blocks in a ring Read that context cancellation does not
// interrupt — only closing the ring does) and therefore before closeDataplane
// closes the ring's map. A nil reader (plane disabled) is a no-op.
func (a *App) closeFPReader() {
	if a.fpReader == nil {
		return
	}
	if err := a.fpReader.Close(); err != nil {
		a.log.Error("closing the fingerprint reader", "err", err)
	}
}

// consumeEvents bridges engine attack events to mitigation, the API attack
// log and notifications.
func (a *App) consumeEvents(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-a.Engine.Events():
			switch ev.Kind {
			case engine.AttackStarted:
				ban := a.Mitigate.OnAttackStarted(ev)
				a.API.RecordAttackStarted(ev, ban)
				a.Notify.NotifyAttackStarted(ctx, ev, ban)
				a.Storage.WriteAttack(attackRow(ev, ban))
			case engine.AttackEnded:
				ban := a.Mitigate.OnAttackEnded(ev)
				a.API.RecordAttackEnded(ev, ban)
				a.Notify.NotifyAttackEnded(ctx, ev, ban)
				a.Storage.WriteAttack(attackRow(ev, ban))
			}
		}
	}
}

// consumeOngoing drains the engine's AttackOngoing heartbeats on a goroutine
// separate from consumeEvents, so heartbeat processing (and any contention on
// the mitigator lock with the sweeper) can never back up the lifecycle channel.
// Heartbeats are refresh-only: they keep a live ban's TTL fresh for a sustained
// attack and are deliberately NOT recorded as attacks or notified — this is not
// a new attack, just a heartbeat for an already-recorded one.
func (a *App) consumeOngoing(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case ev := <-a.Engine.OngoingEvents():
			a.Mitigate.OnAttackOngoing(ev)
		}
	}
}

// chTimeFormat is ClickHouse's DateTime literal layout (UTC).
const chTimeFormat = "2006-01-02 15:04:05"

// attackRow maps an engine event (and its resulting ban) to a storage row.
func attackRow(ev engine.Event, ban *mitigate.Ban) storage.AttackRow {
	r := storage.AttackRow{
		EventTime: ev.At.UTC().Format(chTimeFormat),
		Kind:      ev.Kind.String(),
		Scope:     string(ev.Scope),
		Group:     ev.Group,
		Direction: string(ev.Direction),
		Metric:    string(ev.Metric),
		Rate:      ev.Rate,
		Threshold: ev.Threshold,
		PPS:       ev.Rates.PPS,
		Mbps:      ev.Rates.Mbps,
		FlowsPS:   ev.Rates.FlowsPerSec,
	}
	if ev.Target.IsValid() {
		r.Target = ev.Target.String()
	}
	if ev.Classification != nil {
		r.AttackType = string(ev.Classification.Type)
	}
	if ev.Sample != nil {
		keys := make([]string, 0, len(ev.Sample.TopSources))
		for _, c := range ev.Sample.TopSources {
			keys = append(keys, c.Key)
		}
		r.TopSources = strings.Join(keys, ",")
		asns := make([]string, 0, len(ev.Sample.TopASNs))
		for _, c := range ev.Sample.TopASNs {
			asns = append(asns, c.Key)
		}
		// Pipe-joined, not comma: AS org names routinely contain commas
		// ("DigitalOcean, LLC"), which would make a comma-joined field
		// ambiguous to split.
		r.TopASNs = strings.Join(asns, " | ")
	}
	if ban != nil {
		r.BanState = string(ban.State)
		// The method as APPLIED, which for an escalating ban is the rung it was
		// on when the event fired — including "dataplane". A report asking "which
		// attacks did we drop in the kernel" has no other way to tell.
		r.Method = string(ban.Method)
		if ban.DryRun {
			r.DryRun = 1
		}
	}
	if ev.Reason != nil {
		if b, err := json.Marshal(ev.Reason); err == nil {
			r.Reason = string(b)
		}
	}
	return r
}

// persistTraffic snapshots per-host rates to storage on a fixed interval so
// the dashboard and reports can show traffic over time. engine.Snapshot is
// O(tracked hosts) and runs off the hot path; the rows are enqueued
// non-blocking, so a slow ClickHouse only drops snapshots. (Per-hostgroup
// totals are not yet snapshotted — the engine does not expose group state.)
func (a *App) persistTraffic(ctx context.Context) {
	interval := a.Store.Get().StorageCfg.TrafficInterval
	if interval <= 0 {
		return // storage disabled
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			a.snapshotTraffic()
		}
	}
}

func (a *App) snapshotTraffic() {
	hosts := a.Engine.Snapshot()
	if len(hosts) == 0 {
		return
	}
	ts := time.Now().UTC().Format(chTimeFormat)
	rows := make([]storage.TrafficRow, 0, len(hosts))
	for _, h := range hosts {
		rows = append(rows, trafficRow(h, ts))
	}
	a.Storage.WriteTraffic(rows)
}

// trafficRow maps one host snapshot to a storage row.
func trafficRow(h engine.HostStat, ts string) storage.TrafficRow {
	row := storage.TrafficRow{
		TS:      ts,
		Scope:   "host",
		Key:     h.Target.String(),
		Group:   h.Group,
		PPS:     h.Rates.PPS,
		Mbps:    h.Rates.Mbps,
		FlowsPS: h.Rates.FlowsPerSec,
	}
	if h.InAttack {
		row.InAttack = 1
	}
	if h.Baseline != nil {
		row.BaselinePPS = h.Baseline.PPS
	}
	return row
}
