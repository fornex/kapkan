// Package node is the `kapkan edge` role: the process on an edge box that
// wires together what E3.1–E3.4 built (edge-spec §2.1). It long-polls the
// brain's zone document, renders and installs the terminator's configuration
// behind `nginx -t`, runs the decision service, the access-log rollups and
// the ACME answerer on their unix sockets, issues and renews certificates,
// and reports itself. Nothing here decides anything about a request or
// forwards a byte: nginx does the first through the decision socket and the
// second by itself (the edge charter, §0.1).
//
// STARTUP ORDER. Sockets first — nginx may already be running and probing
// them; then the terminator is probed (kind, version) and any generation a
// crashed predecessor left untested is recovered; then the node starts FROM
// DISK: the last document it accepted is persisted with its ETag, so a box
// that reboots with the brain gone renders and serves exactly what it served
// before (§2.4, fail-static), and its first poll can answer 304. Only then
// does it poll. A component that fails at any point ends Run with its error:
// the process exits non-zero and systemd restarts it.
//
// TWO PATHS ON A NEW DOCUMENT. The fast path — the decision service's zone
// policies, the aggregator's zone set, the fanned-out challenges — is applied
// first and touches no file. Then the document is persisted, rendered and
// applied; since the render does not depend on policy.rate or on any verdict,
// a rate change never reloads the terminator (§2.2). A certificate issued or
// renewed re-renders and applies too — that is what reloads are for. The
// whole slow path is serialised and reads its inputs (document, certificates)
// inside that serialisation, so the newest state always renders last.
//
// TWO ETAGS. The ACCEPTED ETag names the document the fast path holds; the
// RENDERED ETag names the one the terminator serves (the last render that
// passed `nginx -t` and was installed). They differ while a document is
// refused — by the renderer, or by the terminator's test — and only the
// rendered one is reported to the brain and used to seed the first poll, so
// a refused document is offered again and retried here on a backoff until
// it applies or a newer one arrives.
//
// HEALTH. /healthz answers 200 while a tested generation of ours is live
// (and the terminator, when a pid file is configured, is alive), 503
// otherwise; a refused document does not flip it — the previous generation
// keeps serving (§2.4) — but shows as converged=false with the error. The
// pid is read before the status listener starts and every second after, on
// a ticker of its own: neither the report's cadence nor a brain that does
// not answer delays it.
//
// STEERING (E7.2, steering.go), when edge.yaml turns it on, is the node's
// testimony about itself: a damped verdict per steered address, from this
// box's kernel and a TLS probe of its own :443, served to readers on this box
// as GET /steer. It never ends Run, and nothing the brain sends takes an
// address out.
//
// DRY-RUN is the node's default, as for every remote role: decisions are
// counted and marked, none enforced, until edge.yaml says otherwise.
package node

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/prometheus/client_golang/prometheus/promhttp"

	"github.com/kapkan-io/kapkan/internal/api"
	"github.com/kapkan-io/kapkan/internal/buildinfo"
	"github.com/kapkan-io/kapkan/internal/edge/acme"
	"github.com/kapkan-io/kapkan/internal/edge/apply"
	"github.com/kapkan-io/kapkan/internal/edge/decide"
	"github.com/kapkan-io/kapkan/internal/edge/edgedoc"
	"github.com/kapkan-io/kapkan/internal/edge/poll"
	"github.com/kapkan-io/kapkan/internal/edge/render"
	"github.com/kapkan-io/kapkan/internal/edge/rollup"
	"github.com/kapkan-io/kapkan/internal/metrics"
)

// Reload methods for the terminator.
const (
	ReloadExec    = "exec"    // <binary> -s reload [-c main_conf]
	ReloadSignal  = "signal"  // SIGHUP to the pid in pid_file
	ReloadCommand = "command" // an arbitrary argv, e.g. systemctl reload nginx
)

const (
	// DefaultRetryMin and DefaultRetryMax bound the local retry of a document
	// that was accepted but could not be rendered or applied: the first retry
	// after RetryMin, doubling to RetryMax, until it applies or a newer
	// document arrives. Each retry is a real `nginx -t`, so it is paced.
	DefaultRetryMin = time.Minute
	DefaultRetryMax = 10 * time.Minute
	// maxReportBytes keeps a self-report under the brain's 64 KiB body limit
	// with room for the fixed fields; the certificate list is what grows.
	maxReportBytes = 60 << 10
)

// Options is the node's resolved configuration (config.EdgeNodeConfig,
// validated and with the token read from its environment variable).
type Options struct {
	// Brain is the API base; Token the agent bearer; Name this node's name
	// as edge.nodes[] on the brain has it.
	Brain string
	Token string
	Name  string
	// DryRun is watch-only: decisions counted and marked, none enforced.
	DryRun bool
	// StateDir holds the document cache, the rendered generations, the ACME
	// account keys and certificates, and the empty root.
	StateDir string
	// SocketsDir holds the four unix sockets (decide, challenge, log,
	// clearance).
	SocketsDir string
	// SocketGroup is the terminator's worker group, chowned onto the decide,
	// log and clearance sockets ("" leaves them as created). The challenge
	// socket is world-connectable: it answers public tokens.
	SocketGroup string
	// Terminator names the binary ("" = nginx), its main configuration ("" =
	// the binary's default), the reload method and its parameters.
	Terminator Terminator
	// ACME is the node's default CA, fallback, contact and bindings.
	ACME ACME
	// ReportInterval is the self-report cadence; 0 = 10 s.
	ReportInterval time.Duration
	// RetryMin and RetryMax bound the local retry of a refused document; 0
	// means the defaults.
	RetryMin, RetryMax time.Duration
	// StatusListen, when set, serves /healthz and /metrics on this address
	// (loopback by default in the config).
	StatusListen string
	// OmitCatchAll and DisableIPv6 pass through to the renderer.
	OmitCatchAll bool
	DisableIPv6  bool
	// QUIC is the node's HTTP/3 switch (edge.yaml quic.*).
	QUIC QUIC
	// Steering is the node's testimony (E7.2); the zero value is off.
	Steering Steering
	Logger   *slog.Logger
	// HTTPClient talks to the brain (polls, reports, ACME coordination); nil
	// means a default client. Redirects are never followed on any of them —
	// a redirect would re-send the bearer wherever Location points. Tests
	// inject one.
	HTTPClient *http.Client
	// Tester and Reloader override the terminator adapters; Prober the `-V`
	// probe (tests).
	Tester   apply.Tester
	Reloader apply.Reloader
	Prober   func(ctx context.Context, binary string) (apply.Terminator, error)
}

// QUIC is the node-level HTTP/3 configuration (edge-spec §8, E5). Whether a
// zone speaks HTTP/3 is the document's tls.h3; this says whether THIS box
// may render it at all.
type QUIC struct {
	// H3Off never renders QUIC on this node, whatever the zones ask and the
	// binary supports (edge.yaml quic.h3: off) — the switch for a build whose
	// HTTP/3 the operator does not trust.
	H3Off bool
	// Retry is nginx's node-wide quic_retry (nil = on).
	Retry *bool
	// OmitAnchor drops kapkan's QUIC anchor under OmitCatchAll.
	OmitAnchor bool
}

// Terminator is how the node drives nginx or Angie.
type Terminator struct {
	Binary   string
	MainConf string
	Reload   string
	// PIDFile is read for the signal reload method and, whenever set, for
	// the terminator-liveness check behind /healthz and the report.
	PIDFile string
	Command []string
}

// ACME is the node-level issuance configuration.
type ACME struct {
	Directory string
	Fallback  string
	Contact   []string
	// EAB holds External Account Binding credentials per directory URL, for
	// CAs that require one (ZeroSSL, Google Trust Services); resolved from
	// edge.yaml's acme.eab[] with the HMAC key read from its environment
	// variable.
	EAB map[string]acme.EAB
	// Disabled issues nothing: zones stay on :80 answering 503 (a lab that
	// exercises everything but issuance). Operator-supplied certificates are
	// not a feature yet.
	Disabled bool
}

// Node is a running edge role.
type Node struct {
	opt   Options
	log   *slog.Logger
	http  *http.Client
	files nodeFiles

	svc        *decide.Service
	agg        *rollup.Aggregator
	rules      *rollup.Rules
	challenges *acme.ChallengeTable
	certs      *acme.Manager
	applier    *apply.Applier
	prober     func(ctx context.Context, binary string) (apply.Terminator, error)

	// renderMu serialises the whole slow path (read inputs, render, apply).
	renderMu sync.Mutex

	// wakeFn asks the ACME manager for a pass; nil when issuance is off. A
	// field so tests can observe WHEN the node wakes it.
	wakeFn func()

	// steer is the steering sampler (E7.2, steering.go); nil when steering is
	// off, and then nothing of steering exists.
	steer *sampler
	// logRecords counts the access-log records received: steering's report
	// tells a loaded node (the log moves) from a silent one by it.
	logRecords atomic.Uint64

	mu           sync.Mutex
	poller       *poll.Poller
	doc          *edgedoc.Doc
	acceptedETag string
	// renderedDoc/renderedETag are the document the terminator SERVES — the
	// last one that rendered, passed its test and was installed. The ACME
	// manager orders only for its zones: a zone the live generation does not
	// answer on :80 cannot pass an HTTP-01 validation.
	renderedDoc  *edgedoc.Doc
	renderedETag string
	// renderedInfo is what the live render said about HTTP/3: the zones
	// with a QUIC listener and the zones degraded to TCP here (E5.3).
	renderedInfo render.Info
	last         apply.Result
	lastErr      string
	retryAt      time.Time
	retryBackoff time.Duration
	// term is what the `-V` probe learned about the binary; termProbed says
	// the probe succeeded (a zero term with termProbed false is "unknown").
	// termAlive is the last pid-file sample (nil without a pid file), taken
	// before the status listener starts and then every second by Run's
	// terminator-liveness ticker — its only writer.
	term       apply.Terminator
	termProbed bool
	termAlive  *bool
	// udpListening is the last /proc sample of UDP :443 (the QUIC listener's
	// local half), taken by reportLoop OUTSIDE the file I/O so h3Locked — on
	// the hot mutex, and behind the unauthenticated /healthz — only copies it.
	// nil until the first sample, or off a box without /proc.
	udpListening *bool
	statusAddr   string
	// windows is the last closed rollup window per zone (the aggregator's
	// top-N view), for the self-report's zones section (E4.5).
	windows map[string]rollup.WindowStats
}

type nodeFiles struct {
	docPath, etagPath, confRoot, emptyRoot            string
	decideSock, challengeSock, logSock, clearanceSock string
	// quicHostKey is the terminator's QUIC host key (edge-spec §8, E5): 32
	// random bytes the node creates once, so Retry and stateless-reset tokens
	// survive a reload.
	quicHostKey string
}

// New prepares a Node; nothing runs until Run.
func New(opt Options) (*Node, error) {
	if opt.Brain == "" || opt.Name == "" {
		return nil, errors.New("edge: brain URL and node name are required")
	}
	if !filepath.IsAbs(opt.StateDir) || !filepath.IsAbs(opt.SocketsDir) {
		return nil, errors.New("edge: state_dir and sockets_dir must be absolute")
	}
	if opt.Logger == nil {
		opt.Logger = slog.Default()
	}
	if opt.HTTPClient == nil {
		opt.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	if opt.ReportInterval <= 0 {
		opt.ReportInterval = 10 * time.Second
	}
	if opt.RetryMin <= 0 {
		opt.RetryMin = DefaultRetryMin
	}
	if opt.RetryMax < opt.RetryMin {
		opt.RetryMax = DefaultRetryMax
		if opt.RetryMax < opt.RetryMin {
			opt.RetryMax = opt.RetryMin
		}
	}
	if opt.Terminator.Binary == "" {
		opt.Terminator.Binary = "nginx"
	}
	if opt.Terminator.Reload == "" {
		opt.Terminator.Reload = ReloadExec
	}
	if opt.Prober == nil {
		opt.Prober = apply.Probe
	}
	// One client for every brain call, and it never follows a redirect.
	hc := *opt.HTTPClient
	hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	n := &Node{opt: opt, log: opt.Logger.With("component", "edge"), http: &hc, prober: opt.Prober}
	n.files = nodeFiles{
		docPath:       filepath.Join(opt.StateDir, "zones.json"),
		etagPath:      filepath.Join(opt.StateDir, "zones.etag"),
		confRoot:      ConfRoot(opt.StateDir),
		emptyRoot:     filepath.Join(opt.StateDir, "empty"),
		decideSock:    filepath.Join(opt.SocketsDir, "edge-decide.sock"),
		challengeSock: filepath.Join(opt.SocketsDir, "edge-challenge.sock"),
		logSock:       filepath.Join(opt.SocketsDir, "edge-log.sock"),
		clearanceSock: filepath.Join(opt.SocketsDir, "edge-clearance.sock"),
		quicHostKey:   filepath.Join(opt.StateDir, "tls", "quic_host.key"),
	}
	// Steering's checks come before anything is created on disk; off, nothing
	// of it exists (n.steer stays nil).
	if opt.Steering.Enabled {
		s, err := newSampler(n, opt)
		if err != nil {
			return nil, err
		}
		n.steer = s
	}
	for _, d := range []string{opt.StateDir, opt.SocketsDir} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			return nil, err
		}
	}
	if err := os.MkdirAll(n.files.emptyRoot, 0o755); err != nil {
		return nil, err
	}

	n.svc = decide.New(decide.Options{DryRun: opt.DryRun, Logger: opt.Logger})
	n.rules = &rollup.Rules{}
	n.agg = &rollup.Aggregator{
		OnRecord: func(r rollup.Record) {
			if r.Decided() {
				n.svc.Complete(r.Zone, r.Src)
			}
		},
		OnWindowFull: func(w rollup.WindowStats) { n.rules.Apply(w, n.svc) },
		OnWindow:     n.keepWindow,
	}
	n.challenges = acme.NewChallengeTable(nil)
	if !opt.ACME.Disabled {
		brain := &acme.BrainClient{BaseURL: strings.TrimRight(opt.Brain, "/"), Token: opt.Token, Node: opt.Name, HTTPClient: n.http}
		mgr, err := acme.New(acme.Options{
			StateDir:      opt.StateDir,
			NodeName:      opt.Name,
			Directory:     opt.ACME.Directory,
			Fallback:      opt.ACME.Fallback,
			Contact:       opt.ACME.Contact,
			EAB:           opt.ACME.EAB,
			Slots:         brain,
			Publish:       brain,
			Challenges:    n.challenges,
			OnCertificate: func(zone string) { n.onCertificate(zone) },
			Logger:        opt.Logger,
		})
		if err != nil {
			return nil, err
		}
		n.certs = mgr
		n.wakeFn = mgr.Wake
	}
	tester, reloader := opt.Tester, opt.Reloader
	if tester == nil {
		tester = apply.ExecTester{Binary: opt.Terminator.Binary, MainConf: opt.Terminator.MainConf}
	}
	if reloader == nil {
		switch opt.Terminator.Reload {
		case ReloadSignal:
			if opt.Terminator.PIDFile == "" {
				return nil, errors.New("edge: terminator.reload signal needs terminator.pid_file")
			}
			reloader = apply.SignalReloader{PIDFile: opt.Terminator.PIDFile}
		case ReloadCommand:
			if len(opt.Terminator.Command) == 0 {
				return nil, errors.New("edge: terminator.reload command needs terminator.command")
			}
			reloader = commandReloader(opt.Terminator.Command)
		case ReloadExec:
			reloader = apply.ExecReloader{Binary: opt.Terminator.Binary, MainConf: opt.Terminator.MainConf}
		default:
			return nil, fmt.Errorf("edge: unknown terminator.reload %q", opt.Terminator.Reload)
		}
	}
	n.applier = &apply.Applier{Root: n.files.confRoot, Tester: tester, Reloader: reloader}
	return n, nil
}

// Run brings the node up and serves until ctx is done or a component fails;
// a component's failure is returned (and logged where it happened), never
// lost to shutdown ordering.
func (n *Node) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	errs := make(chan error, 16)
	spawn := func(name string, f func(context.Context) error) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := f(ctx); err != nil && ctx.Err() == nil {
				n.log.Error("component failed; shutting down", "component", name, "err", err)
				errs <- fmt.Errorf("%s: %w", name, err)
				cancel()
			}
		}()
	}
	// firstErr is the component failure that ends Run, if any: checked after
	// every startup step so a node whose sockets failed does not go on to run
	// nginx -t, install anything or poll with a cancelled context, and drained
	// after shutdown so it wins over ctx.Done() whatever the scheduling.
	finish := func() error {
		cancel()
		wg.Wait()
		select {
		case err := <-errs:
			return err
		default:
			return nil
		}
	}

	// 1. Sockets first: nginx may already be running and probing them.
	spawn("decision service", (&decide.Server{Service: n.svc, Path: n.files.decideSock, SocketGroup: n.opt.SocketGroup, Logger: n.opt.Logger}).ListenAndServe)
	spawn("challenge answerer", (&acme.ChallengeServer{Table: n.challenges, Path: n.files.challengeSock, SocketGroup: n.opt.SocketGroup, Logger: n.opt.Logger}).ListenAndServe)
	spawn("clearance page", n.serveClearance)
	spawn("access-log listener", (&rollup.Listener{Path: n.files.logSock, SocketGroup: n.opt.SocketGroup, Handle: func(r rollup.Record) {
		n.logRecords.Add(1) // steering's report-only log progress
		n.agg.Observe(r)
	}, Logger: n.opt.Logger}).Run)
	spawn("window ticker", func(ctx context.Context) error {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				n.agg.Tick()
				// The decision service's periodic sweep, so a lapsed
				// zone-wide flip is retired on a node with no traffic.
				n.svc.Tick()
			}
		}
	})
	if ctx.Err() != nil {
		return finish()
	}

	// 2. The terminator: what it is, and whether a predecessor left an
	// untested generation live. The QUIC host key first: a render with h3
	// names the file and `nginx -t` reads it.
	if err := n.ensureQUICHostKey(); err != nil {
		// Through finish() like every other startup exit, so the components
		// spawned above are cancelled and waited on and their sockets unlinked.
		_ = finish()
		return fmt.Errorf("edge: quic host key: %w", err)
	}
	if term, err := n.prober(ctx, n.opt.Terminator.Binary); err == nil {
		n.mu.Lock()
		n.term, n.termProbed = term, true
		h3 := n.h3Locked()
		n.mu.Unlock()
		n.log.Info("terminator probed", "kind", term.Kind, "version", term.Version, "core", term.Core,
			"tls", term.TLSLibrary, "http_v3_module", term.HTTP3Module, "early_data_capable", term.EarlyDataCapable, "h3", h3.State)
		if h3.Advisory != "" {
			n.log.Warn("terminator HTTP/3 advisory", "advisory", h3.Advisory)
		}
	} else if ctx.Err() == nil {
		n.log.Warn("terminator probe failed; kind, version and HTTP/3 readiness will be missing from reports, and no QUIC is rendered", "err", err)
	}
	n.mu.Lock()
	h3Ready := n.h3Locked().State == api.H3StateReady
	n.mu.Unlock()
	if h3Ready {
		metrics.EdgeH3Ready.Set(1)
	} else {
		metrics.EdgeH3Ready.Set(0)
	}
	if res, err := n.applier.Recover(ctx); err != nil {
		n.log.Error("recovering the live generation failed", "err", err)
		n.record(res, err)
	} else if res.Changed {
		n.log.Warn("recovered an untested generation left by a previous process", "generation", res.Generation, "test_ok", res.TestOK)
		n.record(res, nil)
	}
	if ctx.Err() != nil {
		return finish()
	}

	// 3. Start from disk. The poll is seeded with the cached ETag only when
	// the cached document actually applied; otherwise the first poll fetches
	// it again and the refusal/retry path takes over.
	seed := ""
	if body, etag, ok := n.loadCached(); ok {
		if err := n.acceptDocument(ctx, body, etag, false); err != nil {
			n.log.Error("the cached document did not apply; it will be retried and re-fetched", "etag", etag, "err", err)
		} else {
			seed = etag
			n.log.Info("serving the last accepted document from disk", "etag", etag)
		}
	}
	if ctx.Err() != nil {
		return finish()
	}

	// 4. Poll, report, renew.
	p, err := poll.New(poll.Options{
		BaseURL: strings.TrimRight(n.opt.Brain, "/"), Path: "/api/v1/edge/zones", Token: n.opt.Token, Node: n.opt.Name,
		ETag:   seed,
		Logger: n.opt.Logger, Client: n.pollClient(),
		OnDocument: func(body []byte, etag string) error { return n.acceptDocument(ctx, body, etag, true) },
	})
	if err != nil {
		_ = finish()
		return err
	}
	// Status() reads the poller from other goroutines.
	n.mu.Lock()
	n.poller = p
	n.mu.Unlock()
	// The terminator's liveness, behind /healthz and the report: one sample
	// now, before the status listener and the reporter exist, so the first
	// answer either gives has looked at the pid file; then one a second on a
	// ticker of its own. Never on the report's tick: that comes a whole
	// ReportInterval after start, and then waits on a document retry and on
	// postReport, which a brain that does not answer holds for the client's
	// 30 s timeout.
	if n.opt.Terminator.PIDFile != "" {
		n.sampleTerminator()
		spawn("terminator liveness", func(ctx context.Context) error {
			t := time.NewTicker(time.Second)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-t.C:
					n.sampleTerminator()
				}
			}
		})
	}
	// Steering's start: after the startup above (the terminator probe, the
	// recovery, the cached document's apply), so a slow startup does not use
	// up the 30 s the brain gives an address its speaker has never read; and
	// before the reporter and the status listener exist, so every report
	// carries it and no reader can have read a verdict earlier.
	if n.steer != nil {
		n.steer.markStarted(time.Now())
	}
	spawn("poller", func(ctx context.Context) error { p.Run(ctx); return nil })
	spawn("reporter", n.reportLoop)
	if n.certs != nil {
		spawn("acme", func(ctx context.Context) error {
			err := n.certs.Run(ctx, n.zones)
			if errors.Is(err, context.Canceled) {
				return nil
			}
			return err
		})
	}
	// Steering after start-from-disk, so its first tick sees the document the
	// node serves; it never ends Run (steering.go).
	if n.steer != nil {
		spawn("steering", n.runSteering)
	}
	if n.opt.StatusListen != "" {
		spawn("status listener", n.serveStatus)
	}
	n.log.Info("kapkan edge running", "brain", n.opt.Brain, "node", n.opt.Name, "dry_run", n.opt.DryRun,
		"state_dir", n.opt.StateDir, "sockets_dir", n.opt.SocketsDir, "terminator", n.opt.Terminator.Binary)

	<-ctx.Done()
	return finish()
}

func (n *Node) pollClient() *http.Client {
	// The poll client needs a timeout above the brain's hold; the shared
	// client's 30 s would cut a 25 s hold plus network too close.
	c := *n.http
	c.Timeout = poll.DefaultPollTimeout
	return &c
}

// acceptDocument applies a new document: fast path, persist, render, apply.
func (n *Node) acceptDocument(ctx context.Context, body []byte, etag string, persist bool) error {
	doc, err := edgedoc.Decode(body)
	if err != nil {
		return err
	}
	// Fast path: no file is touched.
	n.svc.SetZones(doc)
	n.rules.SetZones(rollup.ZoneRulesFromDoc(doc))
	names := make([]string, 0, len(doc.Zones))
	for _, z := range doc.Zones {
		names = append(names, z.Name)
	}
	n.agg.SetZones(names)
	n.challenges.SetFanned(doc.ACMEChallenges)
	n.mu.Lock()
	n.doc, n.acceptedETag = doc, etag
	n.pruneWindows(names)
	n.mu.Unlock()
	if persist {
		if err := n.saveCached(body, etag); err != nil {
			n.log.Error("persisting the document failed; a restart with the brain gone would serve the previous one", "err", err)
		}
	}
	reloaded, err := n.renderAndApply(ctx)
	if err == nil {
		n.wakeCerts(reloaded)
	}
	return err
}

// reloadSettle is how long a reloaded terminator gets to bring its new
// workers up before the ACME manager is woken to order for a new zone. A
// variable so tests can shrink it.
var reloadSettle = 2 * time.Second

// wakeCerts asks the ACME manager for a pass now that a document is rendered
// and live: a fresh node's first document, or a zone added later, is issued
// now rather than at the manager's next hourly pass — and only now, because
// the :80 listener that answers the CA's HTTP-01 fetch is part of the render,
// and an order placed before it is live fails its validation and backs off
// for an hour. A reload is asynchronous — the old workers keep answering for
// a moment, and they know nothing of a new zone — so a reloaded terminator
// gets reloadSettle before a CA is asked to fetch from it.
func (n *Node) wakeCerts(reloaded bool) {
	if n.wakeFn == nil {
		return
	}
	if reloaded {
		time.AfterFunc(reloadSettle, n.wakeFn)
		return
	}
	n.wakeFn()
}

// renderAndApply is the slow path: the terminator's configuration from the
// document and the certificates this node holds, read INSIDE the
// serialisation so two callers (the poller, the certificate hook) converge
// on the newest state whatever their order. A failure schedules a local
// retry. It reports whether the terminator was reloaded.
func (n *Node) renderAndApply(ctx context.Context) (reloaded bool, err error) {
	n.renderMu.Lock()
	defer n.renderMu.Unlock()
	n.mu.Lock()
	doc, etag := n.doc, n.acceptedETag
	// QUIC is rendered only on a ready node: module present, quic.h3 not off.
	// A failed probe is unknown and renders none — never a guess (E5.1).
	h3Ready := H3State(n.term, n.termProbed, n.opt.QUIC.H3Off) == api.H3StateReady
	n.mu.Unlock()
	if doc == nil {
		return false, nil
	}
	certs := map[string]render.Cert{}
	if n.certs != nil {
		for _, c := range n.certs.Inventory() {
			// The serial is what makes a renewal a new generation: the paths
			// go through the store's `current` link and never change.
			certs[c.Zone] = render.Cert{Fullchain: c.Fullchain, Key: c.Key, Serial: c.Serial}
		}
	}
	files, info, err := render.RenderDetailed(render.Inputs{Doc: doc, Certs: certs, Node: render.Node{
		DecideSocket: n.files.decideSock, ChallengeSocket: n.files.challengeSock, LogSocket: n.files.logSock,
		ClearanceSocket: n.files.clearanceSock,
		EmptyRoot:       n.files.emptyRoot, DisableIPv6: n.opt.DisableIPv6, OmitCatchAll: n.opt.OmitCatchAll,
		H3Supported: h3Ready, QUICRetry: n.opt.QUIC.Retry, QUICHostKey: n.files.quicHostKey, OmitQUICAnchor: n.opt.QUIC.OmitAnchor,
	}})
	if err != nil {
		err = fmt.Errorf("render: %w", err)
		n.record(apply.Result{}, err)
		n.scheduleRetry()
		return false, err
	}
	res, err := n.applier.Apply(ctx, files)
	n.record(res, err)
	if err != nil {
		if ctx.Err() == nil {
			n.scheduleRetry()
		}
		return false, err
	}
	n.mu.Lock()
	n.renderedDoc, n.renderedETag = doc, etag
	wasDegraded := strings.Join(n.renderedInfo.Degraded, ",")
	n.renderedInfo = info
	n.retryAt, n.retryBackoff = time.Time{}, 0
	n.mu.Unlock()
	if res.Changed {
		n.log.Info("configuration installed", "generation", res.Generation, "reloaded", res.Reloaded, "zones", len(doc.Zones), "h3_zones", len(info.H3Zones), "etag", etag)
	}
	// Once per change of the set, not per render: a node without the module
	// serving a fleet of h3 zones must not warn on every renewal.
	if now := strings.Join(info.Degraded, ","); now != "" && now != wasDegraded {
		n.log.Warn("zones asking for HTTP/3 are served over TCP on this node (no HTTP/3 module, or quic.h3 off); the report names them",
			"zones", info.Degraded, "h3", H3State(n.term, n.termProbed, n.opt.QUIC.H3Off))
	}
	return res.Reloaded, nil
}

// scheduleRetry arms the local retry of a document that did not apply,
// doubling the interval up to RetryMax.
func (n *Node) scheduleRetry() {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.retryBackoff == 0 {
		n.retryBackoff = n.opt.RetryMin
	} else if n.retryBackoff *= 2; n.retryBackoff > n.opt.RetryMax {
		n.retryBackoff = n.opt.RetryMax
	}
	n.retryAt = time.Now().Add(n.retryBackoff)
}

// retryIfDue re-runs the slow path when a refused document's retry is due.
func (n *Node) retryIfDue(ctx context.Context) {
	n.mu.Lock()
	due := !n.retryAt.IsZero() && !time.Now().Before(n.retryAt)
	n.mu.Unlock()
	if !due {
		return
	}
	rctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	reloaded, err := n.renderAndApply(rctx)
	if err != nil && ctx.Err() == nil {
		n.log.Warn("retrying the refused document failed; will retry again", "err", err)
	}
	if err == nil {
		// The retried document may carry a new zone too.
		n.wakeCerts(reloaded)
	}
}

// onCertificate is the ACME manager's hook: a new certificate re-renders.
func (n *Node) onCertificate(zone string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if _, err := n.renderAndApply(ctx); err != nil {
		n.log.Error("re-rendering after a certificate change failed", "zone", zone, "err", err)
	}
}

// zones is what the ACME manager issues and renews: the zones of the
// RENDERED document — what the terminator serves, and therefore answers
// HTTP-01 for. An accepted document that has not (yet) rendered adds nothing
// here; its zones arrive through wakeCerts once it is live.
func (n *Node) zones() []edgedoc.Zone {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.renderedDoc == nil {
		return nil
	}
	out := make([]edgedoc.Zone, len(n.renderedDoc.Zones))
	copy(out, n.renderedDoc.Zones)
	return out
}

// record keeps the last apply result and error. The result is kept only
// when it says something about a generation (a render error carries none).
func (n *Node) record(res apply.Result, err error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if res.Generation != 0 || res.Changed {
		n.last = res
	}
	if err != nil {
		n.lastErr = err.Error()
	} else {
		n.lastErr = ""
	}
}

// loadCached reads the persisted document and its ETag.
func (n *Node) loadCached() ([]byte, string, bool) {
	body, err := os.ReadFile(n.files.docPath)
	if err != nil {
		return nil, "", false
	}
	etag, err := os.ReadFile(n.files.etagPath)
	if err != nil {
		return nil, "", false
	}
	return body, strings.TrimSpace(string(etag)), true
}

// saveCached persists the document and its ETag, each written whole, 0600:
// nothing but this process reads them, and the document may carry material
// later milestones would rather not leave world-readable.
func (n *Node) saveCached(body []byte, etag string) error {
	if err := writeAtomic(n.files.docPath, body); err != nil {
		return err
	}
	return writeAtomic(n.files.etagPath, []byte(etag+"\n"))
}

func writeAtomic(path string, data []byte) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, path)
}

// terminatorAlive reads the pid file and signals 0 to it; nil when no pid
// file is configured (nothing to check).
func (n *Node) terminatorAlive() *bool {
	if n.opt.Terminator.PIDFile == "" {
		return nil
	}
	alive := false
	if raw, err := os.ReadFile(n.opt.Terminator.PIDFile); err == nil {
		if pid, err := strconv.Atoi(strings.TrimSpace(string(raw))); err == nil && pid > 0 {
			alive = syscall.Kill(pid, 0) == nil || errors.Is(syscall.Kill(pid, 0), syscall.EPERM)
		}
	}
	return &alive
}

// sampleTerminator refreshes the liveness verdict /healthz and the report
// carry; the pid file is read and signalled outside n.mu.
func (n *Node) sampleTerminator() {
	alive := n.terminatorAlive()
	n.mu.Lock()
	n.termAlive = alive
	n.mu.Unlock()
}

// buildReport assembles the self-report, untrimmed; report cuts it to the
// brain's body limit.
func (n *Node) buildReport() api.EdgeReport {
	n.mu.Lock()
	rep := api.EdgeReport{
		Version:   buildinfo.Version(),
		DryRun:    n.opt.DryRun,
		ZonesETag: n.renderedETag,
		// The brain ages the steering claim by the node's cadence; rounded up,
		// so an interval under a second (tests) states one.
		ReportIntervalSeconds: int((n.opt.ReportInterval + time.Second - 1) / time.Second),
		Terminator: &api.EdgeReportTerminator{
			Kind: n.term.Kind, Version: n.term.Version,
			Generation: n.last.Generation, TestOK: n.last.TestOK, TestError: n.last.TestError,
			Alive: n.termAlive,
			H3:    n.h3Locked(),
		},
	}
	rep.Zones = n.reportZones(time.Now())
	n.mu.Unlock()
	// Steering's block, from the sampler's own snapshot: SteeringStatus takes
	// its readers' lock only, never n.mu.
	rep.Steering = steerReportOf(n.SteeringStatus(), SteerSpeaker(n.opt.Steering.Consumer), time.Now())
	if n.certs != nil {
		for _, c := range n.certs.Inventory() {
			rep.Certs = append(rep.Certs, api.EdgeReportCert{Zone: c.Zone, NotAfter: c.NotAfter, Issuer: c.Issuer})
		}
		sort.Slice(rep.Certs, func(i, j int) bool { return rep.Certs[i].Zone < rep.Certs[j].Zone })
	}
	return rep
}

// report is the self-report as the brain receives it: built, then cut to
// the body limit.
func (n *Node) report() api.EdgeReport {
	return trimReport(n.buildReport())
}

// trimReport cuts the report down to the brain's body limit, least valuable
// detail first and a little at a time, so the would-be set — the report's
// reason to exist under dry-run — survives longest: first the sources that
// tell nothing (allowed, marked, cleared) go from every zone, uncounted
// (they are not in the set); then every zone's list is halved, the head kept
// (the would-be sources rank first in it), the would-be sources among the
// cut counted; then the terminator's h3 zone-name lists (bare names, the
// least valuable bytes); then certificate entries from the (zone-sorted) tail;
// then zones from their tail — all counted too, so the brain knows what it is
// missing and can say "short", not "nobody". The steering block (E7.4) is
// never cut: it is bounded by construction (under 20 KiB at 64 targets), and
// a verdict the brain shows must be whole.
func trimReport(rep api.EdgeReport) api.EdgeReport {
	fits := func() bool {
		body, err := json.Marshal(rep)
		return err != nil || len(body) <= maxReportBytes
	}
	if fits() {
		return rep
	}
	// The caller's report stays whole: the zones are copied before any is
	// touched, and a shortened source list is a fresh slice — never the
	// caller's array compacted in place — so what the body limit changed can
	// be told from the untrimmed report afterwards.
	rep.Zones = append([]api.EdgeReportZone(nil), rep.Zones...)
	// The sources that tell nothing go first, uncounted: none of them is in
	// the would-be set, so the set is as whole as before and the brain must
	// not call it partial.
	for i := range rep.Zones {
		z := &rep.Zones[i]
		kept := make([]api.EdgeReportSource, 0, len(z.TopSources))
		for _, s := range z.TopSources {
			if telling(s.State) {
				kept = append(kept, s)
			}
		}
		z.TopSources = kept
	}
	for !fits() {
		any := false
		for i := range rep.Zones {
			z := &rep.Zones[i]
			if len(z.TopSources) == 0 {
				continue
			}
			any = true
			keep := len(z.TopSources) / 2
			// Only a would-be source cut is a shortfall of the set: the list
			// is in tier order, so the refused and challenged tail goes first,
			// uncounted, and the would-be head last.
			for _, s := range z.TopSources[keep:] {
				if s.State == api.SourceStateWouldDeny || s.State == api.SourceStateWouldChallenge {
					z.SourcesTruncated++
				}
			}
			z.TopSources = z.TopSources[:keep]
		}
		if !any {
			break
		}
	}
	for i := range rep.Zones {
		if len(rep.Zones[i].TopSources) == 0 {
			rep.Zones[i].TopSources = nil
		}
	}
	// The terminator's h3 name lists grow with the h3 zone count and are the
	// least valuable bytes per entry (bare zone names), so they go before the
	// certificates and the zones section. The Terminator pointer and its H3 are
	// copied first: the caller's report must stay whole.
	if rep.Terminator != nil && rep.Terminator.H3 != nil && (len(rep.Terminator.H3.Serving) > 0 || len(rep.Terminator.H3.Unsupported) > 0) {
		term := *rep.Terminator
		h3 := *term.H3
		term.H3 = &h3
		rep.Terminator = &term
		for (len(h3.Serving) > 0 || len(h3.Unsupported) > 0) && !fits() {
			if n := len(h3.Serving); n > len(h3.Unsupported) {
				drop := max(n/10, 1)
				h3.Serving = h3.Serving[:n-drop]
				h3.ServingTruncated += drop
			} else {
				drop := max(len(h3.Unsupported)/10, 1)
				h3.Unsupported = h3.Unsupported[:len(h3.Unsupported)-drop]
				h3.UnsupportedTruncated += drop
			}
		}
		if len(h3.Serving) == 0 {
			h3.Serving = nil
		}
		if len(h3.Unsupported) == 0 {
			h3.Unsupported = nil
		}
	}
	for len(rep.Certs) > 0 && !fits() {
		drop := len(rep.Certs) / 10
		if drop == 0 {
			drop = 1
		}
		rep.Certs = rep.Certs[:len(rep.Certs)-drop]
		rep.CertsTruncated += drop
	}
	for len(rep.Zones) > 0 && !fits() {
		drop := len(rep.Zones) / 10
		if drop == 0 {
			drop = 1
		}
		rep.Zones = rep.Zones[:len(rep.Zones)-drop]
		rep.ZonesTruncated += drop
	}
	return rep
}

// reportLoop posts the self-report on a fixed cadence; on the same tick it
// samples the UDP :443 listener and retries a refused document when due.
// Best-effort: a report never affects the poll, and the poll — not the
// report — is liveness. The terminator's pid is not sampled here but on
// Run's own one-second ticker: a post the brain does not answer holds this
// loop for the client's timeout.
func (n *Node) reportLoop(ctx context.Context) error {
	t := time.NewTicker(n.opt.ReportInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
			// Sampled here, outside n.mu: h3Locked (on the hot mutex, and
			// behind /healthz) only copies the result.
			listening := udpListeningFn(443)
			n.mu.Lock()
			n.udpListening = listening
			n.mu.Unlock()
			n.retryIfDue(ctx)
			n.postReport(ctx)
		}
	}
}

func (n *Node) postReport(ctx context.Context) {
	raw := n.buildReport()
	rep := trimReport(raw)
	if rep.CertsTruncated > 0 {
		n.log.Warn("self-report certificate list truncated to fit the brain's body limit", "dropped", rep.CertsTruncated)
	}
	if rep.Terminator != nil && rep.Terminator.H3 != nil && (rep.Terminator.H3.ServingTruncated > 0 || rep.Terminator.H3.UnsupportedTruncated > 0) {
		n.log.Warn("self-report HTTP/3 zone lists truncated to fit the brain's body limit", "serving_dropped", rep.Terminator.H3.ServingTruncated, "unsupported_dropped", rep.Terminator.H3.UnsupportedTruncated)
	}
	// Two reasons a would-be set is short, told apart: what the body limit
	// made this report shed is a warning; what the aggregator's per-window
	// bound left out is the flood's size, not a fault, and is said at Debug.
	if shed := shedByLimit(raw, rep); shed > 0 || rep.ZonesTruncated > 0 {
		n.log.Warn("self-report detail shed to fit the brain's body limit; the would-be set is partial", "sources", shed, "zones_dropped", rep.ZonesTruncated)
	}
	if short := shedSources(raw); short > 0 {
		n.log.Debug("would-be sources beyond the per-window bound; the would-be set is partial", "sources", short)
	}
	body, err := json.Marshal(rep)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(n.opt.Brain, "/")+"/api/v1/edge/nodes/"+n.opt.Name+"/report", strings.NewReader(string(body)))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+n.opt.Token)
	resp, err := n.http.Do(req)
	if err != nil {
		if ctx.Err() == nil {
			n.log.Warn("self-report failed", "err", err)
		}
		return
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		// The brain's error body says why (a 403 names a token bound to
		// another node — api.tokens[].node); the operator should not have to
		// guess from a status code.
		n.log.Warn("self-report refused", "status", resp.StatusCode, "body", strings.TrimSpace(string(respBody)))
	}
}

// Status is the node's own view, for /healthz and tests.
type Status struct {
	// Healthy: a tested generation of ours is live and, when a pid file is
	// configured, the terminator is alive. A refused document does not clear
	// it — the previous generation keeps serving — but clears Converged.
	Healthy bool `json:"healthy"`
	// Converged: the last accepted document is the one rendered and live,
	// with no pending error.
	Converged bool `json:"converged"`
	// ZonesETag is the RENDERED document's ETag; AcceptedETag the one the
	// fast path holds. They differ while a document is refused.
	ZonesETag    string    `json:"zones_etag,omitempty"`
	AcceptedETag string    `json:"accepted_etag,omitempty"`
	Zones        int       `json:"zones"`
	Generation   uint64    `json:"generation"`
	TestOK       bool      `json:"test_ok"`
	TestError    string    `json:"test_error,omitempty"`
	LastError    string    `json:"last_error,omitempty"`
	RetryAt      time.Time `json:"retry_at,omitempty"`
	BrainSeen    time.Time `json:"brain_seen,omitempty"`
	DryRun       bool      `json:"dry_run"`
	Terminator   string    `json:"terminator,omitempty"`
	// TerminatorAlive is nil when no pid file is configured.
	TerminatorAlive *bool `json:"terminator_alive,omitempty"`
	// H3 is the node's HTTP/3 readiness — the same object the report carries.
	H3 *api.EdgeReportH3 `json:"h3,omitempty"`
	// Steering is the steering state, read without n.mu; {"enabled":false}
	// when steering is off.
	Steering *SteeringStatus `json:"steering,omitempty"`
}

// Status snapshots the node. Steering is read after n.mu is released: it
// comes from the sampler's own snapshot, never from the hot mutex.
func (n *Node) Status() Status {
	st := n.statusLocked()
	steering := n.SteeringStatus()
	st.Steering = &steering
	return st
}

// statusLocked is Status without steering, under n.mu.
func (n *Node) statusLocked() Status {
	n.mu.Lock()
	defer n.mu.Unlock()
	st := Status{
		ZonesETag: n.renderedETag, AcceptedETag: n.acceptedETag,
		Generation: n.last.Generation, TestOK: n.last.TestOK, TestError: n.last.TestError,
		LastError: n.lastErr, RetryAt: n.retryAt, DryRun: n.opt.DryRun,
		Terminator: strings.TrimSpace(n.term.Kind + " " + n.term.Version), TerminatorAlive: n.termAlive,
		H3: n.h3Locked(),
	}
	st.Healthy = n.last.Generation != 0 && n.doc != nil && (n.opt.Terminator.PIDFile == "" || (n.termAlive != nil && *n.termAlive))
	st.Converged = st.Healthy && n.lastErr == "" && n.renderedETag == n.acceptedETag
	if n.doc != nil {
		st.Zones = len(n.doc.Zones)
	}
	if n.poller != nil {
		st.BrainSeen = n.poller.LastOK()
	}
	return st
}

// h3Locked is the node's HTTP/3 readiness from the probe and quic.h3, as the
// report and /healthz carry it. n.mu held.
func (n *Node) h3Locked() *api.EdgeReportH3 {
	h := &api.EdgeReportH3{State: H3State(n.term, n.termProbed, n.opt.QUIC.H3Off)}
	if n.termProbed {
		h.Module, h.TLSLibrary, h.EarlyDataCapable = n.term.HTTP3Module, n.term.TLSLibrary, n.term.EarlyDataCapable
		h.Advisory = n.term.Advisory()
	}
	h.Serving = append([]string(nil), n.renderedInfo.H3Zones...)
	h.Unsupported = append([]string(nil), n.renderedInfo.Degraded...)
	if len(h.Serving) > 0 {
		// The local half of "is HTTP/3 reachable?": the last sample reportLoop
		// took outside the lock (nil until the first, so a reload still binding
		// its sockets shows nothing until the next report).
		h.Listening = n.udpListening
	}
	return h
}

// H3State is the readiness the renderer keys on: ready only when the probe
// found the HTTP/3 module and the node's switch is not off. A node switched
// off is node_off whatever its binary; a failed probe is unknown, and the
// renderer treats unknown as no_module — it never guesses about a binary it
// could not ask.
func H3State(term apply.Terminator, probed, off bool) string {
	switch {
	case off:
		return api.H3StateNodeOff
	case !probed:
		return api.H3StateUnknown
	case !term.HTTP3Module:
		return api.H3StateNoModule
	}
	return api.H3StateReady
}

// StatusAddr is the address the status listener bound, "" until it has.
func (n *Node) StatusAddr() string {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.statusAddr
}

// statusHandler serves /healthz (200 when Status().Healthy, 503 otherwise,
// the status as JSON either way), /metrics and /steer (steering.go). Every
// route is GET (HEAD served as GET); the mux answers 405 to any other method,
// so nothing here writes.
func (n *Node) statusHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		st := n.Status()
		w.Header().Set("Content-Type", "application/json")
		if !st.Healthy {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.Handle("GET /metrics", promhttp.Handler())
	mux.HandleFunc("GET /steer", n.serveSteer)
	return mux
}

// serveStatus exposes the status handler on StatusListen.
func (n *Node) serveStatus(ctx context.Context) error {
	ln, err := net.Listen("tcp", n.opt.StatusListen)
	if err != nil {
		return err
	}
	n.mu.Lock()
	n.statusAddr = ln.Addr().String()
	n.mu.Unlock()
	srv := &http.Server{Handler: n.statusHandler(), ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
