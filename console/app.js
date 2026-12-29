/* app.js — shell, routing, polling, state. Boots after all modules load.
   Data comes from the real same-origin /api/v1 endpoints via the api.js
   adapter: the synchronous getters read its cache, refreshed each 3s poll. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h, API = w.API, V = w.Views, Theme = w.KapkanTheme;

  /* The console's sections: the pill bar in the top bar, Settings behind the
     gear. A section with more than one view shows them as tabs in its head
     (views.js viewHead asks V.section() for them). `views[0]` is where a
     section opens the first time; after that it reopens on the tab the
     operator left it on. */
  var SECTIONS = [
    { id: "overview", key: "nav.overview", icon: "grid", views: ["overview"] },
    /* the attack page is Attacks' own: the section stays lit on it, but it is
       a page you open, not a tab */
    { id: "attacks", key: "nav.attacks", icon: "activity", views: ["attacks"], pages: ["attack"], count: "attacks" },
    /* one page: what is in effect, the manual mitigation, the packet filters
       and the history are all on it */
    { id: "mitigation", key: "nav.bans", icon: "ban", views: ["bans"], count: "bans" },
    { id: "hosts", key: "nav.hosts", icon: "server", views: ["hosts"] },
    { id: "traffic", key: "nav.traffic", icon: "chart", views: ["traffic"] },
    { id: "edge", key: "nav.edge", icon: "globe", views: ["edge", "edgenodes"] },
    { id: "settings", key: "nav.settings", icon: "settings", views: ["settings", "hostgroups"], gear: true }
  ];
  /* a view's tab label, where its section has tabs */
  var TAB_KEY = { edge: "nav.edge", edgenodes: "nav.edgenodes", settings: "tab.settings", hostgroups: "nav.hostgroups" };
  /* Views a deployment may not have: the edge zones and their request filters
     only where edge nodes front zones (edge_nodes_total) — a deployment
     without them must not carry a permanently-empty section. A section whose
     views are all gated off leaves the bar. */
  var VIEW_GATE = {
    edge: function (s) { return s.edge_nodes_total > 0; },
    edgenodes: function (s) { return s.edge_nodes_total > 0; }
  };
  /* the phone's tab bar holds four places; the rest are under More */
  var PHONE_BAR = ["overview", "attacks", "mitigation"];
  var WINDOW = 60;
  /* the Overview's inbound chart: fifteen minutes of 3s polls */
  var OV_WINDOW = 300;
  /* the Hosts table's chart: fifteen minutes in thirty-second buckets */
  var HOST_BUCKET_MS = 30000, HOST_BUCKETS = 30;
  /* the Hosts table shows this many rows, and this many more per click */
  var HOST_PAGE = 50;

  /* The Edge view's tenant filter survives a reload of the page but not the
     browser session: it narrows what an operator is LOOKING at, and a filter
     silently still in force a week later is how a zone goes unwatched.
     sessionStorage may throw (a locked-down profile), so every access is
     guarded and an unreadable store simply means "no filter". */
  var TENANT_KEY = "kapkan.edgeTenant";
  function savedTenant() { try { return sessionStorage.getItem(TENANT_KEY) || ""; } catch (e) { return ""; } }

  var state = {
    view: "overview",
    role: "viewer", /* least privilege until /status reports the caller's role */
    /* did the last poll reach the engine? Until one does, the top bar shows
       "no connection" rather than a duty light for a mode it has not read. */
    online: false,
    /* when a poll last reached the engine (ms): the clock in the bar shows
       this, not the moment the bar happened to be redrawn */
    lastPollAt: 0,
    /* the tab each section was left on */
    lastTab: {},
    moreOpen: false,
    /* the Hosts table: direction, the unit it is ranked and drawn in, the
       search, and how many rows it shows */
    hostDir: "incoming",
    hostMetric: "pps",
    hostQ: "",
    hostShown: HOST_PAGE,
    filters: { scope: "", dir: "", type: "", group: "", prot: "", q: "" },
    /* the attack page: which attack (K.atk.key), and the unit of its chart —
       null is the attack's own metric, until the operator picks another */
    attackKey: null,
    /* the host the page's address names: the row last opened in Hosts */
    hostKey: null,
    atkMetric: null,
    expanded: new Set(),
    buf: { attacks: [], bans: [], hosts: [], inAttack: [], hostT: {}, hostPps: {}, hostMbps: {},
      ovIn: [], ovInPps: [], ovOut: [], ovOutPps: [], ovT: [], ovHot: [],
      /* per attack: fifteen minutes of timestamped samples of its own rates,
         for the Attacks rows and the attack page (see trackAttacks) */
      atk: {},
      /* per host: fifteen minutes of its traffic in buckets (see trackHosts) */
      hostHist: {}, hostBucketMs: HOST_BUCKET_MS, hostBuckets: HOST_BUCKETS },
    /* the Overview chart's unit: "bps" or "pps" */
    ovUnit: "bps",
    traffic: { key: null, available: false, points: [], loading: false, fetchedAt: 0 },
    /* scrubbing nodes — fetched on demand with a freshness guard, NOT in the
       3s poll: liveness moves at stale_after (15s) pace and the endpoint walks
       the ban table, so refreshing it with the firehose buys nothing */
    /* the open temporary links, for Settings: same on-demand shape as nodes */
    shares: { loading: false, fetchedAt: 0, list: [] },
    nodes: { loading: false, fetchedAt: 0, ok: false, forbidden: false, total: 0, staleAfter: 15, list: [] },
    /* edge zones status (E4.5) — the same on-demand + freshness-guard shape:
       it merges the nodes' last ten-second windows, so a 10s refresh is the
       data's own pace */
    /* `skew` is the brain's clock minus the browser's, as of the last read: the
       lever's countdown is a brain-stamped interval and is rendered against it */
    edge: { loading: false, fetchedAt: 0, stale: false, skew: 0, ok: false, forbidden: false, nodesAlive: 0, nodesReporting: 0, zonesTruncated: 0, zones: [] },
    /* the edge-node inventory (E6.7), fetched on its own guard and read by
       BOTH edge views: the Edge nodes table renders all of it, the Edge
       view's HTTP/3 cell only each node's terminator.h3. Unscoped-only, so
       `forbidden` is a first-class state rather than an error. */
    edgeInv: { loading: false, fetchedAt: 0, ok: false, forbidden: false, total: 0, staleAfter: 15, list: [], unbound: [], advice: [], unreadAfter: 30 },
    /* which tenant's zones the Edge view shows; "" is every tenant */
    edgeTenant: savedTenant(),
    /* one zone's stored history (E6.7): opened by clicking a zone row, closed
       by clicking it again. Same on-demand + freshness-guard shape as the
       status above, and for a stronger reason — these reads hit ClickHouse and
       the windows behind them are ten seconds long, so joining the 3s poll
       would buy nothing and cost a query every three seconds. */
    /* seq is the read that owns this state: only the newest may write it (see
       loadEdgeHistory), so a zone switch cannot be captioned by the answer to
       the zone before it. */
    edgeHist: { zone: null, range: "1h", key: "", loading: false, fetchedAt: 0, seq: 0,
      ok: false, forbidden: false, notFound: false, available: false, stepSeconds: 0, points: [],
      srcOk: false, srcAvailable: false, sources: [] },
    /* the fleet's events, last 24h — unscoped tokens only (they name nodes);
       absent when the kapkan is older than the endpoint */
    edgeEvents: { loading: false, fetchedAt: 0, ok: false, forbidden: false, absent: false, available: false, events: [] },
    last: { rung: -1 }
  };

  /* The history card's ranges: the period and the bucket asked for it. The
     brain may RAISE the step (a range holds at most 5000 buckets) or cap it at
     a day, so the response's step_seconds — not this one — is what the buckets
     were built with. views2.js renders the switch from the same three ids. */
  var EDGE_RANGES = {
    "1h":  { seconds: 3600,   step: 60 },
    "24h": { seconds: 86400,  step: 600 },
    "7d":  { seconds: 604800, step: 3600 }
  };
  var EDGE_EVENTS_SECONDS = 86400;

  /* ---------- buffers ---------- */
  /* `at` is the poll's time. The boot-time prefill passes none: it repeats the
     first answer so the sparklines start full, and the Overview's traffic
     chart, which draws real time, must not take those copies for history. */
  function pushBuf(at) {
    var s = API.getStatus(), agg = API.aggregate(), hostsData = API.getHosts().hosts;
    var b = state.buf;
    push(b.attacks, s.active_attacks); push(b.bans, s.active_bans);
    push(b.hosts, hostsData.length); push(b.inAttack, s.active_attacks > 0);
    if (at) {
      pushOv(b.ovIn, agg.in_mbps); pushOv(b.ovInPps, agg.in_pps);
      pushOv(b.ovOut, agg.out_mbps); pushOv(b.ovOutPps, agg.out_pps);
      pushOv(b.ovT, at); pushOv(b.ovHot, s.active_attacks > 0);
    }
    hostsData.forEach(function (host) {
      /* when: 0 for a boot-time copy, which no chart may take for history */
      push(b.hostT[host.target] || (b.hostT[host.target] = []), at || 0);
      if (!b.hostPps[host.target]) b.hostPps[host.target] = [];
      push(b.hostPps[host.target], host.rates.pps);
      if (!b.hostMbps[host.target]) b.hostMbps[host.target] = [];
      push(b.hostMbps[host.target], host.rates.mbps);
    });
    if (at) { trackAttacks(at); trackHosts(at, hostsData); }
  }
  /* Per host, fifteen minutes of its own traffic in thirty-second buckets,
     both directions and the three totals: what the Hosts table draws and
     ranks by. A bucket is the mean of the polls that fell in it and says
     whether the host was attacked, per direction, in any of them; a gap in
     the polls is a missing bucket, not a zero. A host absent from the
     snapshots for the whole window is forgotten. */
  function trackHosts(at, hostsData) {
    var hist = state.buf.hostHist, slot = Math.floor(at / HOST_BUCKET_MS), hot = {};
    /* the newest bucket is the last poll's, so the chart's right edge does
       not step a slot ahead of the data between two polls */
    state.buf.hostSlot = slot;
    API.getAttacks().active.forEach(function (a) {
      if (a.scope !== "group") hot[a.target + (a.direction === "outgoing" ? "|out" : "|in")] = true;
    });
    hostsData.forEach(function (x) {
      var e = hist[x.target] || (hist[x.target] = { slot: slot, n: 0, sum: [0, 0, 0, 0, 0, 0], hotIn: false, hotOut: false, done: [] });
      if (e.slot !== slot) { closeBucket(e); e.slot = slot; }
      var r = x.rates || {}, o = x.out_rates || {};
      e.sum[0] += r.pps || 0; e.sum[1] += r.mbps || 0; e.sum[2] += r.flows_per_sec || 0;
      e.sum[3] += o.pps || 0; e.sum[4] += o.mbps || 0; e.sum[5] += o.flows_per_sec || 0;
      e.n++;
      if (hot[x.target + "|in"]) e.hotIn = true;
      if (hot[x.target + "|out"]) e.hotOut = true;
    });
    Object.keys(hist).forEach(function (k) { if (slot - hist[k].slot >= HOST_BUCKETS) delete hist[k]; });
  }
  function closeBucket(e) {
    if (e.n) e.done.push({ slot: e.slot, v: e.sum.map(function (s) { return s / e.n; }), hotIn: e.hotIn, hotOut: e.hotOut });
    if (e.done.length > HOST_BUCKETS) e.done.shift();
    e.n = 0; e.sum = [0, 0, 0, 0, 0, 0]; e.hotIn = false; e.hotOut = false;
  }
  /* Per attack (K.atk.key), fifteen minutes of timestamped samples of its own
     rates: what the Attacks rows and the attack page draw. The engine re-reads
     a live attack's rates on every request, so these move with the attack. v
     is the metric that fired; pps, mbps and fps are the totals. A buffer
     starts when the attack is first seen, stops when it ends, and is dropped
     once the attack has left the recent list. */
  var ATK_WINDOW = 300;
  var ATK_FIELDS = ["t", "v", "pps", "mbps", "fps"];
  function trackAttacks(at) {
    var b = state.buf, atks = API.getAttacks(), keep = {};
    atks.active.concat(atks.recent).forEach(function (a) { keep[K.atk.key(a)] = true; });
    Object.keys(b.atk).forEach(function (k) { if (!keep[k]) delete b.atk[k]; });
    atks.active.forEach(function (a) {
      var k = K.atk.key(a), buf = b.atk[k] || (b.atk[k] = seedAttack(a)), r = a.rates || {};
      buf.t.push(at); buf.v.push(a.rate || 0); buf.pps.push(r.pps || 0); buf.mbps.push(r.mbps || 0); buf.fps.push(r.flows_per_sec || 0);
      if (buf.t.length > ATK_WINDOW) ATK_FIELDS.forEach(function (f) { buf[f].shift(); });
    });
  }
  /* An inbound attack on a host starts with the host's last minutes from the
     per-host buffers, so its chart shows what came before it. The boot
     prefill's copies carry no time and are skipped, and so is anything older
     than five minutes, kept from before the host went quiet; the newest host
     sample is this poll's own and is left to the attack. Only pps and mbps are
     kept per host, so a metric of its own (a protocol's, flows) starts at the
     attack. */
  function seedAttack(a) {
    var buf = { t: [], v: [], pps: [], mbps: [], fps: [] };
    if (a.scope === "group" || a.direction === "outgoing") return buf;
    var b = state.buf, pp = b.hostPps[a.target] || [], mb = b.hostMbps[a.target] || [], times = b.hostT[a.target] || [];
    for (var i = 0; i < times.length - 1; i++) {
      if (!times[i] || times[times.length - 1] - times[i] > 300000) continue;
      var p = pp[i], m = mb[i];
      buf.t.push(times[i]);
      buf.pps.push(p); buf.mbps.push(m); buf.fps.push(null);
      buf.v.push(a.metric === "pps" ? p : a.metric === "mbps" ? m : null);
    }
    return buf;
  }
  function push(arr, v) { arr.push(v); if (arr.length > WINDOW) arr.shift(); }
  function pushOv(arr, v) { arr.push(v); if (arr.length > OV_WINDOW) arr.shift(); }
  function prefill() { for (var i = 0; i < 24; i++) pushBuf(null); }

  /* ---------- posture ---------- */
  function derivePosture(attacks) {
    var a = attacks.active[0];
    if (!a) return "calm";
    return a.escalation_step >= 1 ? "mitigating" : "attack";
  }

  /* ---------- ctx ---------- */
  function buildCtx() {
    var status = API.getStatus(), attacks = API.getAttacks(), hosts = API.getHosts().hosts,
        bans = API.getBans(), groups = API.getHostgroups(), networks = API.getNetworks(), agg = API.aggregate();
    return {
      status: status, attacks: attacks, hosts: hosts, bans: bans, groups: groups, networks: networks,
      agg: agg, buf: state.buf, posture: derivePosture(attacks), dryRun: status.dry_run, role: state.role, online: state.online,
      state: state, actions: actions
    };
  }

  /* ---------- sections ---------- */
  function sectionOf(view) {
    for (var i = 0; i < SECTIONS.length; i++) {
      var sec = SECTIONS[i];
      if (sec.views.indexOf(view) >= 0 || (sec.pages && sec.pages.indexOf(view) >= 0)) return sec;
    }
    return SECTIONS[0];
  }
  function sectionById(id) {
    for (var i = 0; i < SECTIONS.length; i++) if (SECTIONS[i].id === id) return SECTIONS[i];
    return SECTIONS[0];
  }
  /* A gated view shows once /status says the deployment has it — and is never
     hidden out from under the operator who is LOOKING at it. Before the first
     /status answer the status is empty and gated views stay hidden, so a
     zero-node deployment never sees them flash. */
  function viewShown(view, status) {
    var gate = VIEW_GATE[view];
    return !gate || state.view === view || !!(status && gate(status));
  }
  function sectionViews(sec, status) {
    return sec.views.filter(function (v) { return viewShown(v, status); });
  }
  /* the operator's choice of language and theme live in Settings; the bar
     keeps only a quick night/paper switch */
  function themeLabel() { return I.t(Theme.effective() === "paper" ? "theme.toNight" : "theme.toPaper"); }

  /* The head of a sectioned view: the section's name, and its tabs while it
     has more than one view to show. views.js viewHead calls this through
     V.section; null leaves the view's own title alone. Each view renders its
     own copy, so arrow-key focus lands on the copy in the new view. */
  function sectionHead() {
    var sec = sectionOf(state.view), status = API.getStatus();
    var shown = sectionViews(sec, status);
    if (shown.length < 2) return null;
    var tabs = h("div", { class: "seg seg--tabs", attrs: { role: "tablist", "aria-label": I.t(sec.key) } }, shown.map(function (v, i) {
      var on = v === state.view;
      return h("button", {
        class: "seg__btn" + (on ? " is-on" : ""),
        attrs: { type: "button", role: "tab", "aria-selected": String(on), "aria-controls": "view-" + v, tabindex: on ? "0" : "-1" },
        dataset: { view: v },
        text: I.t(TAB_KEY[v]),
        onclick: function () { actions.setView(v); },
        onkeydown: function (e) {
          var step = e.key === "ArrowRight" ? 1 : e.key === "ArrowLeft" ? -1 : 0;
          if (!step) return;
          e.preventDefault();
          var next = shown[(i + step + shown.length) % shown.length];
          actions.setView(next);
          var t = document.querySelector('#view-' + next + ' [role="tab"][data-view="' + next + '"]');
          if (t) t.focus();
        }
      });
    }));
    return { title: I.t(sec.key), tabs: tabs };
  }
  V.section = sectionHead;

  /* ---------- shell (built once / on locale change) ---------- */
  function buildShell() {
    var brand = document.getElementById("brand");
    K.clear(document.getElementById("brandMark")).appendChild(w.icon("brandmark"));
    K.clear(document.getElementById("brandName")).appendChild(w.icon("wordmark"));
    brand.setAttribute("aria-label", I.t("nav.home"));
    brand.onclick = function () { actions.setSection("overview"); };

    /* the section pills; data-view is the view each opens first, so a
       script driving the console can open a view by its id */
    var nav = K.clear(document.getElementById("nav"));
    nav.setAttribute("aria-label", I.t("nav.label"));
    SECTIONS.forEach(function (sec) {
      if (sec.gear) return;
      var countEl = sec.count ? h("span", { class: "nav__count", dataset: { count: sec.count }, attrs: { hidden: "" }, text: "0" }) : null;
      var btn = h("button", { class: "nav__item", attrs: { type: "button" }, dataset: { view: sec.views[0], section: sec.id },
        onclick: function () { actions.setSection(sec.id); } },
        [h("span", { text: I.t(sec.key) }), countEl]);
      if (!sectionViews(sec, API.getStatus()).length) btn.hidden = true;
      nav.appendChild(btn);
    });

    var tb = K.clear(document.getElementById("themeBtn"));
    tb.appendChild(w.icon(Theme.effective() === "paper" ? "sun" : "moon"));
    tb.setAttribute("aria-label", themeLabel()); tb.title = themeLabel();
    tb.onclick = function () { actions.setTheme(Theme.effective() === "paper" ? "night" : "paper"); };

    /* operator-only (visibility set per poll from the role) */
    var rb = K.clear(document.getElementById("reloadBtn"));
    rb.appendChild(w.icon("refresh"));
    rb.setAttribute("aria-label", I.t("btn.reload")); rb.title = I.t("btn.reload.title");
    rb.onclick = function (e) { actions.reload(e.currentTarget); };

    var gb = K.clear(document.getElementById("gearBtn"));
    gb.appendChild(w.icon("settings"));
    gb.setAttribute("aria-label", I.t("nav.settings")); gb.title = I.t("nav.settings");
    gb.onclick = function () { actions.setSection("settings"); };

    buildTabbar();
    markActive();
  }

  /* The phone's bar (below 900px): Overview, Attacks, Mitigation, and More for
     the rest, opened as a sheet above it. */
  function buildTabbar() {
    var bar = K.clear(document.getElementById("tabbar"));
    bar.setAttribute("aria-label", I.t("nav.label"));
    state.moreOpen = false;
    function item(icon, label, extra) {
      var kids = [w.icon(icon)];
      if (extra) kids.push(extra);
      return [h("span", { class: "tabbar__icon" }, kids), h("span", { text: label })];
    }
    PHONE_BAR.forEach(function (id) {
      var sec = sectionById(id);
      var count = sec.count === "attacks" ? h("span", { class: "tabbar__count", attrs: { hidden: "" }, text: "0" }) : null;
      bar.appendChild(h("button", { class: "tabbar__item", attrs: { type: "button" }, dataset: { section: id },
        onclick: function () { actions.setSection(id); } }, item(sec.icon, I.t(sec.key), count)));
    });
    var moreItems = SECTIONS.filter(function (s) { return PHONE_BAR.indexOf(s.id) < 0; }).map(function (sec) {
      var it = h("button", { class: "more-pop__item", attrs: { type: "button" }, dataset: { section: sec.id },
        onclick: function () { actions.setSection(sec.id); } }, [w.icon(sec.icon), h("span", { text: I.t(sec.key) })]);
      /* gated like the pills: before the first /status nothing gated shows */
      if (!sectionViews(sec, API.getStatus()).length) it.hidden = true;
      return it;
    });
    var pop = h("div", { class: "more-pop", id: "morePop", attrs: { hidden: "" } }, moreItems);
    var more = h("button", { class: "tabbar__item", id: "moreBtn", attrs: { type: "button", "aria-haspopup": "true", "aria-expanded": "false", "aria-controls": "morePop" },
      onclick: function (e) { e.stopPropagation(); setMore(!state.moreOpen); } }, item("more", I.t("nav.more")));
    bar.appendChild(more);
    bar.appendChild(pop);
  }
  function setMore(open) {
    state.moreOpen = open;
    var pop = document.getElementById("morePop"), btn = document.getElementById("moreBtn");
    if (!pop || !btn) return;
    pop.hidden = !open;
    btn.setAttribute("aria-expanded", String(open));
  }

  /* ---------- dynamic topbar (every poll) ---------- */
  function renderShellDynamic(ctx) {
    var s = ctx.status;
    /* What is happening, then the mode. With no connection neither can be
       claimed: "no connection" takes the posture's place and the watch-only
       chip goes, since the mode it names has not been read. */
    K.mount(document.getElementById("posturePill"), ctx.online
      ? K.postureChip(ctx.posture, function () { actions.setSection("attacks"); })
      : K.offlineChip());
    /* the chip opens Settings on the tab that explains the mode, whichever
       tab of Settings was open last */
    K.mount(document.getElementById("modeBadge"), ctx.online && s.dry_run
      ? K.watchChip(function () { actions.setView("settings"); document.getElementById("main").scrollTop = 0; })
      : []);

    /* A lost engine, its return and a change of mode are said aloud. The chips
       that show them are redrawn on every poll, so they are not a live region
       themselves; the first draw only records where things stand. */
    var now = { online: !!ctx.online, dry: !!s.dry_run }, was = state.last.shell, said = [];
    if (was) {
      if (was.online !== now.online) said.push(I.t(now.online ? "live.back" : "duty.offline"));
      if (now.online && was.dry !== now.dry) said.push(I.t("se.mode") + ": " + I.t(now.dry ? "mode.dryrun" : "mode.live"));
      if (said.length) announce(said.join(". "));
    }
    state.last.shell = now;

    /* the clock is the time of the last good poll; with no connection the dot
       greys and the time stays where the data stopped */
    var live = document.getElementById("liveInd");
    live.classList.toggle("is-down", !ctx.online);
    if (state.lastPollAt) document.getElementById("lastUpdated").textContent = I.time(new Date(state.lastPollAt));
    var stamp = document.getElementById("lastUpdated").textContent;
    live.querySelector(".live__txt").textContent = I.t(ctx.online ? "live.label" : "duty.offline");
    live.title = I.t(ctx.online ? "live.title" : "live.title.down", { t: stamp });

    /* section counts: attacks in the alarm tint, mitigations in neutral */
    /* Mitigation counts the bans that mitigate: a ladder's alert rung holds a
       ban with no method, which drops nothing (the Overview shows those as
       unprotected) */
    var mitigating = API.getBans().active.filter(function (b) { return b.method && b.method !== "none"; }).length;
    var counts = { attacks: s.active_attacks || 0, bans: mitigating };
    /* only the section counters: the Overview's cards use the same look */
    document.querySelectorAll(".nav__count[data-count]").forEach(function (el) {
      var v = counts[el.dataset.count];
      el.textContent = I.num(v);
      el.classList.toggle("is-hot", el.dataset.count === "attacks" && v > 0);
      el.hidden = !(v > 0);
    });
    document.querySelectorAll(".tabbar__count").forEach(function (el) {
      el.textContent = I.num(counts.attacks);
      el.hidden = !(counts.attacks > 0);
    });

    /* gated sections leave the bar (and the More sheet) while they have
       nothing to show */
    SECTIONS.forEach(function (sec) {
      var shown = sectionViews(sec, s).length > 0;
      document.querySelectorAll('[data-section="' + sec.id + '"]').forEach(function (el) { el.hidden = !shown; });
    });

    document.getElementById("reloadBtn").hidden = ctx.role !== "operator";
  }

  /* ---------- update-available banner (opt-in update check) ---------- */
  /* Dismissal is keyed by the latest version, so dismissing v1.3.0 hides it
     until a DIFFERENT version appears (then the banner returns). Persisted in
     localStorage so a reload does not re-nag. */
  var UPD_DISMISS_KEY = "kapkan.updateDismissed";
  function renderUpdateBanner(ctx) {
    var slot = document.getElementById("updateBanner");
    if (!slot) return;
    var s = ctx.status;
    var dismissed = false;
    try { dismissed = localStorage.getItem(UPD_DISMISS_KEY) === s.latest_version; } catch (e) {}
    if (!s.update_available || !s.latest_version || dismissed) {
      K.clear(slot); slot.hidden = true; return;
    }
    slot.hidden = false;
    var sec = !!s.latest_is_security;
    var children = [
      w.icon(sec ? "alert" : "bell"),
      h("span", { class: "banner__txt", text: I.t(sec ? "update.banner.security" : "update.banner", { version: s.latest_version }) })
    ];
    if (s.latest_url) {
      children.push(h("a", { class: "btn btn--ghost btn--sm", href: s.latest_url, target: "_blank", rel: "noopener", text: I.t("update.view") }));
    }
    children.push(h("button", {
      class: "icon-btn icon-btn--sm", "aria-label": I.t("update.dismiss"),
      onclick: function () {
        try { localStorage.setItem(UPD_DISMISS_KEY, s.latest_version); } catch (e) {}
        renderUpdateBanner(ctx);
      }
    }, w.icon("x")));
    K.mount(slot, h("div", { class: "banner " + (sec ? "banner--error" : "banner--info") }, children));
  }

  /* ---------- view render ---------- */
  function renderView(ctx) {
    ctx = ctx || buildCtx();
    markActive();
    var root = document.getElementById("view-" + state.view);
    var fn = V[state.view];
    if (fn) fn(root, ctx);
  }
  /* which view is shown, and which section control says so */
  function markActive() {
    var cur = sectionOf(state.view);
    SECTIONS.forEach(function (sec) {
      var on = sec === cur;
      sec.views.concat(sec.pages || []).forEach(function (v) {
        var view = document.getElementById("view-" + v);
        if (view) view.hidden = (state.view !== v);
      });
      document.querySelectorAll('.nav__item[data-section="' + sec.id + '"], .tabbar__item[data-section="' + sec.id + '"], .more-pop__item[data-section="' + sec.id + '"]').forEach(function (el) {
        el.classList.toggle("is-active", on);
        if (on) el.setAttribute("aria-current", "page"); else el.removeAttribute("aria-current");
      });
    });
    var gear = document.getElementById("gearBtn");
    gear.classList.toggle("is-active", cur.gear === true);
    if (cur.gear) gear.setAttribute("aria-current", "page"); else gear.removeAttribute("aria-current");
    /* More lights up for whichever section it holds */
    var more = document.getElementById("moreBtn");
    if (more) more.classList.toggle("is-active", PHONE_BAR.indexOf(cur.id) < 0);
  }

  /* ---------- addresses ----------
     Every view, attack and host has its own address, in the fragment: the page
     is one file, and what follows "#" is never sent to a server or a proxy's
     log. An attack's part is the engine's id for it, taken as it is. */
  var PATH = { overview: "", attacks: "attacks", attack: "attacks", bans: "mitigation", hosts: "hosts", traffic: "traffic",
    edge: "sites", edgenodes: "request-filters", settings: "settings", hostgroups: "settings/hostgroups" };
  function addressOf() {
    var v = state.view, tail = v === "attack" ? state.attackKey : v === "hosts" ? state.hostKey : null;
    return "#/" + PATH[v] + (tail ? "/" + tail : "");
  }
  /* the view an address names, and the attack or host in it; null when it names
     nothing this console has */
  function readAddress() {
    var p = w.location.hash.replace(/^#\/?/, "");
    try { p = decodeURIComponent(p); } catch (e) {}
    p = p.replace(/\/+$/, "");
    if (p.indexOf("attacks/") === 0) return K.atk.parseId(p.slice(8)) ? { view: "attack", key: p.slice(8) } : null;
    if (p.indexOf("hosts/") === 0) return K.atk.isAddr(p.slice(6)) ? { view: "hosts", key: K.canonIP(p.slice(6)) } : null;
    for (var v in PATH) if (PATH[v] === p) return { view: v, key: null };
    return null;
  }
  /* Put the page's address in the bar: a new entry for Back when the operator
     goes somewhere, in place when only the address needs correcting. */
  function writeAddress(replace) {
    var a = addressOf();
    if (w.location.hash !== a) w.history[replace ? "replaceState" : "pushState"](null, "", a);
    var sec = sectionOf(state.view), what = null;
    if (state.view === "attack") what = (K.atk.parseId(state.attackKey) || {}).target;
    else if (state.view === "hosts") what = state.hostKey;
    document.title = (what || I.t(sec.key)) + " — Kapkan";
  }
  /* Show what the address names: at start, on Back and Forward, and when it is
     edited by hand. */
  function followAddress() {
    var to = readAddress() || { view: "overview", key: null };
    /* an address can name a section this deployment does not have */
    var gate = VIEW_GATE[to.view];
    if (gate && state.lastPollAt && !gate(API.getStatus())) to = { view: "overview", key: null };
    if (to.view === "attack") showAttack(to.key);
    if (to.view === "hosts" && to.key && to.key !== state.hostKey) {
      state.hostKey = to.key;
      state.expanded.add("host:" + to.key);
      state.hostQ = to.key; state.hostShown = HOST_PAGE;
    } else if (to.view === "hosts" && !to.key) state.hostKey = null;
    state.view = to.view;
    state.lastTab[sectionOf(to.view).id] = to.view;
    writeAddress(true);
  }
  function showAttack(key) {
    if (state.attackKey === key) return;
    state.attackKey = key;
    state.atkMetric = null;
    state.expanded.forEach(function (k) { if (k === "atk:flows" || k.indexOf("atk:src:") === 0) state.expanded.delete(k); });
  }

  /* ---------- live region ---------- */
  function announce(msg) { var r = document.getElementById("liveRegion"); r.textContent = ""; setTimeout(function () { r.textContent = msg; }, 60); }
  function announceRung(ctx) {
    var a = ctx.attacks.active[0];
    var rung = a ? a.escalation_step : -1;
    if (rung === state.last.rung) return;
    if (a) {
      if (state.last.rung < 0) announce(I.t("posture.attack") + ": " + (a.scope === "group" ? a.group : a.target) + " — " + I.label("attackType", a.classification.type));
      else if (rung > 0 && a.escalation[rung]) announce(I.label("action", a.escalation[rung].action) + " — " + (a.target || a.group));
    }
    state.last.rung = rung;
  }

  /* ---------- actions ---------- */
  /* Focus for a view that has just been opened: its chosen tab, else its
     heading (every view's h1 takes focus from script, not from Tab). */
  function focusView(v) {
    var root = document.getElementById("view-" + v);
    var t = root && (root.querySelector('[role="tab"][aria-selected="true"]') || root.querySelector("h1"));
    if (t) t.focus({ preventScroll: true });
  }
  var actions = {
    setView: function (v) {
      var had = document.activeElement;
      state.view = v;
      state.lastTab[sectionOf(v).id] = v;
      setMore(false);
      writeAddress();
      renderView();
      /* The control just used may have gone with the old view (a tab, a
         card's button) or with the More sheet; focus then moves into the new
         view instead of falling back to the start of the page. */
      if (had && had !== document.body && (!had.isConnected || had.closest("[hidden]"))) focusView(v);
    },
    /* back from an attack's page: the list, with focus on that attack's row
       when it is still there */
    backToAttacks: function () {
      var key = state.attackKey;
      actions.setView("attacks");
      var cards = document.querySelectorAll("#view-attacks [data-akey]");
      for (var i = 0; i < cards.length; i++) {
        if (cards[i].getAttribute("data-akey") !== key) continue;
        var t = cards[i].querySelector('[data-act="open"]');
        if (t) t.focus();
        break;
      }
    },
    /* a section opens on the tab it was left on, if that tab is still there */
    setSection: function (id) {
      var sec = sectionById(id), shown = sectionViews(sec, API.getStatus());
      var v = state.lastTab[id];
      actions.setView(shown.indexOf(v) >= 0 ? v : (shown[0] || sec.views[0]));
      document.getElementById("main").scrollTop = 0;
    },
    setLocale: function (loc) { I.set(loc); writeAddress(true); buildShell(); renderShellDynamic(buildCtx()); renderView(); },
    setTheme: function (pref) { Theme.set(pref); },
    setFilter: function (k, v) { state.filters[k] = v; renderView(); },
    resetFilters: function () { state.filters = { scope: "", dir: "", type: "", group: "", prot: "", q: "" }; renderView(); },
    /* Attacks, opened on a filter: Mitigation's "not protected yet" line */
    showAttacks: function (f) {
      state.filters = { scope: "", dir: "", type: "", group: "", prot: "", q: "" };
      for (var k in f) state.filters[k] = f[k];
      actions.setSection("attacks");
    },
    setHostDir: function (d) { state.hostDir = d; renderView(); },
    setHostMetric: function (m) { state.hostMetric = m; renderView(); },
    /* a new search starts from the first page again */
    setHostQuery: function (q) { state.hostQ = q; state.hostShown = HOST_PAGE; renderView(); },
    moreHosts: function () { state.hostShown += HOST_PAGE; renderView(); },
    setOvUnit: function (u) { state.ovUnit = u; renderView(); },
    toggleHost: function (ip) {
      var open = !state.expanded.has(ip);
      if (open) state.expanded.add(ip); else state.expanded.delete(ip);
      /* a host's row, opened: the address names it. Not a step for Back */
      if (ip.indexOf("host:") === 0) {
        if (open) state.hostKey = ip.slice(5); else if (state.hostKey === ip.slice(5)) state.hostKey = null;
        writeAddress(true);
      }
      renderView();
    },
    loadTraffic: function (key) {
      var t = state.traffic;
      if (t.loading) return;
      if (t.key === key && t.fetchedAt && Date.now() - t.fetchedAt < 30000) return; /* fresh enough */
      t.loading = true;
      var to = new Date(), from = new Date(Date.now() - 3600000);
      API.getTraffic(key, from.toISOString(), to.toISOString(), 60).then(function (r) {
        t.loading = false; t.key = key; t.fetchedAt = Date.now();
        t.available = r.available; t.points = r.points || [];
        if (state.view === "traffic") renderView();
      });
    },
    /* nodes inventory — same on-demand + freshness-guard shape as loadTraffic.
       10s: half a stale_after, so a lost node is never shown as up for longer
       than the API itself would claim it. */
    loadShares: function (force) {
      var s = state.shares;
      if (s.loading || (!force && Date.now() - s.fetchedAt < 10000)) return;
      s.loading = true;
      API.getShares().then(function (r) {
        s.loading = false; s.fetchedAt = Date.now();
        if (r.ok) s.list = r.shares;
        if (state.view === "settings") renderView();
      });
    },
    loadNodes: function () {
      var n = state.nodes;
      if (n.loading) return;
      /* half a stale_after (the value the API itself reports), capped at 10s:
         a lost node must never be shown as up longer than the API would say */
      var fresh = Math.min(10000, (n.staleAfter || 15) * 500);
      if (n.fetchedAt && Date.now() - n.fetchedAt < fresh) return;
      n.loading = true;
      API.getNodes().then(function (r) {
        n.loading = false; n.fetchedAt = Date.now();
        n.ok = r.ok; n.forbidden = !!r.forbidden;
        n.total = r.total; n.staleAfter = r.staleAfter; n.list = r.nodes;
        if (state.view === "bans") renderView();
      });
    },
    /* edge zones status — the nodes' last windows merged; 10s freshness, the
       window's own length. The inventory is fetched alongside because only a
       node's own report says WHY it serves a zone over TCP (E5.5); the status
       alone decides whether the view renders, so an inventory that fails or is
       refused leaves the table intact and only the tooltip poorer. Each
       fetch carries its own freshness guard, so neither is ever lost to the
       other's timing. */
    /* `force` is the lever's (E6.8): after a write the row has to show what
       the operator just did, not what the last ten-second read saw. It is a
       FLAG rather than a cleared timestamp because a read may be in flight —
       that one stamps its own fetchedAt on the way out, which would swallow a
       cleared one; the flag survives it and the next render re-reads. */
    loadEdge: function (force) {
      actions.loadEdgeInv();
      var e = state.edge;
      if (force) e.stale = true;
      if (e.loading) return;
      if (!e.stale && e.fetchedAt && Date.now() - e.fetchedAt < 10000) return;
      e.stale = false;
      e.loading = true;
      API.getEdgeZones().then(function (r) {
        e.loading = false; e.fetchedAt = Date.now();
        e.ok = r.ok; e.forbidden = !!r.forbidden; e.skew = r.skew || 0;
        e.nodesAlive = r.nodesAlive; e.nodesReporting = r.nodesReporting; e.zonesTruncated = r.zonesTruncated || 0; e.zones = r.zones;
        if (state.view === "edge") renderView();
      });
    },
    /* ---- edge zone history (E6.7) ---- */
    /* Clicking the open zone's row again shuts the card: the row is the only
       control, so it has to be able to undo itself. */
    toggleEdgeZone: function (zone) {
      var e = state.edgeHist;
      if (e.zone === zone) { e.zone = null; renderView(); return; }
      /* `loading` is deliberately NOT cleared: a read for the zone just left
         may still be in flight, and clearing it would let this render start a
         second pair of ClickHouse queries beside it. The in-flight one is the
         one that resolves, sees the zone has changed and re-renders — which is
         where the new zone's read starts, once and not twice. */
      e.zone = zone; e.key = ""; e.fetchedAt = 0;
      e.ok = false; e.forbidden = false; e.notFound = false; e.available = false;
      e.stepSeconds = 0; e.points = []; e.srcOk = false; e.srcAvailable = false; e.sources = [];
      renderView();
    },
    setEdgeHistRange: function (r) {
      var e = state.edgeHist;
      if (!EDGE_RANGES[r] || e.range === r) return;
      e.range = r; e.key = ""; e.fetchedAt = 0;
      renderView();
    },
    /* The zone card's two reads, fetched together so the sources table and the
       charts always describe the SAME period — a partial refresh would caption
       one period's sources with another's range. Both resolve, neither
       rejects, so one failing never loses the other. */
    loadEdgeHistory: function () {
      var e = state.edgeHist;
      if (!e.zone || e.loading) return;
      var range = EDGE_RANGES[e.range] || EDGE_RANGES["1h"];
      var key = e.zone + "|" + e.range;
      if (e.key === key && e.fetchedAt && Date.now() - e.fetchedAt < 10000) return;
      e.loading = true;
      var zone = e.zone, rangeID = e.range, seq = ++e.seq;
      var to = new Date(), from = new Date(to.getTime() - range.seconds * 1000);
      var fromISO = from.toISOString(), toISO = to.toISOString();
      Promise.all([
        API.getEdgeHistory(zone, fromISO, toISO, range.step),
        API.getEdgeHistorySources(zone, fromISO, toISO, "")
      ]).then(function (res) {
        var h = res[0], s = res[1];
        /* only the newest read may write this state or release the guard: an
           answer overtaken by a later one has nothing left to say, and
           clearing `loading` for it would start a third read beside the
           second */
        if (seq !== e.seq) return;
        e.loading = false;
        /* the operator may have clicked another zone or another range while
           this was in flight — a late answer must not caption itself with the
           new selection; the re-render is where that selection's own read
           starts */
        if (e.zone !== zone || e.range !== rangeID) { renderView(); return; }
        e.fetchedAt = Date.now(); e.key = key;
        e.ok = h.ok; e.forbidden = !!h.forbidden; e.notFound = !!h.notFound;
        e.available = h.available; e.stepSeconds = h.stepSeconds || range.step; e.points = h.points;
        e.srcOk = s.ok; e.srcAvailable = s.available; e.sources = s.sources;
        if (state.view === "edge") renderView();
      });
    },
    loadEdgeEvents: function () {
      var v = state.edgeEvents;
      if (v.loading) return;
      /* a kapkan without the endpoint will not grow one while the page is
         open: asked once, answered 404, never asked again */
      if (v.absent) return;
      if (v.fetchedAt && Date.now() - v.fetchedAt < 10000) return;
      v.loading = true;
      var to = new Date(), from = new Date(to.getTime() - EDGE_EVENTS_SECONDS * 1000);
      API.getEdgeEvents(from.toISOString(), to.toISOString()).then(function (r) {
        v.loading = false; v.fetchedAt = Date.now();
        v.ok = r.ok; v.forbidden = !!r.forbidden; v.absent = !!r.absent; v.available = r.available; v.events = r.events;
        if (state.view === "edge") renderView();
      });
    },
    /* edge-node inventory (E6.7) — the loadNodes shape again: on demand, half
       a stale_after capped at 10s, so a node the brain has given up on is
       never shown as up for longer than the API itself would claim. A 403 is
       a state, not a failure: the inventory is unscoped-only. */
    loadEdgeInv: function () {
      var n = state.edgeInv;
      if (n.loading) return;
      var fresh = Math.min(10000, (n.staleAfter || 15) * 500);
      if (n.fetchedAt && Date.now() - n.fetchedAt < fresh) return;
      n.loading = true;
      API.getEdgeNodes().then(function (r) {
        n.loading = false; n.fetchedAt = Date.now();
        n.ok = r.ok; n.forbidden = !!r.forbidden;
        n.total = r.total; n.staleAfter = r.staleAfter;
        n.list = r.nodes; n.unbound = r.unbound || [];
        n.advice = r.advice || []; n.unreadAfter = r.unreadAfter || 30;
        if (state.view === "edgenodes" || state.view === "edge") renderView();
      });
    },
    /* ---- the lever (E6.8) ----
       The only write in the Edge view. Both hand the whole answer back to the
       dialog that asked — it is the one place a refusal can be read, and it
       stays open to show it — and on success force the zones status to be
       re-read at once rather than up to ten seconds later. `done` is called
       for a failure too: a dialog left spinning on a refused call would be the
       console pretending the brain never answered. */
    setEdgeChallenge: function (zone, mode, ttlSeconds, reason, done) {
      API.setEdgeChallenge(zone, mode, ttlSeconds, reason).then(function (r) {
        if (r.ok) actions.loadEdge(true);
        done(r);
      });
    },
    clearEdgeChallenge: function (zone, done) {
      API.clearEdgeChallenge(zone).then(function (r) {
        if (r.ok) actions.loadEdge(true);
        done(r);
      });
    },
    /* the Edge view's tenant chips; "" is every tenant */
    setEdgeTenant: function (t) {
      state.edgeTenant = t;
      try { sessionStorage.setItem(TENANT_KEY, t); } catch (e) {}
      renderView();
    },
    /* Forget a saved choice that names no tenant on screen. The view calls it
       WHILE rendering — it has just decided to draw the unfiltered table — so
       it must not render again; it only makes the store agree with what the
       operator is looking at, instead of leaving behind a filter that would
       switch itself back on when that tenant's zones returned. The key is
       written in this file and nowhere else. */
    clearEdgeTenant: function () {
      state.edgeTenant = "";
      try { sessionStorage.removeItem(TENANT_KEY); } catch (e) {}
    },
    /* an attack opens on its own page; the key survives the attack ending */
    openAttack: function (a) {
      showAttack(K.atk.key(a));
      actions.setView("attack");
      document.getElementById("main").scrollTop = 0;
    },
    setAtkMetric: function (m) { state.atkMetric = m; renderView(); },
    /* Withdraw what is in effect for an address. The confirm says what goes:
       a BGP announcement, or the rules in this machine's kernel. `done` runs
       once the engine has taken it. */
    withdraw: function (anchor, target, method, done) {
      K.confirm(anchor, { title: I.t("ac.withdraw"), text: I.t(method === "dataplane" ? "mi.withdraw.xdp" : "ac.withdraw.confirm", { t: target }), danger: true, confirmLabel: I.t("ac.withdraw"),
        onConfirm: function () { API.unban(target).then(function (r) {
          K.toast(r.ok ? I.t("ac.withdraw.ok") : I.t("reject.label"), r.ok ? "ok" : "err");
          if (r.ok && done) done();
          poll();
        }); } });
    },
    /* A manual ban: the address's group ladder, from its first rung. The
       mitigation page has already shown the plan and had it confirmed. */
    ban: function (ip, done) {
      /* a ban the address already has is only extended by the engine: the
         toast says so, as the confirm did */
      var held = null;
      API.getBans().active.forEach(function (b) { if (b.target === ip) held = b; });
      API.ban(ip).then(function (res) {
        if (res.ok) {
          K.toast(held ? I.t("mi.man.extended", { t: ip, m: K.atk.actName(held.method || "none") }) : I.t("mi.man.ok", { t: ip }), "ok");
          if (done) done();
        }
        else K.toast(I.t("reject.label") + ": " + ({ whitelisted: I.t("reject.whitelisted"), outside_networks: I.t("reject.outside"), cap: I.t("reject.cap"), cross_tenant: I.t("reject.tenant") }[res.reason] || res.reason), "err");
        poll();
      });
    },
    reload: function (anchor) {
      K.confirm(anchor, { title: I.t("reload.confirm.title"), text: I.t("reload.confirm.text"), onConfirm: function () { API.reload().then(function (r) { K.toast(r.ok ? I.t("reload.ok") : I.t("reject.label"), r.ok ? "ok" : "err"); poll(); }); } });
    }
  };

  /* ---------- render + poll (3s) ---------- */
  /* Incremental reconcile (K.mount) keeps node identity, so the poll re-renders
     unconditionally without stealing focus, wiping drafts, resetting scroll, or
     restarting animations — no focus-skip / preserve workarounds needed. */
  function render() {
    var st = API.getStatus(); if (st && st.role) state.role = st.role;
    var ctx = buildCtx();
    renderShellDynamic(ctx);
    renderUpdateBanner(ctx);
    renderView(ctx);
    announceRung(ctx);
  }
  /* one poll at a time: while the sign-in is open the last one waits for it */
  var polling = false;
  function poll() {
    if (polling) return Promise.resolve();
    polling = true;
    return API.refresh().then(function () {
      var first = !state.lastPollAt;
      state.online = true; state.lastPollAt = Date.now(); pushBuf(state.lastPollAt);
      if (first) followAddress();   /* only now is it known which sections there are */
      render();
    }, function (e) {
      if (w.console) w.console.warn("poll failed", e);
      state.online = false;
      renderShellDynamic(buildCtx());   /* the duty light goes out; the views keep the last good data */
    }).catch(function (e) { if (w.console) w.console.warn("render failed", e); }).then(function () { polling = false; });
  }

  /* ---------- ticker (1s) — countdowns + bars only ---------- */
  function tick() {
    var now = Date.now();
    document.querySelectorAll("[data-cd-target]").forEach(function (el) {
      el.textContent = I.countdown((parseInt(el.dataset.cdTarget, 10) - now) / 1000);
    });
    document.querySelectorAll("[data-since]").forEach(function (el) {
      el.textContent = I.duration((now - parseInt(el.dataset.since, 10)) / 1000);
    });
    document.querySelectorAll("[data-bar-start]").forEach(function (el) {
      var s = parseInt(el.dataset.barStart, 10), e = parseInt(el.dataset.barEnd, 10);
      el.style.width = Math.max(0, Math.min(100, (now - s) / (e - s) * 100)) + "%";
    });
  }

  /* close the More sheet on an outside click / esc */
  document.addEventListener("click", function (e) {
    if (state.moreOpen && !document.getElementById("tabbar").contains(e.target)) setMore(false);
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape") {
      if (state.moreOpen) { setMore(false); var mb = document.getElementById("moreBtn"); if (mb) mb.focus(); }
      K.closeConfirm(); return;
    }
  });

  /* ---------- boot ---------- */
  function boot() {
    I.init();
    /* a temporary link to one attack: its own page, none of the console */
    if (w.Shared.token()) { w.Shared.open(w.Shared.token()); return; }
    API.init();
    followAddress();
    buildShell();
    /* a theme change (the bar's switch, Settings, or the OS while "as the
       system" is chosen) re-labels the switch and redraws the view, so the
       Settings choice it shows stays true */
    Theme.onChange(function () { buildShell(); renderShellDynamic(buildCtx()); renderView(); });
    /* before the first read: it waits for the sign-in, and a link can be
       pasted into the bar meanwhile */
    var ready = false;
    w.addEventListener("popstate", function () {
      if (w.Shared.token()) { w.location.reload(); return; }
      var had = document.activeElement;
      followAddress();
      if (!ready) return;
      setMore(false); K.closeConfirm(); renderView();
      document.getElementById("main").scrollTop = 0;
      if (had && had !== document.body && had.closest("[hidden]")) focusView(state.view);
    });
    API.refresh().then(function () { state.online = true; state.lastPollAt = Date.now(); prefill(); pushBuf(state.lastPollAt); }).catch(function () {}).then(function () {
      ready = true;
      followAddress();   /* again: only now is it known which sections there are */
      setInterval(poll, API.POLL_MS);
      setInterval(tick, 1000);
      render();   /* last: a view that fails to draw does not stop the polling */
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot);
  else boot();
})(window);
