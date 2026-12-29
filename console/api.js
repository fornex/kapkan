/* api.js — production data layer for the operator console.
   Replaces the prototype's mock-api.js. It calls the real same-origin
   /api/v1 endpoints (connect-src 'self') and normalizes their JSON into the
   exact field vocabulary the views/components already consume, so the UI code
   is left untouched.

   The UI reads data SYNCHRONOUSLY (API.getStatus(), getHosts(), ...). fetch is
   async, so this layer keeps a CACHE that the synchronous getters read, and an
   async refresh() (driven by app.js's 3s poll) that re-fetches and re-maps.

   Auth: a bearer token is attached to every request; a 401 opens the sign-in
   (signin.js) and a read is sent again with what it gives. Mutating POSTs
   send application/json. */
(function (w) {
  "use strict";

  var POLL_MS = 3000;
  var TOKEN_KEY = "kapkan.token";

  /* ---- cache the synchronous getters read ---- */
  var cache = {
    status: { dry_run: false, uptime_seconds: 0, active_attacks: 0, active_bans: 0,
      hostgroups: [], networks: [], thresholds: null, role: "viewer",
      dataplane_dry_run: false, dataplane: null },
    attacks: { active: [], recent: [] },
    hosts: [],
    bansActive: [],
    bansHistory: [],
    groups: [],
    networks: []
  };
  /* rejected manual bans aren't in GET /bans (rejections are returned by POST
     /ban as a 409 body); keep them client-side so the history shows them. */
  var rejections = [];

  /* ============ auth ============ */
  /* The token lives in this tab (sessionStorage) or, when the operator asked to
     be remembered, on this device (localStorage) — never in both, so there is
     one place to remove it from. Storage may throw in a locked-down profile;
     the token then lasts as long as the page.

     Signing out has to reach a tab's own copy too, also in a tab that has gone
     to another site and may come back. So each sign-out leaves its time in
     localStorage, a tab's token keeps the time it was stored under, and a
     token from before the last sign-out is dropped before it is used. */
  var memToken = "", SIGNOUT_KEY = "kapkan.signout", SINCE_KEY = "kapkan.token.since";
  function lastSignOut() { try { return w.localStorage.getItem(SIGNOUT_KEY) || ""; } catch (e) { return ""; } }
  function checkTab() {
    try {
      if (w.sessionStorage.getItem(TOKEN_KEY) && (w.sessionStorage.getItem(SINCE_KEY) || "") !== lastSignOut()) drop("sessionStorage");
    } catch (e) {}
  }
  function stored(name) { try { return w[name].getItem(TOKEN_KEY) || ""; } catch (e) { return ""; } }
  function drop(name) { try { w[name].removeItem(TOKEN_KEY); } catch (e) {} }
  function getToken() { checkTab(); return stored("sessionStorage") || stored("localStorage") || memToken; }
  function setToken(t, remember) {
    drop("sessionStorage"); drop("localStorage"); memToken = "";
    try {
      if (!remember) w.sessionStorage.setItem(SINCE_KEY, lastSignOut());
      w[remember ? "localStorage" : "sessionStorage"].setItem(TOKEN_KEY, t);
    } catch (e) { memToken = t; }   /* only here: a copy in memory would outlive a sign-out in another tab */
  }
  /* "device", "tab", or "" when the engine asked for no token */
  function tokenPlace() {
    if (stored("sessionStorage")) return "tab";
    if (stored("localStorage")) return "device";
    return memToken ? "tab" : "";
  }
  /* The page is loaded anew, here and in every open tab of the console, so
     nothing already read with the token stays on screen. */
  function forget() { drop("sessionStorage"); drop("localStorage"); memToken = ""; }
  function signOut() {
    forget();
    try { w.localStorage.setItem(SIGNOUT_KEY, String(Date.now())); } catch (e) {}
    w.location.reload();
  }
  w.addEventListener("storage", function (e) {
    /* localStorage was cleared by the tab that signed out. This one may hear of
       it late, coming back from another site, when a new token is there. */
    if (e.key === SIGNOUT_KEY && e.newValue) { checkTab(); memToken = ""; w.location.reload(); }
  });

  /* Try a token before keeping it: "ok", "bad" (the engine does not know it),
     "role" (a node's token, which reads nothing here) or "down". */
  function tryToken(t) {
    /* fetch refuses such a header before sending it: a token typed in another
       keyboard layout is a wrong token, not a silent engine */
    if (/[^\x20-\x7e]/.test(t)) return Promise.resolve("bad");
    return fetch("/api/v1/status", { headers: { Authorization: "Bearer " + t }, credentials: "same-origin", signal: giveUp() }).then(function (res) {
      return res.ok ? "ok" : res.status === 401 ? "bad" : res.status === 403 ? "role" : "down";
    }, function () { return "down"; });
  }
  /* The reads of one poll fail together; they all wait for the one sign-in. */
  var signing = null;
  function signIn() {
    if (!signing) {
      signing = w.SignIn.ask(tryToken).then(function (r) { setToken(r.token, r.remember); signing = null; });
    }
    return signing;
  }
  /* The token the data on this page was read with; null before the first read.
     Another one, from a sign-in here or in another tab, may see less: the page
     is loaded anew, so that nothing read before is left on it. Where the
     browser keeps no storage the token would be lost with the page, and only
     what the engine will not overwrite is dropped. */
  var readWith = null, answered = "";   /* answered: the token of the last read the engine took */
  function switched(t) {
    if (readWith === null || !t || t === readWith) return false;
    if (memToken) { readWith = t; rejections = []; return false; }
    w.location.reload();
    return true;
  }

  /* A read that hangs (a laptop that slept, a dropped VPN) would hold up the
     polling for good: it is given up after this long. */
  var READ_TIMEOUT_MS = 20000;
  function giveUp() {
    var cut = new AbortController();
    /* never cleared: it covers the body too, and is nothing to a read that is over */
    setTimeout(function () { cut.abort(); }, READ_TIMEOUT_MS);
    return cut.signal;
  }

  function request(path, opts) {
    opts = opts || {};
    var headers = {};
    var k; for (k in (opts.headers || {})) headers[k] = opts.headers[k];
    var t = getToken();
    if (switched(t)) return new Promise(function () {});   /* the page is on its way out */
    if (t) headers["Authorization"] = "Bearer " + t;
    var init = { method: opts.method || "GET", headers: headers, credentials: "same-origin" };
    if (opts.body != null) init.body = opts.body;
    if (init.method === "GET") init.signal = giveUp();
    return fetch(path, init).then(function (res) {
      if (res.status !== 401) { answered = t; return res; }
      /* A write is never sent again: whoever signs in next, perhaps hours
         later, did not press that button. */
      if (init.method !== "GET") { signIn(); return res; }
      /* another request, or another tab, may have signed in meanwhile */
      if (getToken() && getToken() !== t) return request(path, opts);
      return signIn().then(function () { return request(path, opts); });
    });
  }
  function getJSON(path) {
    return request(path).then(function (res) {
      if (!res.ok) throw new Error(path + " -> " + res.status);
      return res.json();
    });
  }

  /* How far the browser's clock is from the brain's, in milliseconds, read off
     the response that just came back (same-origin, so `Date` is readable).

     The lever's countdown is the distance between two instants the BRAIN
     stamped — the override's `until` and the moment it answered — so a browser
     clock minutes ahead would otherwise run a live lever's badge down to zero
     while the brain is still enforcing it. A response with no readable Date
     leaves the offset at 0, which is the browser's own clock: what the console
     read before. It is deliberately not smoothed or remembered — each fetch
     carries its own, one second of granularity is far below what this shows,
     and a stored offset would outlive the clock it measured. */
  function serverSkew(res) {
    var d = res.headers.get("Date");
    var t = d ? Date.parse(d) : NaN;
    return isNaN(t) ? 0 : t - Date.now();
  }

  /* One call to the lever (E6.8), shared by POST and DELETE so the two can
     never drift in how they read an answer. A body is sent only when there is
     one — DELETE takes none. */
  function leverCall(method, zone, body) {
    var opts = { method: method };
    if (body != null) { opts.headers = { "Content-Type": "application/json" }; opts.body = body; }
    return request("/api/v1/edge/zones/" + encodeURIComponent(zone) + "/challenge", opts).then(function (res) {
      if (res.status === 404) return { ok: false, notFound: true };
      if (res.status === 409) return { ok: false, conflict: true };
      if (res.status === 403) return { ok: false, forbidden: true };
      /* the brain's own words, kept as a string and rendered with textContent
         by whoever shows it — never parsed, never inserted as markup */
      return res.json().catch(function () { return {}; }).then(function (b) {
        if (!res.ok) return { ok: false, error: (b && b.error) || "" };
        return { ok: true, zone: b.zone || zone, mode: b.mode || "", until: b.until || "",
          fileMode: b.file_mode || "", zoneWatchOnly: !!b.zone_watch_only,
          rungWatchOnly: !!b.rung_watch_only, nodes: b.nodes || [] };
      });
    }).catch(function () { return { ok: false, error: "" }; });
  }

  /* ============ mapping helpers ============ */

  /* TCP flag bitmask -> short string (FIN SYN RST PSH ACK URG ECE CWR). */
  function flagsToString(bits) {
    if (!bits) return "";
    var names = [[1, "F"], [2, "S"], [4, "R"], [8, "P"], [16, "A"], [32, "U"], [64, "E"], [128, "C"]];
    var out = "";
    names.forEach(function (n) { if (bits & n[0]) out += n[1]; });
    return out;
  }
  var PROTO_NAME = { 1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6" };
  function protoName(p) { return PROTO_NAME[p] || (p ? String(p) : "any"); }

  /* real mitigate.FlowSpecRule -> {match, action} display object the UI wants. */
  function flowspecRule(r) {
    var parts = [];
    if (r.dst) parts.push("dst " + r.dst);
    if (r.src) parts.push("src " + r.src);
    if (r.proto) parts.push("proto " + protoName(r.proto));
    if (r.src_port) parts.push("src-port " + r.src_port);
    if (r.dst_port) parts.push("dst-port " + r.dst_port);
    if (r.tcp_flags) parts.push("tcp-flags " + flagsToString(r.tcp_flags));
    if (r.fragment) parts.push("fragment");
    return { match: parts.join(", "), action: r.action === "rate_limit" ? "rate_limit" : r.action };
  }
  function mapFlowspec(list) { return (list || []).map(flowspecRule); }

  function mapSample(s) {
    if (!s) return null;
    var flows = (s.flows || []).map(function (f) {
      return {
        src: f.src, dst: f.dst, src_port: f.src_port, dst_port: f.dst_port,
        proto: f.proto, flags: flagsToString(f.tcp_flags), fragment: !!f.fragment,
        bytes: f.bytes, packets: f.packets, sampling_rate: f.sampling_rate,
        src_asn: f.src_asn || 0, src_org: f.src_org || "", src_country: f.src_country || ""
      };
    });
    return {
      flows: flows,
      top_sources: s.top_sources || [], top_src_ports: s.top_src_ports || [],
      top_dst_ports: s.top_dst_ports || [], protocols: s.protocols || [],
      top_asns: s.top_asns || [], top_countries: s.top_countries || [],
      /* absent for a token scoped to a tenant */
      top_interfaces: s.top_interfaces || [],
      total_packets: s.total_packets || 0
    };
  }

  /* real config.Group -> UI hostgroup vocabulary. */
  function mapGroup(g) {
    var baseline = g.baseline
      ? { enabled: true, factor: g.baseline.factor, warmup_seconds: g.baseline.warmup_seconds, floor: g.baseline.floor }
      : null;
    return {
      name: g.name,
      calc: g.calculation,
      thresholds: g.thresholds || {},
      /* null when the group does not watch outgoing traffic */
      thresholds_out: g.thresholds_outgoing || null,
      mitigation: g.mitigation,
      ban_enabled: !!g.ban,
      escalation: g.escalation || [],
      baseline: baseline,
      next_hop: g.blackhole_next_hop || null,
      community: g.blackhole_communities || null,
      local_pref: g.blackhole_local_pref != null ? g.blackhole_local_pref : null,
      scrub_next_hop: g.scrub_next_hop || null
    };
  }

  /* real engine.HostStat -> UI host vocabulary (out_rates/out_baseline). */
  function mapHost(hs) {
    return {
      target: hs.target, group: hs.group,
      rates: hs.rates || {}, out_rates: hs.rates_out || {},
      baseline: hs.baseline || null, out_baseline: hs.baseline_out || null,
      in_attack: !!hs.in_attack, metric: hs.metric, direction: hs.direction
    };
  }

  function normalizeReason(reason) {
    if (!reason) return reason;
    if (reason.indexOf("whitelist") >= 0) return "whitelisted";
    if (reason.indexOf("outside") >= 0) return "outside_networks";
    if (reason.indexOf("max_active") >= 0 || reason.indexOf("cap") >= 0) return "cap";
    return reason;
  }
  function mapBan(b) {
    var nb = {};
    var k; for (k in b) nb[k] = b[k];
    nb.reason = normalizeReason(b.reason);
    nb.flowspec = b.flowspec ? mapFlowspec(b.flowspec) : null;
    /* real prefix is a full CIDR ("203.0.113.66/32"); the UI renders it next to
       the target, so reduce it to the "/NN" suffix to avoid showing the IP twice. */
    if (typeof nb.prefix === "string" && nb.prefix.indexOf("/") >= 0) nb.prefix = "/" + nb.prefix.split("/").pop();
    return nb;
  }

  /* The real Attack carries no escalation/escalation_step (those live on Ban).
     Reconstruct the ladder so the signature component works for the whole arc:
       - prefer the matching active Ban's escalation + step;
       - else use the owning group's configured ladder and derive the step from
         elapsed time since started_at (mirrors the engine's rung advancement). */
  /* A time the engine left unset arrives as year 1 (Go's zero time is not
     omitted from JSON, and the string is truthy), so only a positive instant
     counts. */
  function msOf(t) { var ms = t ? new Date(t).getTime() : NaN; return ms > 0 ? ms : 0; }
  var ALERT_ONLY = [{ after_seconds: 0, action: "none" }];
  function deriveEscalation(a, groups, bansRaw) {
    /* a group's summed traffic names no address to act on: the engine never
       mitigates a group attack, so its ladder is the alert alone */
    if (a.scope === "group") return { escalation: ALERT_ONLY, step: 0, ban: null };
    /* The ban in effect for the address. The engine keeps one ban per
       address, so for an ended attack the active one may be a later attack's:
       it is this attack's only if it started within this attack's window. */
    var ban = null, i, t0 = msOf(a.started_at) - 5000, t1 = a.active ? Infinity : msOf(a.ended_at);
    for (i = 0; i < bansRaw.length; i++) {
      var b = bansRaw[i];
      if (b.target !== a.target || b.state !== "active") continue;
      if (!a.active) { var bs = msOf(b.started_at); if (bs < t0 || bs > t1) continue; }
      ban = b; break;
    }
    if (ban) {
      /* a group with no ladder configured bans with its one method */
      var own = ban.escalation && ban.escalation.length;
      return { escalation: own ? ban.escalation : [{ after_seconds: 0, action: ban.method || "none" }],
               step: own ? ban.escalation_step || 0 : 0, ban: ban };
    }
    /* a carpet attack is mitigated only by a carpet ban (carpet.mitigation),
       never by its group's ladder */
    if (a.scope === "prefix") return { escalation: ALERT_ONLY, step: 0, ban: null };
    var grp = null;
    for (i = 0; i < groups.length; i++) if (groups[i].name === a.group) { grp = groups[i]; break; }
    /* a group that does not ban, or a ban the engine refused: nothing went
       up, so the ladder is the alert alone, not the one configured */
    if ((grp && !grp.ban_enabled) || a.ban_state === "rejected") return { escalation: ALERT_ONLY, step: 0, ban: null };
    /* A live attack with no ban in effect: its ban was lifted while it lasted
       (by an operator, the whitelist, the loss of every scrubbing node), or
       a reload switched banning on after it began. The engine climbs only a
       ban it holds and puts none back while the attack lasts, so from here
       the attack is only reported; `stopped` tells the attack page why. */
    if (a.active) return { escalation: ALERT_ONLY, step: 0, ban: null, stopped: true };
    var esc = grp && grp.escalation && grp.escalation.length ? grp.escalation : null;
    if (!esc) return { escalation: [{ after_seconds: 0, action: a.method || "none" }], step: 0, ban: null };
    var endMs = msOf(a.ended_at) || Date.now();
    var elapsed = (endMs - msOf(a.started_at)) / 1000;
    var step = 0;
    for (i = 0; i < esc.length; i++) if (elapsed >= esc[i].after_seconds) step = i;
    return { escalation: esc, step: step, ban: null };
  }

  /* A carpet ban's prefix is the carpet attack's CIDR; its target is the
     network address the attack names. A host ban's prefix is one address. */
  function carpetCidr(a, bansRaw) {
    for (var i = 0; i < bansRaw.length; i++) {
      var b = bansRaw[i], p = typeof b.prefix === "string" ? b.prefix : "";
      if (b.target === a.target && p.indexOf("/") > 0 && !/\/(32|128)$/.test(p)) return p;
    }
    return null;
  }

  function mapAttack(a, groups, bansRaw) {
    var d = deriveEscalation(a, groups, bansRaw);
    var out = {
      id: a.id, scope: a.scope, target: a.target, group: a.group, direction: a.direction,
      /* a carpet attack's CIDR: /attacks names only its network address, so
         the CIDR comes from the attack's carpet ban while the engine has one */
      prefix: a.scope === "prefix" ? carpetCidr(a, bansRaw) : null,
      metric: a.metric, rate: a.rate, threshold: a.threshold, rates: a.rates || {},
      active: !!a.active, ban_state: a.ban_state, method: a.method, route: a.route,
      flowspec: a.flowspec ? mapFlowspec(a.flowspec) : null,
      /* measured in-kernel drops; null for every attack with no XDP rules.
         Passed through verbatim — the engine already shaped it. */
      dataplane: a.dataplane || null,
      dry_run: !!a.dry_run, started_at: a.started_at, ended_at: a.ended_at,
      sample: mapSample(a.sample),
      classification: a.classification || { type: "mixed", confidence: 0 },
      reason: a.reason || null,
      escalation: d.escalation, escalation_step: d.step, stopped: !!d.stopped,
      /* the engine climbs the ladder from its ban's start */
      escalation_from: d.ban ? d.ban.started_at : null,
      /* recent table reads peak_rate; the API exposes the last measurement
         (rate), not a stored peak — surface it until /api/v1/traffic lands. */
      peak_rate: a.rate
    };
    /* For a live attack with a current ban, prefer the ban's current rung
       artifacts so the mitigation panel tracks escalation in real time. */
    if (d.ban) {
      out.method = d.ban.method || out.method;
      out.route = d.ban.route || out.route;
      if (d.ban.flowspec) out.flowspec = mapFlowspec(d.ban.flowspec);
      /* The ban's counters move every scrape; the attack record's were taken
         when it was detected. Prefer the live ones for a live attack. */
      if (d.ban.dataplane) out.dataplane = d.ban.dataplane;
      out.next_hop = d.ban.next_hop;
      out.community = d.ban.community;
      out.local_pref = d.ban.local_pref;
    }
    return out;
  }

  /* ============ refresh: fetch all four reads, map into cache ============ */
  function refresh() {
    return Promise.all([
      getJSON("/api/v1/status"),
      getJSON("/api/v1/attacks"),
      getJSON("/api/v1/hosts"),
      getJSON("/api/v1/bans")
    ]).then(function (r) {
      var status = r[0], attacks = r[1], hostsResp = r[2], bansResp = r[3];
      var groups = (status.hostgroups || []).map(mapGroup);
      var bansRaw = bansResp.bans || [];

      readWith = answered;
      cache.groups = groups;
      cache.networks = status.networks || [];
      cache.status = {
        dry_run: !!status.dry_run,
        uptime_seconds: status.uptime_seconds || 0,
        active_attacks: status.active_attacks || 0,
        active_bans: status.active_bans || 0,
        hostgroups: groups,
        networks: cache.networks,
        thresholds: status.thresholds || null,
        role: status.role || "operator",
        unscoped: !!status.unscoped,
        /* Settings view fields (admin-only ones are absent for scoped tokens) */
        version: status.version || "",
        /* update availability (opt-in update check; false/empty when disabled) */
        update_available: !!status.update_available,
        latest_version: status.latest_version || "",
        latest_is_security: !!status.latest_is_security,
        latest_url: status.latest_url || "",
        bgp: status.bgp || null,
        scrubbing: status.scrubbing || null,
        notify: status.notify || null,
        /* XDP data plane. The scalar is sent to EVERY role and defaults to
           false, so the dry-run banner logic never has to distinguish "no data
           plane" from "an older kapkan that does not send the field". The
           `dataplane` object is admin-only (it names interfaces) and is null for
           a scoped token — anything rendering it must handle that. */
        dataplane_dry_run: !!status.dataplane_dry_run,
        dataplane: status.dataplane || null,
        /* managed scrubbing nodes, COUNT only, sent to every role: it gates
           the Nodes nav item and the node column in bans. The inventory
           itself is a separate, admin-only fetch (getNodes). */
        nodes_total: status.nodes_total || 0,
        /* edge nodes, COUNT only, for every role: gates the Edge view (E4.5) */
        edge_nodes_total: status.edge_nodes_total || 0
      };
      cache.attacks = {
        active: (attacks.active || []).map(function (a) { return mapAttack(a, groups, bansRaw); }),
        recent: (attacks.recent || []).map(function (a) { return mapAttack(a, groups, bansRaw); })
      };
      cache.hosts = (hostsResp.hosts || []).map(mapHost);
      cache.bansActive = bansRaw.filter(function (b) { return b.state === "active"; }).map(mapBan);
      cache.bansHistory = bansRaw.filter(function (b) { return b.state !== "active"; }).map(mapBan);
    });
  }

  /* ============ public API (mock-api shaped) ============ */
  w.API = {
    POLL_MS: POLL_MS,
    init: function () {},
    tokenPlace: tokenPlace, signOut: signOut,
    mapSample: mapSample,
    /* temporary links to one attack (shared.js) */
    getShares: function () {
      return getJSON("/api/v1/shares").then(function (r) { return { ok: true, shares: r.shares || [], ttlHours: r.ttl_hours || 0 }; },
        function () { return { ok: false, shares: [], ttlHours: 0 }; });
    },
    createShare: function (id) {
      return request("/api/v1/shares", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ attack_id: id }) })
        .then(function (res) { return res.ok ? res.json().then(function (r) { return { ok: true, token: r.token, url: r.url || "" }; }) : { ok: false, limit: res.status === 409 }; })
        .catch(function () { return { ok: false }; });
    },
    revokeShare: function (id) {
      return request("/api/v1/shares/" + encodeURIComponent(id), { method: "DELETE" })
        .then(function (res) { return { ok: res.ok, unsaved: res.status === 500 }; }, function () { return { ok: false }; });
    },
    refresh: refresh,

    getStatus: function () { return cache.status; },
    getAttacks: function () { return cache.attacks; },
    getHosts: function () { return { hosts: cache.hosts }; },
    getBans: function () { return { active: cache.bansActive, history: rejections.concat(cache.bansHistory) }; },
    getHostgroups: function () { return cache.groups; },
    getNetworks: function () { return cache.networks; },
    /* historical traffic for one host (Traffic/Reports view). Resolves to
       {available:false} when the engine has no ClickHouse storage. */
    /* scrubbing-node inventory (Nodes view). Fetched on demand — app.js holds
       the freshness guard — never in the 3s refresh. A 403 (scoped token: the
       inventory is topology) is reported as forbidden, not as an error. */
    getNodes: function () {
      return request("/api/v1/dataplane/nodes").then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, total: 0, staleAfter: 15, nodes: [] };
        if (!res.ok) throw new Error("nodes -> " + res.status);
        return res.json().then(function (r) {
          return { ok: true, forbidden: false, total: r.nodes_total || 0,
            staleAfter: r.stale_after_seconds || 15, nodes: r.nodes || [] };
        });
      }).catch(function () { return { ok: false, forbidden: false, total: 0, staleAfter: 15, nodes: [] }; });
    },
    /* edge zones status (Edge view, E4.5): the alive edge nodes' last windows
       merged per zone, with the "who would be challenged" set. On demand like
       getNodes; a 403 (scoped token: node names are topology) is forbidden,
       not an error. */
    getEdgeZones: function () {
      return request("/api/v1/edge/zones/status").then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, skew: 0, nodesAlive: 0, nodesReporting: 0, zonesTruncated: 0, zones: [] };
        if (!res.ok) throw new Error("edge -> " + res.status);
        /* the brain's clock, taken from the same answer the zones came in:
           the lever's countdown is read against it, not against the browser's */
        var skew = serverSkew(res);
        return res.json().then(function (r) {
          return { ok: true, forbidden: false, skew: skew, nodesAlive: r.nodes_alive || 0, nodesReporting: r.nodes_reporting || 0, zonesTruncated: r.zones_truncated || 0, zones: r.zones || [] };
        });
      }).catch(function () { return { ok: false, forbidden: false, skew: 0, nodesAlive: 0, nodesReporting: 0, zonesTruncated: 0, zones: [] }; });
    },
    /* edge-node inventory. Two readers, one fetch:
         - the Edge nodes view (E6.7) renders the whole document — each node's
           placement scope, the agent tokens bound to it and its last report;
         - the Edge view's HTTP/3 cell (E5.5) reads only terminator.h3 for the
           per-node detail the merged zone status cannot carry.
       Unscoped tokens only, like the scrub inventory: a 403 is reported as
       FORBIDDEN, not as an error, so the Edge nodes view can show the
       admin-only notice and the HTTP/3 tooltip can degrade to bare node names
       instead of the table claiming an empty fleet.
       unbound_agent_tokens is absent once every agent token is bound. */
    getEdgeNodes: function () {
      return request("/api/v1/edge/nodes").then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, total: 0, staleAfter: 15, nodes: [], unbound: [], advice: [], unreadAfter: 30 };
        if (!res.ok) throw new Error("edge nodes -> " + res.status);
        return res.json().then(function (r) {
          return { ok: true, forbidden: false, total: r.nodes_total || 0,
            staleAfter: r.stale_after_seconds || 15, nodes: r.nodes || [],
            unbound: r.unbound_agent_tokens || [],
            /* E7.4; an older brain sends neither, and shows no advice */
            advice: r.steer_advice || [], unreadAfter: r.steer_unread_after_seconds || 30 };
        });
      }).catch(function () { return { ok: false, forbidden: false, total: 0, staleAfter: 15, nodes: [], unbound: [], advice: [], unreadAfter: 30 }; });
    },
    /* ---- edge history (E6.6 reads; the Edge view's zone card) ----
       All three are on-demand reads with a freshness guard in app.js, never
       part of the 3s poll: they hit ClickHouse, and the windows they read are
       ten seconds long.

       Three answers are distinct and must stay so:
         available:false — storage is off. NOT an error and NOT an empty
           period: the engine never looked at the zone, so the view shows the
           same "enable storage" ghost the Traffic view uses.
         forbidden — 403. A tenant-scoped token on another tenant's zone, or
           on /edge/events at all (the events name nodes). The element is
           hidden rather than shown as an error: the answer is deliberately
           uninformative, so there is nothing to report.
         ok:false — a real failure (502, a dropped connection). Said out loud,
           because a zone WITH storage on and no answer is not a quiet zone.
       notFound is the fourth: a zone gone from the zones file (a lever kept
       its row). Nothing to read, and not a fault.
       absent is the fifth, on /edge/events only: a kapkan older than the
       endpoint itself. Also not a fault — see getEdgeEvents. */
    getEdgeHistory: function (zone, fromISO, toISO, step) {
      var qs = "zone=" + encodeURIComponent(zone) +
        "&from=" + encodeURIComponent(fromISO) + "&to=" + encodeURIComponent(toISO) + "&step=" + step;
      return request("/api/v1/edge/history?" + qs).then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, available: false, points: [] };
        if (res.status === 404) return { ok: false, notFound: true, available: false, points: [] };
        if (!res.ok) throw new Error("edge history -> " + res.status);
        return res.json().then(function (r) {
          return { ok: true, available: !!r.available, zone: r.zone || zone,
            /* the brain may raise or cap the step it was asked for — the
               response's own value is the one the buckets were built with */
            stepSeconds: r.step_seconds || step, points: r.points || [] };
        });
      }).catch(function () { return { ok: false, available: false, points: [] }; });
    },
    getEdgeHistorySources: function (zone, fromISO, toISO, state) {
      var qs = "zone=" + encodeURIComponent(zone) +
        "&from=" + encodeURIComponent(fromISO) + "&to=" + encodeURIComponent(toISO);
      if (state) qs += "&state=" + encodeURIComponent(state);
      return request("/api/v1/edge/history/sources?" + qs).then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, available: false, sources: [] };
        if (res.status === 404) return { ok: false, notFound: true, available: false, sources: [] };
        if (!res.ok) throw new Error("edge history sources -> " + res.status);
        return res.json().then(function (r) {
          return { ok: true, available: !!r.available, sources: r.sources || [] };
        });
      }).catch(function () { return { ok: false, available: false, sources: [] }; });
    },
    getEdgeEvents: function (fromISO, toISO) {
      var qs = "from=" + encodeURIComponent(fromISO) + "&to=" + encodeURIComponent(toISO);
      return request("/api/v1/edge/events?" + qs).then(function (res) {
        if (res.status === 403) return { ok: false, forbidden: true, available: false, events: [] };
        /* absent is the fifth answer, and only /events has it: a kapkan older
           than the endpoint has no route to refuse or to serve, so its 404 is
           "this kapkan has no fleet events", not a fault. The card is dropped
           the way a 403 drops it — a loud banner re-read every ten seconds
           would be the console shouting at a brain that is merely older. The
           zone reads cannot use the same rule: there a 404 is an answer about
           the ZONE (gone from the zones file), which the card does say. */
        if (res.status === 404) return { ok: false, absent: true, available: false, events: [] };
        if (!res.ok) throw new Error("edge events -> " + res.status);
        return res.json().then(function (r) {
          return { ok: true, available: !!r.available, events: r.events || [] };
        });
      }).catch(function () { return { ok: false, available: false, events: [] }; });
    },
    /* ---- the lever (E6.8): POST sets a zone's challenge mode for a bounded
       time, DELETE ends it. Operator rank, so the console offers them only to
       an operator; a viewer's token would be refused here anyway.

       The refusals are told apart because they mean different things to the
       operator, and ONE of them deliberately means two things at once:
         notFound — 404. An unknown zone AND a zone outside a tenant-scoped
           token's reach answer byte for byte the same, so the console has one
           string for both. Saying "not yours" where the brain says "unknown"
           would rebuild across the console exactly the existence oracle the
           API refuses to be.
         conflict — 409. The zone is in policy.mode: none; nothing challenges
           there.
         forbidden — 403. The token is not an operator.
       Anything else is a failure with the brain's own `error` text carried
       back for the dialog to show as TEXT (never as markup).

       The response is the rung as it now stands: where it bites (the zone's
       and the rung's watch-only flags) and every node the zone is placed on
       with its own reported dry-run. The console reads them to caption the
       success — a lever that only previews must not be reported as one that
       bites. */
    setEdgeChallenge: function (zone, mode, ttlSeconds, reason) {
      return leverCall("POST", zone, JSON.stringify({ mode: mode, ttl_seconds: ttlSeconds, reason: reason || "" }));
    },
    clearEdgeChallenge: function (zone) {
      return leverCall("DELETE", zone, null);
    },
    getTraffic: function (key, fromISO, toISO, step) {
      var qs = "key=" + encodeURIComponent(key);
      if (fromISO) qs += "&from=" + encodeURIComponent(fromISO);
      if (toISO) qs += "&to=" + encodeURIComponent(toISO);
      if (step) qs += "&step=" + step;
      return getJSON("/api/v1/traffic?" + qs)
        .then(function (r) { return { available: !!r.available, points: r.points || [] }; })
        .catch(function () { return { available: false, points: [] }; });
    },
    aggregate: function () {
      var inM = 0, outM = 0, inP = 0, outP = 0;
      cache.hosts.forEach(function (hHost) {
        inM += hHost.rates.mbps || 0; inP += hHost.rates.pps || 0;
        outM += hHost.out_rates.mbps || 0; outP += hHost.out_rates.pps || 0;
      });
      return { in_mbps: inM, out_mbps: outM, in_pps: inP, out_pps: outP };
    },

    ban: function (ip) {
      return request("/api/v1/ban", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip: ip })
      }).then(function (res) {
        return res.json().catch(function () { return {}; }).then(function (body) {
          if (res.ok) return { ok: true, ban: mapBan(body) };
          /* a refusal is never in GET /bans, and the engine stamps no time on
             it: the console records when it was told */
          if (res.status === 409) {
            var b = mapBan(body);
            b.rejected_at = new Date().toISOString();
            b.manual = true; /* the engine refuses before it records who asked */
            rejections.unshift(b);
            return { ok: false, reason: b.reason };
          }
          if (res.status === 403) return { ok: false, reason: "cross_tenant" };
          return { ok: false, reason: (body && body.error) || "error" };
        });
      });
    },
    unban: function (ip) {
      return request("/api/v1/unban", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ ip: ip })
      }).then(function (res) { return { ok: res.ok }; });
    },
    reload: function () {
      return request("/api/v1/config/reload", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: "{}"
      }).then(function (res) { return { ok: res.ok }; });
    }
  };
})(window);
