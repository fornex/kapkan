/* hosts.js — Hosts: every address Kapkan watches, the attacked and the
   busiest first, each with fifteen minutes of its own traffic, how far it is
   from its learned normal, and — opened — its traffic per protocol against
   its group's thresholds.

   Read from /hosts, polled every 3 s. The chart is what app.js samples into
   thirty-second buckets for each host (state.buf.hostHist), so it fills while
   the page is open. A host's normal is the baseline the engine learns for it,
   present only where its group has baselines on. The per-protocol thresholds
   are the group's own: the engine never derives those from the baseline, so
   they are exactly what an attack on that protocol is measured against. The
   totals' effective thresholds are not shown here, because the API does not
   say whether a host's baseline has warmed up enough to set them. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h, V = w.Views, A = K.atk;

  /* the three totals: their field in rates and baselines, their place in a
     bucket (outgoing adds 3), and how a value of them reads */
  var METRIC = {
    pps:  { field: "pps", slot: 0, fmt: function (v) { return I.pps(v); } },
    mbps: { field: "mbps", slot: 1, fmt: function (v) { return I.mbps(v); } },
    fps:  { field: "flows_per_sec", slot: 2, fmt: function (v) { return I.fps(v); } }
  };
  var METRICS = ["pps", "mbps", "fps"];
  /* per protocol: the rates' fields, which are also the thresholds' keys */
  var PROTOS = [
    { name: "UDP", pps: "udp_pps", mbps: "udp_mbps" },
    { name: "TCP", pps: "tcp_pps", mbps: "tcp_mbps" },
    { name: "TCP SYN", pps: "tcp_syn_pps", mbps: "tcp_syn_mbps" },
    { name: "ICMP", pps: "icmp_pps", mbps: "icmp_mbps" },
    { key: "hs.frag", pps: "frag_pps", mbps: "frag_mbps" }
  ];

  /* an order for addresses that reads as one: 203.0.113.11 after .10, not
     after .100; IPv6 after IPv4 */
  function addrKey(a) {
    var p = String(a).split(".");
    if (p.length !== 4) return "~" + a;
    return p.map(function (x) { return ("00" + x).slice(-3); }).join(".");
  }
  function groupOf(ctx, name) {
    for (var i = 0; i < ctx.groups.length; i++) if (ctx.groups[i].name === name) return ctx.groups[i];
    return null;
  }
  /* the live host attacks by address and direction */
  function attacksBy(ctx) {
    var by = {};
    ctx.attacks.active.forEach(function (a) {
      if (a.scope === "group") return;
      (by[a.target] = by[a.target] || {})[a.direction === "outgoing" ? "out" : "in"] = a;
    });
    return by;
  }

  /* The host's buckets laid on the last fifteen minutes, oldest first; a
     slot no poll fell in stays empty. The newest is the bucket still
     filling. */
  function bucketsOf(ctx, target, idx, hotKey) {
    var b = ctx.buf, e = b.hostHist[target], n = b.hostBuckets, first = (b.hostSlot || 0) - n + 1, out = [];
    for (var i = 0; i < n; i++) out.push(null);
    if (!e) return out;
    e.done.forEach(function (x) { var k = x.slot - first; if (k >= 0 && k < n) out[k] = { v: x.v[idx], hot: x[hotKey] }; });
    if (e.n) { var k = e.slot - first; if (k >= 0 && k < n) out[k] = { v: e.sum[idx] / e.n, hot: e[hotKey] }; }
    return out;
  }
  /* what a host is ranked by: its last full bucket, so the order holds for
     thirty seconds instead of reshuffling under the pointer every poll; the
     one still filling, or the live rate, until it has one */
  function rankOf(ctx, x, idx, live) {
    var e = ctx.buf.hostHist[x.target];
    if (e && e.done.length) return e.done[e.done.length - 1].v[idx];
    if (e && e.n) return e.sum[idx] / e.n;
    return live;
  }

  /* ---------- a row ---------- */
  function spark(ctx, x, dir, M, norm) {
    var out = dir === "outgoing", bars = bucketsOf(ctx, x.target, (out ? 3 : 0) + M.slot, out ? "hotOut" : "hotIn");
    var max = norm || 0, seen = [];
    bars.forEach(function (b) { if (b) { seen.push(b.v); if (b.v > max) max = b.v; } });
    max = (max || 1) * 1.1;
    var kids = [h("span", { class: "hs-spark__bars" }, bars.map(function (b) {
      var el = h("span", { class: "hs-spark__bar" + (!b ? " is-gap" : b.hot ? " is-attack" : "") });
      if (b) el.style.height = Math.max(4, Math.round(b.v / max * 100)) + "%";
      return el;
    }))];
    if (norm) {
      var line = h("span", { class: "hs-spark__norm", attrs: { "aria-hidden": "true" } });
      line.style.bottom = Math.round(norm / max * 100) + "%";
      kids.push(line);
    }
    var aria = seen.length
      ? I.t(norm ? "hs.spark.aria.norm" : "hs.spark.aria", { t: x.target, from: M.fmt(seen[0]), to: M.fmt(seen[seen.length - 1]), norm: norm ? M.fmt(norm) : "" })
      : I.t("hs.spark.none");
    return h("div", { class: "hs-spark", attrs: { role: "img", "aria-label": aria } }, kids);
  }
  /* Why a host has no normal yet. The engine learns one per host and
     direction only where it judges that host: never for a member of a
     calculation: total group (the group's sum has the normal), and never for
     a direction the group sets no thresholds for. (A whitelisted host is not
     judged either, but /hosts does not say which ones are.) */
  function noNormKey(g, out) {
    if (!g || !g.baseline) return "hs.norm.off";
    if (g.calc === "total") return "hs.norm.total";
    if (out && !g.thresholds_out) return "hs.norm.noout";
    return "hs.norm.learning";
  }
  /* now against the host's learned normal, in the chosen unit */
  function normCell(cur, norm, g, hot, M, out) {
    if (norm == null) return h("div", { class: "hs-norm" }, [
      h("div", { class: "hs-norm__x is-none", text: "—" }),
      h("div", { class: "hs-norm__sub", text: I.t(noNormKey(g, out)) })
    ]);
    var ratio = norm > 0 ? cur / norm : null;
    return h("div", { class: "hs-norm" }, [
      h("div", { class: "hs-norm__x mono" + (hot ? " is-attack" : ""), text: ratio == null ? "—" : I.t("hs.norm.x", { x: A.multText(ratio) }) }),
      h("div", { class: "hs-norm__sub", text: I.t("hs.norm.is", { v: M.fmt(norm) }) })
    ]);
  }
  function trafficCell(r, key) {
    var rest = METRICS.filter(function (k) { return k !== key; }).map(function (k) { return METRIC[k].fmt(r[METRIC[k].field] || 0); });
    return h("div", { class: "hs-tr" }, [
      h("div", { class: "hs-tr__now mono", text: METRIC[key].fmt(r[METRIC[key].field] || 0) }),
      h("div", { class: "hs-tr__rest mono", text: rest.join(" · ") })
    ]);
  }
  /* An attack in the direction on screen is the row's state; one the other
     way is named as such, so a host attacking outward is never "calm" on the
     incoming list. Either opens the attack's page. */
  function stateCell(ctx, own, other) {
    var a = own || other;
    if (!a) return h("span", { class: "hs-calm" }, [h("span", { class: "mi-dot tone-calm", attrs: { "aria-hidden": "true" } }), I.t("hs.calm")]);
    var m = A.mult(a), mx = m != null ? A.multText(m) + "×" : "—";
    var key = own ? "hs.atk" : a.direction === "outgoing" ? "hs.atk.out" : "hs.atk.in";
    return h("button", { class: "hs-atk" + (own ? "" : " is-other"), attrs: { type: "button", title: I.t("ov.at.open", { t: a.target }) },
      onclick: function () { ctx.actions.openAttack(a); } }, [h("span", { class: "at-chip__dot", attrs: { "aria-hidden": "true" } }), I.t(key, { m: mx })]);
  }
  function detail(x, dir, key, g) {
    var r = (dir === "outgoing" ? x.out_rates : x.rates) || {};
    var th = g ? (dir === "outgoing" ? g.thresholds_out : g.thresholds) : null;
    /* per protocol there are packets and megabits; flows are counted only in
       total, so the flows view lists packets here */
    var unit = key === "mbps" ? "mbps" : "pps", fmt = unit === "mbps" ? METRIC.mbps.fmt : METRIC.pps.fmt;
    var cells = PROTOS.map(function (p) {
      var v = r[p[unit]] || 0, limit = th ? th[p[unit]] || 0 : 0, ratio = limit ? v / limit : null, over = ratio != null && ratio >= 1;
      var kids = [
        h("div", { class: "hs-proto__head" }, [h("span", { text: p.key ? I.t(p.key) : p.name }),
          ratio != null ? h("span", { class: "mono hs-proto__x" + (over ? " is-attack" : ""), text: A.multText(ratio) + "×" }) : null]),
        h("div", { class: "hs-proto__v mono", text: fmt(v) })
      ];
      if (limit) {
        var fill = h("span", { class: "hs-proto__fill" + (over ? " is-attack" : "") });
        fill.style.width = Math.max(1, Math.min(100, ratio * 100)).toFixed(1) + "%";
        kids.push(h("span", { class: "hs-proto__bar", attrs: { "aria-hidden": "true" } }, fill));
      }
      kids.push(h("div", { class: "hs-proto__lim mono", text: limit ? I.t("hs.limit", { v: fmt(limit) }) : I.t("hs.nolimit") }));
      return h("div", { class: "hs-proto" }, kids);
    });
    return h("div", { class: "hs-detail" }, [
      h("p", { class: "hs-detail__title", text: I.t(th ? "hs.proto.title" : "hs.proto.title.none", { g: x.group }) }),
      h("div", { class: "hs-protos" }, cells)
    ]);
  }
  function row(ctx, x, i, dir, key, by) {
    var M = METRIC[key], out = dir === "outgoing";
    var r = (out ? x.out_rates : x.rates) || {}, bl = out ? x.out_baseline : x.baseline;
    var norm = bl && bl[M.field] != null ? bl[M.field] : null, g = groupOf(ctx, x.group);
    var atk = by[x.target] || {}, own = out ? atk.out : atk["in"], other = out ? atk["in"] : atk.out;
    var openKey = "host:" + x.target, open = ctx.state.expanded.has(openKey);
    return h("li", { class: "hs-row" + (open ? " is-open" : ""), dataset: { target: x.target } }, [
      h("div", { class: "hs-row__main" }, [
        h("span", { class: "hs-rank mono", text: I.num(i + 1) }),
        h("div", { class: "hs-id" }, [h("div", { class: "hs-ip mono", text: x.target }), h("div", { class: "hs-grp", text: I.t("at.card.group", { g: x.group }) })]),
        spark(ctx, x, dir, M, norm),
        normCell(r[M.field] || 0, norm, g, !!own, M, out),
        trafficCell(r, key),
        h("div", { class: "hs-state" }, stateCell(ctx, own, other)),
        h("button", { class: "icon-btn icon-btn--sm hs-exp", attrs: { type: "button", "aria-expanded": String(open),
          "aria-label": I.t(open ? "hs.collapse" : "hs.expand", { t: x.target }) },
          onclick: function () { ctx.actions.toggleHost(openKey); } }, w.icon("chevron-down"))
      ]),
      open ? detail(x, dir, key, g) : null
    ]);
  }

  /* ---------- the page ---------- */
  function hosts(root, ctx) {
    var st = ctx.state, dir = st.hostDir === "outgoing" ? "outgoing" : "incoming", key = METRIC[st.hostMetric] ? st.hostMetric : "pps";
    var M = METRIC[key], idx = (dir === "outgoing" ? 3 : 0) + M.slot, by = attacksBy(ctx);
    var q = (st.hostQ || "").trim().toLowerCase(), all = ctx.hosts;
    var list = q ? all.filter(function (x) { return x.target.toLowerCase().indexOf(q) >= 0 || String(x.group || "").toLowerCase().indexOf(q) >= 0; }) : all.slice();
    var items = list.map(function (x) {
      var r = (dir === "outgoing" ? x.out_rates : x.rates) || {}, atk = by[x.target] || {};
      return { x: x, hot: !!(dir === "outgoing" ? atk.out : atk["in"]), rank: rankOf(ctx, x, idx, r[M.field] || 0), key: addrKey(x.target) };
    });
    items.sort(function (p, q2) {
      /* a full address in the search names one host: 203.0.113.1 before .10 */
      if (q && (p.x.target === q) !== (q2.x.target === q)) return p.x.target === q ? -1 : 1;
      if (p.hot !== q2.hot) return p.hot ? -1 : 1;
      return (q2.rank - p.rank) || (p.key < q2.key ? -1 : p.key > q2.key ? 1 : 0);
    });
    var shown = items.slice(0, st.hostShown);

    var search = h("label", { class: "at-search" }, [
      w.icon("search"),
      h("span", { class: "sr-only", text: I.t("hs.search.label") }),
      h("input", { class: "at-search__in mono", type: "search", placeholder: I.t("at.search.ph"), autocomplete: "off", spellcheck: "false",
        dataset: { hostq: "1" }, value: st.hostQ || "", oninput: function (e) { ctx.actions.setHostQuery(e.target.value); } })
    ]);
    function seg(label, items2, cur, set) {
      return h("div", { class: "seg at-seg", attrs: { role: "group", "aria-label": label } }, items2.map(function (it) {
        var on = it.v === cur;
        return h("button", { class: "seg__btn" + (on ? " is-on" : ""), attrs: { type: "button", "aria-pressed": String(on) }, text: it.label, onclick: function () { set(it.v); } });
      }));
    }
    var tools = [
      search,
      seg(I.t("at.f.dir"), [{ v: "incoming", label: I.t("hs.in") }, { v: "outgoing", label: I.t("hs.out") }], dir, ctx.actions.setHostDir),
      seg(I.t("ov.tr.units"), [{ v: "pps", label: "pps" }, { v: "mbps", label: K.splitUnit(I.mbps(0))[1] }, { v: "fps", label: I.t("at.unit.flows") }], key, ctx.actions.setHostMetric)
    ];
    var sub = all.length ? I.plural(all.length, "hsWatched") + " · " + I.t("hs.sub.order") : I.t("hs.sub.none");

    var body;
    if (!all.length) {
      body = h("section", { class: "ov-card at-calm" }, [
        h("h2", { class: "at-calm__title", text: I.t("hs.empty.title") }),
        h("p", { class: "ov-card__sub", text: I.t("hs.empty.sub") })
      ]);
    } else if (!items.length) {
      body = h("section", { class: "ov-card at-calm" }, [
        h("p", { class: "ov-card__sub", text: I.t("hs.none.found", { q: st.hostQ.trim() }) }),
        h("div", {}, h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button" }, text: I.t("hs.search.reset"), onclick: function () { ctx.actions.setHostQuery(""); } }))
      ]);
    } else {
      var legend = h("div", { class: "tr__legend hs-legend" }, [
        h("span", {}, [h("span", { class: "tr__key" }), I.t("hs.leg.traffic")]),
        h("span", {}, [h("span", { class: "tr__key is-attack" }), I.t("at.leg.attack")]),
        h("span", {}, [h("span", { class: "tr__key is-base" }), I.t("hs.leg.norm")])
      ]);
      var head = h("div", { class: "hs-row__main hs-head", attrs: { "aria-hidden": "true" } }, [
        h("span", { text: "#" }), h("span", { text: I.t("hs.col.host") }), h("span", { text: I.t("hs.col.chart") }),
        h("span", { text: I.t("hs.col.norm") }), h("span", { class: "num", text: I.t("hs.col.traffic") }), h("span", { text: I.t("hs.col.state") }), h("span")
      ]);
      var foot = [h("span", { class: "hs-foot__n", text: I.t(q ? "hs.shown.found" : "hs.shown", { n: I.num(shown.length), f: I.num(items.length), m: I.num(all.length) }) })];
      if (shown.length < items.length) foot.push(h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button" },
        text: I.t("hs.more", { n: I.num(Math.min(items.length - shown.length, 50)) }), onclick: function () { ctx.actions.moreHosts(); } }));
      body = h("section", { class: "ov-card hs-card", attrs: { "aria-label": I.t(dir === "outgoing" ? "hs.aria.out" : "hs.aria.in") } }, [
        legend,
        h("div", { class: "hs-scroll" }, h("div", { class: "hs-table" }, [
          head,
          h("ul", { class: "hs-list" }, shown.map(function (it, i) { return row(ctx, it.x, i, dir, key, by); }))
        ])),
        h("div", { class: "hs-foot" }, foot)
      ]);
    }

    /* The rows are reconciled by position, so a host that moves up or down
       hands its place to another; keyboard focus follows the host it was on. */
    var af = document.activeElement, holder = af && af.closest ? af.closest(".hs-row") : null;
    var keepT = holder ? holder.dataset.target : null, keepSel = holder ? (af.classList.contains("hs-exp") ? ".hs-exp" : af.classList.contains("hs-atk") ? ".hs-atk" : null) : null;
    K.mount(root, [V.viewHead(I.t("nav.hosts"), sub, all.length ? tools : null), body]);
    if (keepT && keepSel) {
      var back = root.querySelector('.hs-row[data-target="' + keepT + '"] ' + keepSel);
      if (back && back !== document.activeElement) back.focus();
    }
    /* the search box keeps what was typed, and a reset has to show in it */
    var box = root.querySelector("[data-hostq]");
    if (box && box.value !== (st.hostQ || "")) box.value = st.hostQ || "";
  }

  V.hosts = hosts;
})(window);
