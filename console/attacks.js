/* attacks.js — the Attacks section: every attack in one place (a table of
   the ones going on, a table of the ones that ended) and one attack's own
   page, which replaced the side drawer.

   Read from what the console already polls (attacks, bans, hosts, status);
   no new endpoint. The charts draw what app.js samples on every poll for
   each live attack (state.buf.atk): the attack's own rates, which the engine
   re-reads on every request, so a row shows the attack as it is now, not as
   it was when it was caught. What the API does not keep is not made up: a
   peak is shown only where this page saw it, and the time of each rung is
   the ladder's (start + after_seconds), which is when the engine moves up. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h, V = w.Views;
  var A = K.atk, ACT = A.ACT, actName = A.actName, toneOf = A.toneOf, chip = A.chip, targetOf = A.targetOf,
      mult = A.mult, multText = A.multText, startedMs = A.startedMs, protOf = A.protOf,
      nextRung = A.nextRung, countdown = K.countdown, splitUnit = K.splitUnit, niceCeil = K.niceCeil;

  /* ===================== reading an attack ===================== */
  function isGroup(a) { return a.scope === "group"; }
  /* a live attack's ended_at is Go's zero time (year 1), not absent */
  function endedMs(a) { var ms = a.ended_at ? new Date(a.ended_at).getTime() : 0; return ms > 0 ? ms : 0; }
  function groupOf(ctx, name) {
    for (var i = 0; i < ctx.groups.length; i++) if (ctx.groups[i].name === name) return ctx.groups[i];
    return null;
  }
  function cap(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : s; }
  /* a value in the unit of the metric that fired: Gb/s for the bandwidth
     metrics, the metric's own name beside a count (pps, udp_pps, …) */
  function fmtMetric(v, metric) {
    v = v || 0;
    if (metric === "mbps") return I.mbps(v);
    if (/_mbps$/.test(metric)) return I.mbps(v) + " " + metric.slice(0, -5);
    if (metric === "flows_per_sec") return I.fps(v);
    return I.abbr(v, metric || "");
  }
  /* A translated phrase with the target spliced in where {t} stands: the
     phrase keeps its own word order and the address can still be mono. */
  function phrase(key, vars, target, mono) {
    var s = I.t(key, vars), i = s.indexOf("{t}");
    if (i < 0) return [s];
    return [s.slice(0, i), h("span", { class: mono ? "mono" : null, text: target }), s.slice(i + 3)];
  }
  /* a time of day, with the date when it was not today; to the second for
     the summary, where it lands in a ticket */
  function whenText(ms, seconds) {
    var d = new Date(ms);
    if (d.toDateString() !== new Date().toDateString()) return I.datetime(d);
    return seconds ? I.time(d) : I.timeShort(d);
  }
  /* the gap between two rungs: "45 s", "2 min", or "1m 45s" for the rest */
  function delayText(sec) {
    if (sec < 60) return I.t("ov.plan.sec", { n: I.num(sec) });
    if (sec % 60 === 0) return I.t("ov.plan.min", { n: I.num(sec / 60) });
    return I.duration(sec);
  }

  /* The bans by address, built once per render: an ended attack looks its
     own up, and the history holds one ban for every address ever banned. */
  function bansBy(ctx) {
    if (ctx.bansBy) return ctx.bansBy;
    var by = {};
    ctx.bans.active.concat(ctx.bans.history).forEach(function (b) { (by[b.target] = by[b.target] || []).push(b); });
    return (ctx.bansBy = by);
  }
  /* The ban an attack's mitigation lived on. The engine keeps one ban per
     address, the newest, so an attack finds its own only until a later attack
     on the same address replaces it. Matched by time: a ban is created with
     its attack, never before it. */
  function banOf(a, ctx) {
    if (isGroup(a)) return null;
    var list = bansBy(ctx)[a.target] || [], t0 = startedMs(a) - 5000, t1 = a.active ? Infinity : endedMs(a);
    for (var i = 0; i < list.length; i++) {
      var bs = new Date(list[i].started_at).getTime();
      if (bs >= t0 && bs <= t1) return list[i];
    }
    return null;
  }
  /* The ladder and the rung it reached. A live attack's is its ban's (api.js
     joined it); an ended one's comes from its ban in the history while the
     engine still has it, else from the group's ladder by elapsed time, which
     is how the engine moves up. A group attack's is the alert alone. `past`
     asks for what happened rather than what holds now: a live attack whose
     ban was lifted only reports now, but its ban's rungs did go up. */
  function ladderOf(a, ctx, past) {
    var b = !a.active || (past && a.stopped) ? banOf(a, ctx) : null;
    var own = b && b.escalation && b.escalation.length;
    var esc = own ? b.escalation : a.escalation, step = own ? b.escalation_step : a.escalation_step;
    if (!esc || !esc.length) esc = [{ after_seconds: 0, action: "none" }];
    /* the engine climbs a ladder from its ban's start, not the attack's */
    var from = own ? new Date(b.started_at).getTime() : A.ladderFrom(a);
    return { esc: esc, step: Math.max(0, Math.min(step || 0, esc.length - 1)), from: from };
  }
  /* How an ended attack ended: the method it was held with at the end, and
     why that stopped, from its ban while the engine still has it. */
  var WHY = { "attack ended": "at.end.calm", "carpet attack ended": "at.end.calm", "ttl expired": "at.end.ttl",
              "manual unban": "at.end.manual", "target left configured networks": "at.end.left",
              "prefix left configured networks": "at.end.left", "all scrubbing nodes lost": "at.end.nodes",
              /* api.js folds both whitelist reasons into one token */
              whitelisted: "at.end.wl" };
  /* why the engine fell back to another method, in the reader's language;
     a reason this console does not know is shown as the engine wrote it */
  var FB_WHY = { "primary announce rejected by peer": "at.fb.rejected",
                 "primary announce rejected by peer during escalation": "at.fb.rejected",
                 "all scrubbing nodes lost": "at.fb.nodes" };
  /* why a ban that is over stopped, and when */
  function whyOver(b) {
    var key = WHY[b.reason], t = b.withdrawn_at ? I.timeShort(new Date(b.withdrawn_at)) : "";
    return key ? I.t(key, { t: t }) : (b.reason || "");
  }
  function endOf(a, ctx) {
    if (isGroup(a)) return { method: "none", note: I.t("at.rung.group") };
    var b = banOf(a, ctx);
    if (a.ban_state === "rejected" || (b && b.state === "rejected")) return { method: "none", note: I.t("at.end.rejected"), ban: b };
    if (b) {
      var m = b.method || "none";
      if (b.state === "active") return { method: m, note: I.t("at.end.held"), ban: b };
      var note = whyOver(b);
      if (m === "dataplane" && a.dataplane && a.dataplane.packets) note += " · " + I.t("at.end.dropped", { n: I.abbr(a.dataplane.packets) });
      return { method: m, note: note, ban: b };
    }
    var g = groupOf(ctx, a.group);
    if (g && !g.ban_enabled) return { method: "none", note: I.t("at.end.alertonly") };
    /* a later attack on the address replaced this one's ban */
    var L = ladderOf(a, ctx);
    return { method: L.esc[L.step].action, note: "" };
  }
  /* the protection an attack has now, or the one it ended with */
  function protNow(a, ctx) { return a.active ? (isGroup(a) ? "none" : protOf(a, ctx)) : endOf(a, ctx).method; }

  /* what app.js sampled for the attack: [{t, v}] of one field */
  function samples(ctx, a, field) {
    var b = ctx.buf.atk[A.key(a)], out = [];
    if (!b) return out;
    for (var i = 0; i < b.t.length; i++) if (b[field][i] != null) out.push({ t: b.t[i], v: b[field][i] });
    return out;
  }
  /* at most n bars, each the mean of its samples; a bar is the attack's when
     any of its samples fell inside it */
  function buckets(pts, n, t0, t1) {
    var size = Math.max(1, Math.ceil(pts.length / n)), out = [];
    for (var j = 0; j < pts.length; j += size) {
      var chunk = pts.slice(j, j + size), sum = 0, hot = false;
      for (var k = 0; k < chunk.length; k++) { sum += chunk[k].v; if (chunk[k].t >= t0 && chunk[k].t <= t1) hot = true; }
      out.push({ v: sum / chunk.length, hot: hot, t: chunk[chunk.length - 1].t });
    }
    return out;
  }
  function withdrawBtn(a, ctx, large) {
    return h("button", { class: "btn at-withdraw" + (large ? " is-lg" : ""), attrs: { type: "button", "data-act": "withdraw" }, text: I.t("at.withdraw"),
      onclick: function (e) { ctx.actions.withdraw(e.currentTarget, a.target, protOf(a, ctx)); } });
  }
  function openLabel(a) { return I.t(isGroup(a) ? "at.open.group" : "ov.at.open", { t: targetOf(a) }); }
  function targetName(a) { return isGroup(a) && !a.group ? I.t("at.card.sum") : isGroup(a) ? I.t("at.card.group", { g: a.group }) : targetOf(a); }

  /* ===================== the list ===================== */
  /* "udp to 443 and 80 · 96% of the traffic": what the sample says the
     vector is made of */
  function vectorSub(a) {
    var s = a.sample, c = a.classification || {}, head = "";
    var proto = s && s.protocols && s.protocols.length ? s.protocols[0].key : "";
    if (proto && c.src_port) head = I.t("at.vsub.from", { proto: proto, port: c.src_port });
    else if (proto) {
      var ports = (s.top_dst_ports || []).slice(0, 2).map(function (p) { return p.key; });
      head = ports.length ? I.t("at.vsub.to", { proto: proto, ports: ports.join(I.t("ov.at.and")) }) : proto;
    }
    var share = c.confidence ? I.t("at.vsub.share", { p: I.pct(c.confidence) }) : "";
    return [head, share].filter(Boolean).join(" · ");
  }

  /* the ladder as segments, the rungs reached in their colours, each named
     below; the sentence under it says the same in words, for every reader */
  function stepsBar(a, ctx) {
    var L = ladderOf(a, ctx), cols = "repeat(" + L.esc.length + ", minmax(0, 1fr))";
    var bars = h("div", { class: "at-steps__bars" }, L.esc.map(function (st, i) {
      return h("span", { class: "at-steps__bar" + (i <= L.step ? " tone-" + toneOf(st.action) : "") });
    }));
    var names = h("div", { class: "at-steps__names" }, L.esc.map(function (st, i) {
      return h("span", { class: i === L.step ? "is-on" : null, text: actName(st.action) });
    }));
    bars.style.gridTemplateColumns = cols;
    names.style.gridTemplateColumns = cols;
    return h("div", { class: "at-steps", attrs: { "aria-hidden": "true" } }, [bars, names]);
  }
  /* what is being done, and what comes next */
  function rungLine(a, ctx) {
    var prot = protNow(a, ctx), nx = nextRung(a);
    var kids = [h("b", { text: actName(prot) }), " — " + (isGroup(a) ? I.t("at.rung.group") : ACT[prot] ? I.t(ACT[prot].now) : "")];
    if (nx) kids.push("; " + I.t("at.rung.next", { action: actName(nx.action) }) + " ", countdown(nx.atMs));
    else if (prot !== "none") kids.push("; " + I.t("at.rung.hold"));
    return h("div", { class: "at-rung" }, kids);
  }

  /* One attack going on: a row, and under it, when opened, the chart with its
     scale and the ladder. The address opens the attack's own page. */
  function liveRow(a, ctx) {
    var m = mult(a), group = isGroup(a), t0 = startedMs(a), r = a.rates || {}, prot = protNow(a, ctx), nx = nextRung(a);
    var openKey = "atk:" + A.key(a), open = ctx.state.expanded.has(openKey);
    return h("li", { class: "at-row" + (open ? " is-open" : ""), attrs: { "aria-label": I.t("at.card.aria", { t: targetName(a) }), "data-akey": A.key(a) } }, [
      h("div", { class: "at-row__main" }, [
        h("div", { class: "at-row__id" }, [
          h("button", { class: "at-link at-row__ip" + (group ? "" : " mono"), attrs: { type: "button", "aria-label": openLabel(a), "data-act": "open" }, text: targetName(a),
            onclick: function () { ctx.actions.openAttack(a); } }),
          h("div", { class: "at-row__sub", text: group ? I.t("at.card.sum") : I.t("at.card.group", { g: a.group }) })
        ]),
        h("div", { class: "at-row__dir" }, A.dirTag(a)),
        h("div", { class: "at-row__vec" }, [
          h("div", { text: I.label("attackType", a.classification.type) }),
          h("div", { class: "at-row__sub", text: vectorSub(a) })
        ]),
        h("div", { class: "at-row__force" }, [
          h("div", { class: "at-row__fig mono" + (m != null && m >= 1 ? " is-attack" : ""), text: m != null ? multText(m) + "×" : "—" }),
          h("div", { class: "at-row__sub", text: I.t("at.card.thr", { v: fmtMetric(a.threshold, a.metric) }) })
        ]),
        h("div", { class: "at-row__now" }, [
          h("div", { class: "at-row__fig mono", text: I.mbps(r.mbps || 0) }),
          h("div", { class: "at-row__sub mono", text: I.pps(r.pps || 0) })
        ]),
        h("div", { class: "at-row__time" }, [
          h("div", { class: "at-row__fig mono" }, K.since(t0)),
          h("div", { class: "at-row__sub", text: I.t("at.row.since", { t: whenText(t0) }) })
        ]),
        h("div", { class: "at-row__prot" }, [
          chip(prot),
          nx ? h("div", { class: "at-row__sub" }, [I.t("at.rung.next", { action: actName(nx.action) }) + " ", countdown(nx.atMs)]) : null
        ]),
        h("button", { class: "icon-btn icon-btn--sm hs-exp", attrs: { type: "button", "aria-expanded": String(open), "data-act": "expand",
          "aria-label": I.t(open ? "at.row.collapse" : "at.row.expand", { t: targetName(a) }) },
          onclick: function () { ctx.actions.toggleHost(openKey); } }, w.icon("chevron-down"))
      ]),
      open ? liveDetail(a, ctx, t0) : null
    ]);
  }
  function liveDetail(a, ctx, t0) {
    var pts = samples(ctx, a, "v"), fmt = function (v) { return fmtMetric(v, a.metric); };
    var kids = [h("p", { class: "hs-detail__title", text: I.t("at.row.chart", { m: I.label("metric", a.metric) }) })];
    kids = kids.concat(pts.length < 2 ? note(I.t("at.chart.wait")) : bigChart(a, ctx, pts, a.metric, fmt, t0, Infinity));
    return h("div", { class: "hs-detail at-row__detail" }, kids.concat([
      h("div", { class: "at-row__ladder" }, [stepsBar(a, ctx), rungLine(a, ctx)]),
      ctx.role === "operator" && A.withdrawable(a, ctx) ? h("div", {}, withdrawBtn(a, ctx)) : null
    ]));
  }
  function liveCard(ctx, shown) {
    var col = function (k, cls) { return h("span", { class: cls || null, text: I.t(k) }); };
    return h("section", { class: "ov-card at-live", attrs: { "aria-label": I.t("nav.attacks") } }, h("div", { class: "hs-scroll" }, h("div", { class: "at-live__table" }, [
      h("div", { class: "at-row__main hs-head", attrs: { "aria-hidden": "true" } }, [
        col("at.col.target"), col("at.col.dir"), col("at.col.vector"), col("at.col.force"), col("hs.col.traffic"), col("at.col.time"), col("at.col.prot"), h("span")
      ]),
      h("ul", { class: "hs-list" }, shown.map(function (a) { return liveRow(a, ctx); }))
    ])));
  }

  /* ---------- the filters ---------- */
  function matcher(f, ctx) {
    var q = (f.q || "").trim().toLowerCase();
    return function (a) {
      if (f.scope === "host" && isGroup(a)) return false;
      if (f.scope === "group" && !isGroup(a)) return false;
      if (f.dir && (a.direction === "outgoing" ? "outgoing" : "incoming") !== f.dir) return false;
      if (f.type && a.classification.type !== f.type) return false;
      if (f.group && a.group !== f.group) return false;
      if (f.prot && protNow(a, ctx) !== f.prot) return false;
      if (q && String(targetOf(a) || "").toLowerCase().indexOf(q) < 0 && String(a.group || "").toLowerCase().indexOf(q) < 0) return false;
      return true;
    };
  }
  function anyFilter(f) { return !!(f.scope || f.dir || f.type || f.group || f.prot || f.q); }
  function resetBtn(ctx) {
    return h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button" }, text: I.t("at.f.reset"), onclick: function () { ctx.actions.resetFilters(); } });
  }

  /* The filter row. A choice counts the attacks going on, since that is
     what an operator under pressure filters; a protection or a vector shows
     up as a choice only while some attack has it. */
  function filterRow(ctx, act, rec) {
    var f = ctx.state.filters, n = act.length, all = act.concat(rec);
    function count(pred) { var c = 0; act.forEach(function (a) { if (pred(a)) c++; }); return c; }
    function lbl(text, c) { return n ? text + " · " + I.num(c) : text; }
    function seg(key, label, items) {
      return h("div", { class: "seg at-seg", attrs: { role: "group", "aria-label": label } }, items.map(function (it) {
        var on = (f[key] || "") === it.v;
        return h("button", { class: "seg__btn" + (on ? " is-on" : ""), attrs: { type: "button", "aria-pressed": String(on) }, text: it.label,
          onclick: function () { ctx.actions.setFilter(key, it.v); } });
      }));
    }
    /* A pill showing "Vector: any" with the native select laid over it,
       transparent: the whole pill opens the list, and the list is the
       platform's own, keyboard and screen reader included. */
    function pick(key, label, anyLabel, options) {
      var cur = anyLabel;
      options.forEach(function (o) { if (o.v === f[key]) cur = o.label; });
      var sel = h("select", { class: "at-pick__sel", dataset: { filter: key }, attrs: { "aria-label": label },
        onchange: function (e) { ctx.actions.setFilter(key, e.target.value); } },
        [h("option", { attrs: { value: "" }, text: anyLabel })].concat(options.map(function (o) {
          return h("option", { attrs: { value: o.v, selected: f[key] === o.v ? "" : null }, text: o.label });
        })));
      return h("span", { class: "at-pick" + (f[key] ? " is-on" : "") }, [
        h("span", { class: "at-pick__k", attrs: { "aria-hidden": "true" }, text: label + ":" }),
        h("span", { class: "at-pick__v", attrs: { "aria-hidden": "true" }, text: cur }),
        w.icon("chevron-down"), sel
      ]);
    }
    function isOut(a) { return a.direction === "outgoing"; }

    var prots = {}, types = {}, groups = {};
    all.forEach(function (a) { prots[protNow(a, ctx)] = true; types[a.classification.type] = true; if (a.group) groups[a.group] = true; });
    ctx.groups.forEach(function (g) { groups[g.name] = true; });
    if (f.prot) prots[f.prot] = true;
    if (f.type) types[f.type] = true;
    if (f.group) groups[f.group] = true;
    prots.none = true;
    var order = ["none", "flowspec", "dataplane", "divert", "blackhole"];
    Object.keys(prots).forEach(function (p) { if (order.indexOf(p) < 0) order.push(p); });

    var kids = [
      seg("dir", I.t("at.f.dir"), [
        { v: "", label: lbl(I.t("at.f.all"), n) },
        { v: "incoming", label: lbl(I.t("at.f.in"), count(function (a) { return !isOut(a); })) },
        { v: "outgoing", label: lbl(I.t("at.f.out"), count(isOut)) }
      ]),
      seg("scope", I.t("at.f.scope"), [
        { v: "", label: I.t("at.f.anytarget") }, { v: "host", label: I.t("at.f.hosts") }, { v: "group", label: I.t("at.f.groups") }
      ]),
      seg("prot", I.t("at.f.prot"), [{ v: "", label: I.t("at.f.anyprot") }].concat(order.filter(function (p) { return prots[p]; }).map(function (p) {
        return { v: p, label: lbl(p === "none" ? I.t("at.f.unprot") : actName(p), count(function (a) { return protNow(a, ctx) === p; })) };
      }))),
      pick("type", I.t("at.f.vector"), I.t("at.f.anyvector"), Object.keys(types).map(function (t) { return { v: t, label: I.label("attackType", t) }; })
        .sort(function (x, y) { return x.label.localeCompare(y.label); })),
      pick("group", I.t("at.f.group"), I.t("at.f.anygroup"), Object.keys(groups).sort().map(function (g) { return { v: g, label: g }; }))
    ];
    if (anyFilter(f)) kids.push(resetBtn(ctx));
    return h("div", { class: "at-filters" }, kids);
  }

  /* ---------- the ones that ended ---------- */
  var ENDED_ROWS = 25;
  function endedRow(a, ctx) {
    var e = endOf(a, ctx), open = function () { ctx.actions.openAttack(a); };
    return h("tr", { class: "is-clickable", attrs: { "data-akey": A.key(a) }, onclick: open }, [
      h("td", { class: "mono at-tbl__muted at-tbl__when", text: whenText(startedMs(a)) }),
      h("td", {}, [
        h("button", { class: "at-link" + (isGroup(a) ? "" : " mono"), attrs: { type: "button", "aria-label": openLabel(a), "data-act": "open" }, text: targetName(a),
          onclick: function (ev) { ev.stopPropagation(); open(); } }),
        h("span", { class: "at-tbl__muted", text: " · " + (isGroup(a) ? I.t("at.card.sum") : a.group) })
      ]),
      h("td", {}, A.dirTag(a)),
      h("td", { text: I.label("attackType", a.classification.type) }),
      h("td", { class: "num", text: I.duration((endedMs(a) - startedMs(a)) / 1000) }),
      h("td", { class: "at-tbl__end" }, [chip(e.method), e.note ? h("span", { class: "at-tbl__muted", text: " " + e.note }) : null])
    ]);
  }
  function endedCard(ctx, rec, ended) {
    var expanded = ctx.state.expanded.has("atk:ended"), rows = expanded ? ended : ended.slice(0, ENDED_ROWS);
    var longest = ended.reduce(function (m, a) { return Math.max(m, endedMs(a) - startedMs(a)); }, 0);
    var sub = ended.length
      ? I.plural(ended.length, "atEndedCount") + (longest > 0 ? " · " + I.t("at.ended.longest", { d: I.duration(longest / 1000) }) : "")
      : I.t("at.ended.filtered");
    if (rec.length >= 100) sub += " · " + I.t("at.ended.cap");
    var th = function (k, cls) { return h("th", { class: cls || null, attrs: { scope: "col" }, text: I.t(k) }); };
    var kids = [h("div", { class: "ov-card__head" }, h("div", {}, [
      h("h2", { class: "ov-card__title", id: "at-ended-title", text: I.t("at.ended.title") }),
      h("p", { class: "ov-card__sub", text: sub })
    ]))];
    if (ended.length) {
      kids.push(h("div", { class: "at-tbl__wrap" }, h("table", { class: "at-tbl" }, [
        h("thead", {}, h("tr", {}, [th("at.col.start"), th("at.col.target"), th("at.col.dir"), th("at.col.vector"), th("at.col.lasted", "num"), th("at.col.end")])),
        h("tbody", {}, rows.map(function (a) { return endedRow(a, ctx); }))
      ])));
    }
    if (ended.length > ENDED_ROWS) {
      kids.push(h("button", { class: "btn btn--ghost btn--sm at-more", attrs: { type: "button" },
        text: expanded ? I.t("at.less") : I.t("at.all", { n: I.num(ended.length) }), onclick: function () { ctx.actions.toggleHost("atk:ended"); } }));
    }
    return h("section", { class: "ov-card at-ended", attrs: { "aria-labelledby": "at-ended-title" } }, kids);
  }

  /* ===================== the Attacks screen ===================== */
  function attacks(root, ctx) {
    var f = ctx.state.filters, act = ctx.attacks.active, rec = ctx.attacks.recent, match = matcher(f, ctx);
    var shown = act.filter(match).sort(function (x, y) {
      return ((mult(y) || 0) - (mult(x) || 0)) || (String(targetOf(x)) < String(targetOf(y)) ? -1 : 1);
    });
    var day = Date.now() - 86400000, endedDay = rec.filter(function (a) { return endedMs(a) >= day; }).length;
    var sub = (act.length ? I.plural(act.length, "atNow") : I.t("at.sub.none")) + " · " + I.plural(endedDay, "atEndedDay");
    var search = h("label", { class: "at-search" }, [
      w.icon("search"),
      h("span", { class: "sr-only", text: I.t("at.search.label") }),
      h("input", { class: "at-search__in mono", type: "search", placeholder: I.t("at.search.ph"), autocomplete: "off", spellcheck: "false",
        dataset: { filter: "q" }, value: f.q || "", oninput: function (e) { ctx.actions.setFilter("q", e.target.value); } })
    ]);

    var body;
    if (!act.length) {
      body = h("section", { class: "ov-card at-calm" }, [
        h("h2", { class: "at-calm__title", text: I.t("at.empty.title") }),
        h("p", { class: "ov-card__sub", text: I.t(rec.length ? "at.empty.sub" : "ov.at.never") })
      ]);
    } else if (!shown.length) {
      body = h("section", { class: "ov-card at-calm" }, [h("p", { class: "ov-card__sub", text: I.t("at.none.filtered") }), h("div", {}, resetBtn(ctx))]);
    } else {
      body = liveCard(ctx, shown);
    }

    /* the rows re-sort on every poll by how far over threshold they are */
    K.keepFocus(root, function () {
      K.mount(root, [
        V.viewHead(I.t("nav.attacks"), sub, act.length || rec.length ? [search] : null),
        act.length || rec.length ? filterRow(ctx, act, rec) : null,
        body,
        rec.length ? endedCard(ctx, rec, rec.filter(match)) : null
      ]);
    });
    /* a select or the search box keeps what the operator chose in it, and a
       reset has to show in them too: the state is written back as the truth */
    root.querySelectorAll("[data-filter]").forEach(function (el) {
      var v = f[el.dataset.filter] || "";
      if (el.value !== v) el.value = v;
    });
  }

  /* ===================== one attack's page ===================== */
  function findAttack(ctx, key) {
    if (!key) return null;
    var all = ctx.attacks.active.concat(ctx.attacks.recent);
    for (var i = 0; i < all.length; i++) if (A.key(all[i]) === key) return all[i];
    return null;
  }
  function section(id, cls, kids) {
    return h("section", { class: "ov-card " + cls, attrs: { "aria-labelledby": id } }, kids);
  }
  function title(id, key, extra) {
    var t = h("h2", { class: "ov-card__title", id: id, text: I.t(key) });
    return extra ? h("div", { class: "at-sec__head" }, [t].concat(extra)) : t;
  }
  function note(text) { return h("p", { class: "at-note", text: text }); }

  function crumbs(ctx, a) {
    return h("nav", { class: "at-crumbs", attrs: { "aria-label": I.t("at.p.crumbs") } }, [
      h("button", { class: "at-crumbs__back", attrs: { type: "button" }, onclick: function () { ctx.actions.backToAttacks(); } },
        [w.icon("arrow-left"), h("span", { text: I.t("nav.attacks") })]),
      a ? h("span", { class: "at-crumbs__sep", attrs: { "aria-hidden": "true" }, text: "/" }) : null,
      a ? h("span", { class: isGroup(a) ? null : "mono", text: targetOf(a) }) : null
    ]);
  }

  function pageHead(a, ctx) {
    var group = isGroup(a), type = I.label("attackType", a.classification.type);
    var pills = [A.dirTag(a)];
    /* stale: a temporary link's last copy, which cannot say what holds now */
    if (a.stale) { /* the note above the title says when this was */ }
    else if (a.active) pills.push(h("span", { class: "at-pill is-attack" }, [h("span", { class: "at-pill__dot", attrs: { "aria-hidden": "true" } }), I.t("at.p.going") + " ", K.since(startedMs(a))]));
    else pills.push(h("span", { class: "at-pill", text: I.t("at.p.ended", { t: I.time(new Date(endedMs(a))), d: I.duration((endedMs(a) - startedMs(a)) / 1000) }) }));
    if (!ctx.guest) pills.push(h("span", { class: "at-pill is-line", text: group ? I.t("at.card.sum") : I.t("at.card.group", { g: a.group }) }));
    var acts = [h("button", { class: "btn at-btn", attrs: { type: "button" }, onclick: function () { copySummary(a, ctx); } },
      [w.icon("copy"), h("span", { text: I.t("at.p.copy") })])];
    /* a console without sign-in is open to everyone who reaches it: nothing to
       share there but the address itself */
    if (ctx.role === "operator" && w.API.tokenPlace()) acts.push(h("button", { class: "btn at-btn", attrs: { type: "button", "aria-haspopup": "dialog" },
      onclick: function (e) { w.Shared.panel(e.currentTarget, a); } }, [w.icon("share"), h("span", { text: I.t("sh.btn") })]));
    if (ctx.role === "operator" && a.active && A.withdrawable(a, ctx)) acts.push(withdrawBtn(a, ctx, true));
    return h("div", { class: "at-head" }, [
      h("div", { class: "at-head__main" }, [
        h("h1", { class: "at-head__title", attrs: { tabindex: "-1" } }, phrase(!group ? "at.p.title" : ctx.guest ? "sh.p.title.group" : "at.p.title.group", { type: type }, targetOf(a), !group)),
        h("div", { class: "at-head__pills" }, pills)
      ]),
      ctx.guest ? null : h("div", { class: "at-head__acts" }, acts)
    ]);
  }

  /* ---------- the force of the attack ----------
     The chart's units: the metric that fired first when it is a protocol's
     own (udp_pps …), then the totals. The threshold is drawn only in the
     unit it is set in. */
  var UNIT_FIELD = { pps: "pps", mbps: "mbps", flows_per_sec: "fps" };
  function unitsOf(a) { return (UNIT_FIELD[a.metric] ? [] : [a.metric]).concat(["pps", "mbps", "flows_per_sec"]); }
  function nowIn(a, unit) {
    var r = a.rates || {};
    if (unit === a.metric) return a.rate;
    return unit === "pps" ? r.pps : unit === "mbps" ? r.mbps : r.flows_per_sec;
  }
  function bigNum(text, caption, hot) {
    var p = splitUnit(text);
    return h("div", { class: "at-num" }, [
      h("div", { class: "at-num__fig" }, [h("span", { class: "ov-big" + (hot ? " is-attack" : ""), text: p[0] }), p[1] ? h("span", { class: "ov-big__unit", text: p[1] }) : null]),
      h("div", { class: "at-num__cap", text: caption })
    ]);
  }
  var PAGE_BARS = 60;
  /* a value on the scale, short enough for its gutter: the count alone where
     the unit is a count (the switch above names it), Gb/s or Mb/s in full */
  function scaleText(v, unit) { return /mbps$/.test(unit) ? I.mbps(v) : I.abbr(v); }
  function force(a, ctx) {
    var units = unitsOf(a), unit = units.indexOf(ctx.state.atkMetric) >= 0 ? ctx.state.atkMetric : a.metric;
    if (units.indexOf(unit) < 0) unit = units[0];
    var fmt = function (v) { return fmtMetric(v, unit); };
    var pts = samples(ctx, a, unit === a.metric ? "v" : UNIT_FIELD[unit]);
    var t0 = startedMs(a), t1 = a.active ? Infinity : endedMs(a), r = a.rates || {};

    var seg = h("div", { class: "seg", attrs: { role: "group", "aria-label": I.t("ov.tr.units") } }, units.map(function (u) {
      var on = u === unit;
      var label = u === "pps" ? "pps" : u === "mbps" ? splitUnit(I.mbps(r.mbps || 0))[1] : u === "flows_per_sec" ? I.t("at.unit.flows") : u;
      return h("button", { class: "seg__btn" + (on ? " is-on" : ""), attrs: { type: "button", "aria-pressed": String(on) }, text: label,
        onclick: function () { ctx.actions.setAtkMetric(u); } });
    }));

    var peak = null;
    pts.forEach(function (p) { if (p.t >= t0 && p.t <= t1 && (!peak || p.v > peak.v)) peak = p; });
    var nums = [];
    if (a.active) {
      nums.push(bigNum(fmt(nowIn(a, unit)), a.stale ? I.time(new Date(a.as_of)) : I.t("at.p.now")));
      nums.push(unit === "mbps" ? bigNum(I.pps(r.pps || 0), I.t("at.p.packets")) : bigNum(I.mbps(r.mbps || 0), I.t("at.p.bw")));
      var m = mult(a);
      if (m != null) nums.push(bigNum(multText(m) + "×", I.t(m < 1 ? "at.card.ofthr" : "ac.overthreshold"), m >= 1));
    } else {
      nums.push(h("div", { class: "at-num" }, [h("div", { class: "at-num__fig" }, h("span", { class: "ov-big", text: I.duration((endedMs(a) - t0) / 1000) })),
        h("div", { class: "at-num__cap", text: I.t("at.p.lasted") })]));
      nums.push(bigNum(fmtMetric(a.threshold, a.metric), I.t("at.p.thr")));
    }
    if (peak) nums.push(bigNum(fmt(peak.v), I.t("at.p.peak", { t: I.time(new Date(peak.t)) })));

    var kids = [title("at-force-title", "at.force.title", [seg]), h("div", { class: "at-nums" }, nums)];
    if (pts.length < 2 && !a.stale) kids.push(note(I.t(a.active ? "at.chart.wait" : "at.chart.none")));
    else if (!a.stale) kids = kids.concat(bigChart(a, ctx, pts, unit, fmt, t0, t1));
    return section("at-force-title", "at-force", kids);
  }

  /* The page's chart: bars of the attack's force over the minutes this page
     has seen, red while it was on; the threshold dashed in its own unit; a
     line where the ladder moved up. Markers sit on the bar they fall in, so
     they line up with the bars however the polls were spaced. */
  function bigChart(a, ctx, pts, unit, fmt, t0, t1) {
    var bars = buckets(pts, PAGE_BARS, t0, t1), n = bars.length;
    var thr = unit === a.metric ? a.threshold : 0, top = thr;
    bars.forEach(function (x) { if (x.v > top) top = x.v; });
    top = niceCeil(top * 1.02);
    function barAt(t) {
      for (var i = 0; i < n; i++) if (bars[i].t >= t) return i;
      return -1;
    }
    var L = ladderOf(a, ctx, true), marks = [];
    for (var i = 0; i <= L.step; i++) {
      var tm = L.from + L.esc[i].after_seconds * 1000, k = tm >= pts[0].t ? barAt(tm) : -1;
      if (k >= 0) marks.push({ x: (k + 0.5) / n * 100, label: actName(L.esc[i].action) });
    }
    /* two rows of labels, so two rungs a minute apart do not print over each other */
    var lastX = [-100, -100];
    marks.forEach(function (mk) {
      mk.row = mk.x - lastX[0] >= 14 ? 0 : mk.x - lastX[1] >= 14 ? 1 : 0;
      lastX[mk.row] = mk.x;
    });

    /* the scale's two lines run the full width, their values in a gutter on
       the right; the bars, the threshold and the rung lines sit in the plot
       beside it, so no label is ever drawn over a bar */
    var chart = h("div", { class: "at-chart" + (marks.length ? " has-marks" : "") + (marks.some(function (mk) { return mk.row; }) ? " has-rows" : "") });
    chart.appendChild(h("div", { class: "at-chart__grid is-top", attrs: { "aria-hidden": "true" } }, h("span", { class: "mono", text: scaleText(top, unit) })));
    chart.appendChild(h("div", { class: "at-chart__grid is-mid", attrs: { "aria-hidden": "true" } }, h("span", { class: "mono", text: scaleText(top / 2, unit) })));
    var plot = h("div", { class: "at-chart__plot" });
    chart.appendChild(plot);
    var span = I.duration((pts[pts.length - 1].t - pts[0].t) / 1000);
    plot.appendChild(h("div", { class: "at-chart__bars", attrs: { role: "img",
      "aria-label": I.t("at.chart.aria", { m: unit, t: targetName(a), d: span, from: fmt(pts[0].v), to: fmt(pts[pts.length - 1].v) }) } },
      bars.map(function (x) {
        var el = h("span", { class: "at-chart__bar" + (x.hot ? " is-attack" : "") });
        el.style.height = Math.max(1, Math.round(x.v / top * 1000) / 10) + "%";
        return el;
      })));
    if (thr) {
      var line = h("div", { class: "at-chart__thr", attrs: { "aria-hidden": "true" } });
      line.style.bottom = Math.round(thr / top * 1000) / 10 + "%";
      plot.appendChild(line);
    }
    marks.forEach(function (mk) {
      var ln = h("div", { class: "at-chart__mark", attrs: { "aria-hidden": "true" } });
      ln.style.left = mk.x + "%";
      var lb = h("span", { class: "at-chart__label mono" + (mk.row ? " is-row2" : "") + (mk.x > 85 ? " is-end" : mk.x < 15 ? " is-start" : ""), attrs: { "aria-hidden": "true" }, text: mk.label });
      lb.style.left = mk.x + "%";
      plot.appendChild(ln);
      plot.appendChild(lb);
    });

    /* five times under the bars, to the second: the window is minutes long,
       and a minute alone would read as going back in time beside them */
    var axis = K.timeAxis([0, 0.25, 0.5, 0.75, 1].map(function (q) { return I.time(new Date(bars[Math.round(q * (n - 1))].t)); }));
    var legend = h("div", { class: "tr__legend" }, [
      bars.some(function (x) { return !x.hot; }) ? h("span", {}, [h("span", { class: "tr__key" }), I.t("at.leg.before")]) : null,
      bars.some(function (x) { return x.hot; }) ? h("span", {}, [h("span", { class: "tr__key is-attack" }), I.t("at.leg.attack")]) : null,
      thr ? h("span", {}, [h("span", { class: "at-key-thr" }), I.t("at.card.thr", { v: fmt(thr) })]) : null,
      marks.length ? h("span", {}, [h("span", { class: "at-key-mark" }), I.t("at.leg.rung")]) : null
    ]);
    return [chart, axis, legend];
  }

  /* ---------- why it fired ---------- */
  var SHARE_PROTO = { udp_flood: "udp", syn_flood: "tcp", tcp_flood: "tcp", icmp_flood: "icmp" };
  function why(a, ctx) {
    var r = a.reason, kids = [title("at-why-title", "at.why.title")];
    if (!r) { kids.push(note(I.t("at.why.none"))); return section("at-why-title", "at-why", kids); }
    var thr = fmtMetric(a.threshold, a.metric), g = a.group, fm = function (v) { return fmtMetric(v, a.metric); };
    var b = r.threshold_source === "baseline" ? r.baseline : null;
    if (isGroup(a)) kids.push(note(I.t("at.why.group", { g: g, thr: thr })));
    else if (b) {
      var raw = b.normal * b.factor, f = I._nf1.format(b.factor);
      kids.push(note(I.t(raw > b.ceiling ? "at.why.base.ceil" : raw < b.floor ? "at.why.base.floor" : "at.why.base.mid", { f: f, g: g, thr: thr })));
      var rows = [[I.t("at.why.normal"), fm(b.normal)], [I.t("at.why.times", { f: f }), fm(raw)], [I.t("at.why.floor"), fm(b.floor)],
        [I.t("at.why.ceil"), fm(b.ceiling)], [I.t("at.why.eff"), thr, true]];
      kids.push(h("dl", { class: "at-math" }, rows.map(function (row) {
        return h("div", { class: "at-math__row" + (row[2] ? " is-eff" : "") }, [h("dt", { text: row[0] }), h("dd", { class: "mono", text: row[1] })]);
      })));
    } else if (r.warming_up) {
      kids.push(note(I.t("at.why.warm", { g: g, thr: thr, d: I.duration(r.warmup_remaining_seconds || 0) })));
    } else if (r.baseline_configured) {
      kids.push(note(I.t("at.why.static.metric", { m: a.metric, g: g, thr: thr })));
    } else {
      kids.push(note(I.t("at.why.static", { g: g, thr: thr })));
    }

    /* what the traffic was made of: UDP, TCP and ICMP do not overlap, so they
       stack; SYN is part of TCP and fragments cut across both, so they are
       named in the sentence rather than drawn */
    var sh = r.shares || {}, type = a.classification.type, gate = I.pct(r.dominant_share_gate || 0.5);
    var dom = SHARE_PROTO[type] || (/_amplification$/.test(type) ? "udp" : "");
    var parts = [["udp", "UDP"], ["tcp", "TCP"], ["icmp", "ICMP"]].map(function (p) { return { k: p[0], name: p[1], v: sh[p[0]] || 0 }; })
      .filter(function (p) { return p.v >= 0.005; });
    var rest = 1 - parts.reduce(function (s, p) { return s + p.v; }, 0);
    if (parts.length && rest >= 0.005) parts.push({ k: "other", name: I.t("at.why.mix.other"), v: rest });
    if (parts.length) {
      var bar = h("div", { class: "at-mix", attrs: { role: "img", "aria-label": parts.map(function (p) { return p.name + " " + I.pct(p.v); }).join(", ") } },
        parts.map(function (p) {
          var s = h("span", { class: "at-mix__part" + (p.k === dom ? " is-attack" : p.k === "other" ? " is-other" : "") });
          s.style.width = (p.v * 100).toFixed(1) + "%";
          return s;
        }));
      var keys = h("div", { class: "at-mix__keys" }, parts.map(function (p) {
        return h("span", { class: "at-mix__key" + (p.k === dom ? "" : " is-muted") }, [
          h("span", { class: "at-mix__sw" + (p.k === dom ? " is-attack" : p.k === "other" ? " is-other" : ""), attrs: { "aria-hidden": "true" } }),
          p.name + " ", h("span", { class: "mono", text: I.pct(p.v) })
        ]);
      }));
      var say;
      if (type === "mixed") say = I.t("at.why.mix.mixed", { gate: gate });
      else if (a.classification.src_port) say = I.t("at.why.mix.amp", { p: I.pct(a.classification.confidence || 0), port: a.classification.src_port, type: I.label("attackType", type) });
      else {
        var key = type === "syn_flood" ? ["SYN", sh.syn] : type === "fragment_flood" ? [I.t("at.why.frags"), sh.frag] : dom ? [dom.toUpperCase(), sh[dom]] : null;
        say = key ? I.t("at.why.mix.dom", { name: key[0], p: I.pct(key[1] || 0), gate: gate, type: I.label("attackType", type) }) : "";
      }
      kids.push(h("div", { class: "at-sec" }, [h("h3", { class: "at-sec__title", text: I.t("at.why.mix.title") }), bar, keys, say ? note(say) : null]));
    }
    return section("at-why-title", "at-why", kids);
  }

  /* ---------- what Kapkan did ---------- */
  function steps(a, ctx) {
    var L = ladderOf(a, ctx, true), t0 = startedMs(a), e = a.active ? null : endOf(a, ctx);
    /* a live attack whose ban was lifted: its ladder stopped on the rung it
       had reached, and nothing goes up again while the attack lasts */
    var lifted = a.active && a.stopped ? banOf(a, ctx) : null;
    var notify = ctx.status.notify || {};
    var via = Object.keys(notify).filter(function (k) { return notify[k]; }).map(cap);
    var detect = I.t("at.step.detect", { type: I.label("attackType", a.classification.type), thr: fmtMetric(a.threshold, a.metric) }) + " " +
      (via.length ? I.t("at.step.told.via", { list: via.join(", ") }) : I.t("at.step.told"));
    var items = [];
    var rejected = a.ban_state === "rejected" || (e && e.ban && e.ban.state === "rejected");
    var last = isGroup(a) || rejected ? 0 : a.active && !a.stopped ? L.esc.length - 1 : L.step;
    for (var i = 0; i <= last; i++) {
      var st = L.esc[i], at = L.from + st.after_seconds * 1000, state = i < L.step || ((!a.active || lifted) && i === L.step) ? "done" : i === L.step ? "now" : "next";
      var text = [];
      if (i === 0) text.push(detect);
      if (state === "now") {
        /* a rung that acts only on paper says so, as the Overview's row does:
           watch-only sends nothing, and a watch-only kernel drops nothing */
        var paper = ctx.dryRun || a.dry_run || (st.action === "dataplane" && ctx.status.dataplane_dry_run);
        if (st.action !== "none" && ACT[st.action]) text.push(cap(I.t(paper ? "ov.now.dry" : ACT[st.action].now)) + ".");
        if (!nextRung(a) && (st.action !== "none" || i > 0)) text.push(I.t("at.step.hold"));
      } else if (state === "next") {
        text.push(ACT[st.action] ? I.t(ACT[st.action].plan) + "," : "");
        text.push(I.t("at.step.future"));
      } else if (i < L.step) {
        text.push(I.t("at.step.notcalm", { d: delayText(L.esc[i + 1].after_seconds - st.after_seconds) }));
      }
      if (lifted && i === L.step) text.push(cap(whyOver(lifted)) + ".");
      if (i === 0 && isGroup(a)) text.push(I.t("at.step.group"));
      items.push({ n: String(i + 1), name: actName(st.action), time: I.time(new Date(at)), note: text.filter(Boolean).join(" "), state: state, tone: toneOf(st.action) });
    }
    if (rejected) items.push({ n: "!", name: cap(I.t("at.end.rejected")), time: "", note: rejectWhy(e && e.ban ? e.ban : banOf(a, ctx)), state: "end", tone: "alert" });
    if (!a.active) items.push({ n: "✓", name: I.t("at.step.end"), time: I.time(new Date(endedMs(a))), note: e && !rejected && e.note ? cap(e.note) + "." : "", state: "end", tone: "calm" });

    var list = h("ol", { class: "at-steps-list" }, items.map(function (it, k) {
      return h("li", { class: "at-step is-" + it.state }, [
        h("div", { class: "at-step__rail" }, [
          h("span", { class: "at-step__dot tone-" + it.tone, attrs: { "aria-hidden": "true" }, text: it.n }),
          k < items.length - 1 ? h("span", { class: "at-step__line", attrs: { "aria-hidden": "true" } }) : null
        ]),
        h("div", { class: "at-step__body" }, [
          h("div", { class: "at-step__head" }, [h("span", { class: "at-step__name", text: it.name }), it.time ? h("span", { class: "at-step__time mono", text: it.time }) : null]),
          it.note ? h("div", { class: "at-step__note", text: it.note }) : null
        ])
      ]);
    }));
    return section("at-steps-title", "at-steps-card", [title("at-steps-title", "at.steps.title"), list]);
  }
  function rejectWhy(b) {
    var key = b && { whitelisted: "reject.whitelisted", outside_networks: "reject.outside", cap: "reject.cap" }[b.reason];
    return key ? I.t(key) : (b && b.reason) || "";
  }

  /* ---------- the mitigation now, or how it ended ---------- */
  var MIT_TEXT = { blackhole: "at.mit.blackhole", flowspec: "at.mit.flowspec", dataplane: "at.mit.dataplane", divert: "at.mit.divert" };
  function mitigation(a, ctx) {
    var id = "at-mit-title";
    if (!a.active) {
      var e = endOf(a, ctx), kids = [title(id, "at.col.end", [chip(e.method)])];
      if (e.note) kids.push(note(cap(e.note) + "."));
      if (e.method === "dataplane" && a.dataplane) kids.push(K.kernelRules(a));
      return section(id, "at-mit", kids);
    }
    var prot = isGroup(a) ? "none" : protOf(a, ctx), ban = null;
    ctx.bans.active.forEach(function (b) { if (b.target === a.target) ban = b; });
    var kids2 = [title(id, "at.mit.title", [chip(prot)])];
    if (prot === "none") {
      var nx = nextRung(a), lifted = a.stopped ? banOf(a, ctx) : null;
      kids2.push(note(I.t(isGroup(a) ? "at.mit.group" : a.stopped ? "at.mit.stopped" : "at.mit.none")));
      if (lifted) {
        var why = whyOver(lifted);
        kids2.push(note(lifted.method ? actName(lifted.method) + ": " + why + "." : cap(why) + "."));
      } else if (nx) kids2.push(h("p", { class: "at-note" }, [I.t("at.mit.next", { action: actName(nx.action), t: I.time(new Date(nx.atMs)) }) + " ", countdown(nx.atMs)]));
      else if (!isGroup(a) && !a.stopped) kids2.push(note(I.t("at.mit.top", { g: a.group })));
      return section(id, "at-mit", kids2);
    }
    var dry = ban ? ban.dry_run : a.dry_run;
    /* A watch-only data plane under an enforcing engine (a program adopted
       from a dry-run process): the rules are in the kernel, which counts what
       they match and lets it through. The banner above says what to do. */
    var watch = prot === "dataplane" && !dry && !!ctx.status.dataplane_dry_run;
    kids2.push(note(watch ? I.t("at.mit.dataplane.watch") : MIT_TEXT[prot] ? I.t(MIT_TEXT[prot]) : actName(prot)));
    if (prot === "dataplane") kids2.push(K.kernelRules(a, watch));
    else {
      /* The live ban says what is on the wire now; the attack's own copy was
         taken at detection, so a ladder that climbed from FlowSpec to
         Blackhole would still show the FlowSpec rule. The rules belong to the
         FlowSpec rung only: a blackhole or a divert is a route. */
      var lines = [], b = ban || {};
      if (prot === "flowspec") ((b.flowspec && b.flowspec.length ? b.flowspec : a.flowspec) || []).forEach(function (r) { lines.push(r.match + " → " + r.action); });
      if (!lines.length) {
        lines.push(a.target + (b.prefix || "")); /* api.js keeps only the "/32" of a ban's prefix */
        if (b.next_hop) lines.push(pad("next-hop") + b.next_hop);
        if (b.community) lines.push(pad("community") + b.community);
        if (b.local_pref) lines.push(pad("local-pref") + b.local_pref);
      }
      kids2.push(h("pre", { class: "at-route mono", text: lines.join("\n") }));
    }
    var L = ladderOf(a, ctx), since = L.from + L.esc[L.step].after_seconds * 1000;
    var rows = [];
    if (prot === "dataplane") rows.push([I.t("at.mit.k.rules"), I.t(dry ? "at.mit.notinstalled" : "at.mit.installed", { t: I.time(new Date(since)) }), dry || watch ? "elev" : null]);
    else {
      var peers = ctx.status.bgp && ctx.status.bgp.neighbors ? ctx.status.bgp.neighbors : [];
      rows.push([I.t("at.mit.k.sent"), I.t(dry ? "at.mit.notsent" : "at.mit.sent", { t: I.time(new Date(since)) }), dry ? "elev" : null]);
      /* only an admin token is told the BGP setup: for any other, no row
         rather than a false "no neighbours" */
      if (ctx.status.bgp) rows.push([I.t("at.mit.k.peers"), peers.length ? peers.join(", ") : I.t("at.mit.nopeers"), null, peers.length > 0]);
    }
    if (ban && ban.node) rows.push([I.t("at.mit.k.node"), ban.node, null, true]);
    if (ban && ban.expires_at) rows.push([I.t("at.mit.k.until"), I.t("at.mit.until", { t: I.time(new Date(ban.expires_at)) })]);
    if (ban && ban.fell_back_from) {
      var fb = FB_WHY[ban.fell_back_reason];
      rows.push([I.t("at.mit.k.fellback"), I.t("at.mit.fellback", { m: actName(ban.fell_back_from), why: fb ? I.t(fb) : ban.fell_back_reason || "" })]);
    }
    kids2.push(h("dl", { class: "at-kv" }, rows.map(function (row) {
      return h("div", { class: "at-kv__row" }, [
        h("dt", { text: row[0] }),
        h("dd", { class: row[3] ? "mono" : null }, [row[2] ? h("span", { class: "at-kv__dot tone-" + row[2], attrs: { "aria-hidden": "true" } }) : null, row[1]])
      ]);
    })));
    return section(id, "at-mit", kids2);
  }
  function pad(k) { return (k + "            ").slice(0, 12); }

  /* ---------- where it comes from ---------- */
  var SHARE_ROWS = 5, SHARE_MAX = 50; /* the engine keeps no more of a list */
  function shareText(v) { return v > 0 && v < 0.005 ? "<" + I.pct(0.01) : I.pct(v); }
  /* One list with its shares of the whole sample: the five largest, then all
     the engine kept. Nothing when the sample has no such list — no GeoIP
     database, or a token that is not told about the routers. */
  function shares(ctx, name, list, total, label) {
    if (!list || !list.length) return null;
    var key = "atk:src:" + name, id = "at-src-" + name, open = ctx.state.expanded.has(key);
    var rows = (open ? list : list.slice(0, SHARE_ROWS)).map(function (x) {
      var v = (x.packets || 0) / total, fill = h("span", { class: "at-src__fill" });
      fill.style.width = Math.max(1, Math.min(100, v * 100)).toFixed(1) + "%";
      return h("li", { class: "at-src__row" }, [
        h("div", { class: "at-src__line" }, [h("span", {}, label(x)), h("span", { class: "at-src__pct mono", text: shareText(v) })]),
        h("span", { class: "at-src__bar", attrs: { "aria-hidden": "true" } }, fill)
      ]);
    });
    /* a list cut at the engine's limit says how much it leaves out */
    var rest = 1 - list.reduce(function (m, x) { return m + (x.packets || 0); }, 0) / total;
    if (open && list.length >= SHARE_MAX && rest > 0) {
      rows.push(h("li", { class: "at-src__line at-src__rest" }, [h("span", { text: I.t("at.src.rest") }), h("span", { class: "at-src__pct mono", text: shareText(rest) })]));
    }
    return h("div", { class: "at-sec" }, [
      h("h3", { class: "at-sec__title", id: id, text: I.t("at.src." + name) }),
      h("ul", { class: "at-src__list", attrs: { "aria-labelledby": id } }, rows),
      list.length > SHARE_ROWS ? h("button", { class: "btn btn--ghost btn--sm at-more", attrs: { type: "button", "aria-expanded": String(open), "aria-describedby": id },
        text: open ? I.t("at.less") : I.t("at.all", { n: I.num(list.length) }), onclick: function () { ctx.actions.toggleHost(key); } }) : null
    ]);
  }
  function sources(a, ctx) {
    var s = a.sample, out = a.direction === "outgoing", id = "at-src-title";
    var kids = [title(id, out ? "at.src.title.out" : "at.src.title")];
    if (!s || !s.top_sources || !s.top_sources.length) {
      kids.push(note(I.t(s ? "at.src.none" : "at.src.nosample")));
      return section(id, "at-src", kids);
    }
    var total = s.total_packets || s.top_sources.reduce(function (m, x) { return m + (x.packets || 0); }, 0) || 1;
    var unknown = function () { return [h("span", { text: I.t("at.src.unknown") })]; };
    kids.push(h("p", { class: "ov-card__sub", text: I.t("at.src.sub") }));
    kids.push(h("div", { class: "at-src__cols" }, [
      /* the two short lists share a column, so that an opened one beside them
         does not push the routers down */
      h("div", { class: "at-src__col" }, [
        shares(ctx, "addrs", s.top_sources, total, function (x) { return [h("span", { class: "mono", text: x.key })]; }),
        shares(ctx, "ifaces", s.top_interfaces, total, function (x) {
          return [h("span", { class: x.exporter_name ? null : "mono", text: x.exporter_name || x.exporter }), " · " +
            (x.interface || (x.if_index ? I.t("at.src.iface", { n: x.if_index }) : I.t("at.src.iface0")))];
        })
      ]),
      shares(ctx, "asns", s.top_asns, total, function (x) {
        if (x.key === "unknown") return unknown();
        var i = x.key.indexOf(" ");
        return i < 0 ? [h("span", { class: "mono", text: x.key })] : [h("span", { class: "mono", text: x.key.slice(0, i) }), x.key.slice(i)];
      }),
      shares(ctx, "countries", s.top_countries, total, function (x) { return x.key === "unknown" ? unknown() : [h("span", { text: I.country(x.key) })]; })
    ]));
    return section(id, "at-src", kids);
  }

  /* ---------- the sampled flows ---------- */
  var FLOW_ROWS = 10;
  function flows(a, ctx) {
    var s = a.sample;
    if (!s || !s.flows || !s.flows.length) return null;
    var expanded = ctx.state.expanded.has("atk:flows"), list = expanded ? s.flows : s.flows.slice(0, FLOW_ROWS);
    var total = s.total_packets || 0, sub = [I.plural(s.flows.length, "atFlowRecords")];
    if (total && s.top_dst_ports && s.top_dst_ports.length) {
      sub.push(I.t("at.flows.ports", { list: s.top_dst_ports.slice(0, 3).map(function (p) { return p.key + " — " + I.pct((p.packets || 0) / total); }).join(", ") }));
    }
    var rates = {};
    s.flows.forEach(function (f) { if (f.sampling_rate > 1) rates[f.sampling_rate] = true; });
    var rk = Object.keys(rates);
    if (rk.length === 1) sub.push(I.t("at.flows.sampling", { n: I.num(Number(rk[0])) }));
    var th = function (k, cls) { return h("th", { class: cls || null, attrs: { scope: "col" }, text: I.t(k) }); };
    var rows = list.map(function (f) {
      var src = [h("span", { text: f.src })];
      if (f.src_country) src.push(h("span", { class: "at-geo", attrs: { title: f.src_org || "" }, text: f.src_country }));
      return h("tr", {}, [
        h("td", {}, src),
        h("td", { class: "at-tbl__muted", text: String(f.src_port) }),
        h("td", { text: f.dst + ":" + f.dst_port }),
        h("td", {}, [f.proto, f.flags ? h("span", { class: "at-tbl__muted", text: " " + f.flags }) : null, f.fragment ? h("span", { class: "at-tbl__muted", text: " frag" }) : null]),
        h("td", { class: "num", text: I.num(f.packets || 0) }),
        h("td", { class: "num", text: K.bytesFmt(f.bytes) })
      ]);
    });
    var kids = [
      h("div", { class: "ov-card__head" }, h("div", {}, [
        h("h2", { class: "ov-card__title", id: "at-flows-title", text: I.t("at.flows.title") }),
        h("p", { class: "ov-card__sub", text: sub.join(" · ") })
      ])),
      h("div", { class: "at-tbl__wrap" }, h("table", { class: "at-tbl at-tbl--flows mono" }, [
        h("thead", {}, h("tr", {}, [th("at.col.src"), th("at.col.sport"), th("at.col.dst"), th("at.col.proto"), th("at.col.pkts", "num"), th("at.col.bytes", "num")])),
        h("tbody", {}, rows)
      ]))
    ];
    if (s.flows.length > FLOW_ROWS) {
      kids.push(h("button", { class: "btn btn--ghost btn--sm at-more", attrs: { type: "button" },
        text: expanded ? I.t("at.less") : I.t("at.all", { n: I.num(s.flows.length) }), onclick: function () { ctx.actions.toggleHost("atk:flows"); } }));
    }
    return section("at-flows-title", "at-flows", kids);
  }

  /* ---------- the summary, for a ticket or a chat ---------- */
  function copySummary(a, ctx) {
    var group = isGroup(a), type = I.label("attackType", a.classification.type), t0 = new Date(startedMs(a));
    var lines = [I.t(group ? "at.p.title.group" : "at.p.title", { type: type, t: targetOf(a) }) + " · " +
      (group ? I.t("at.card.sum") : I.t("at.card.group", { g: a.group })) + " · " + I.t(a.direction === "outgoing" ? "at.dir.out" : "at.dir.in")];
    if (a.active) {
      lines.push(I.t("at.copy.since", { t: whenText(t0.getTime(), true), d: I.duration((Date.now() - t0.getTime()) / 1000) }));
      var r = a.rates || {}, m = mult(a);
      lines.push(I.t("at.copy.rate", { rate: I.pps(r.pps || 0) + " · " + I.mbps(r.mbps || 0), m: m != null ? multText(m) + "×" : "—", thr: fmtMetric(a.threshold, a.metric) }));
      var prot = group ? "none" : protOf(a, ctx);
      lines.push(I.t("at.copy.prot", { name: actName(prot), what: group ? I.t("at.rung.group") : ACT[prot] ? I.t(ACT[prot].now) : "" }));
    } else {
      var e = endOf(a, ctx);
      lines.push(I.t("at.copy.ended", { t0: whenText(t0.getTime(), true), t1: whenText(endedMs(a), true), d: I.duration((endedMs(a) - t0.getTime()) / 1000) }));
      lines.push(I.t("at.copy.end", { name: actName(e.method), what: e.note || "—" }));
    }
    var s = a.sample;
    if (s && s.top_sources && s.top_sources.length) {
      var total = s.total_packets || 1;
      lines.push(I.t(a.direction === "outgoing" ? "at.copy.dst" : "at.copy.src", { list: s.top_sources.slice(0, 3).map(function (x) { return x.key + " " + I.pct((x.packets || 0) / total); }).join(", ") }));
    }
    copyText(lines.join("\n")).then(function (ok) { K.toast(I.t(ok ? "at.copy.ok" : "at.copy.fail"), ok ? "ok" : "err"); });
  }
  /* The clipboard API is there only in a secure context, and a kapkan is
     often reached over plain http on a private address: there the old
     select-and-copy still works. */
  function copyText(s) {
    function legacy() {
      var ta = h("textarea", { class: "at-clip", attrs: { readonly: "", "aria-hidden": "true" } });
      ta.value = s;
      document.body.appendChild(ta);
      ta.select();
      var ok = false;
      try { ok = document.execCommand("copy"); } catch (e) { ok = false; }
      ta.remove();
      return ok;
    }
    if (w.navigator.clipboard && w.isSecureContext) return w.navigator.clipboard.writeText(s).then(function () { return true; }, legacy);
    return Promise.resolve(legacy());
  }

  /* ===================== the page ===================== */
  function attackPage(root, ctx) {
    var a = findAttack(ctx, ctx.state.attackKey);
    /* before the first answer from the engine nothing is known of the attack */
    if (!a && !ctx.state.lastPollAt) { K.mount(root, [crumbs(ctx, null)]); return; }
    if (!a) {
      /* a tenant's token is not told of other tenants' attacks, so to it the
         attack may well be going on */
      var was = A.parseId(ctx.state.attackKey), all = ctx.status.unscoped;
      K.mount(root, [crumbs(ctx, null), h("section", { class: "ov-card at-calm" }, [
        h("h1", { class: "at-calm__title", attrs: { tabindex: "-1" }, text: I.t(all ? "at.p.gone.title" : "at.p.gone.title.scoped") }),
        was ? h("p", {}, [h("span", { class: "mono", text: was.target }), " · " + I.t(was.direction === "outgoing" ? "at.p.gone.out" : "at.p.gone.in", { t: I.datetime(new Date(was.startedMs)) })]) : null,
        h("p", { class: "ov-card__sub", text: I.t(all ? "at.p.gone.sub" : "at.p.gone.sub.scoped") }),
        h("div", {}, h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button" }, text: I.t("ov.at.all"), onclick: function () { ctx.actions.setView("attacks"); } }))
      ])]);
      return;
    }
    /* the alarm about the data plane disagreeing with the mode, as on the
       Overview and Mitigation: this page says what XDP does */
    var dryB = V.dryRunBanner(ctx), alarm = dryB && dryB.className.indexOf("banner--dry-loud") >= 0 ? dryB : null;
    K.mount(root, [
      crumbs(ctx, a),
      alarm,
      pageHead(a, ctx),
      h("div", { class: "ov-row" }, [force(a, ctx), why(a, ctx)]),
      h("div", { class: "ov-row" }, [steps(a, ctx), mitigation(a, ctx)]),
      sources(a, ctx),
      flows(a, ctx)
    ]);
  }

  /* ===================== the page behind a temporary link ===================== */
  /* The same blocks for a reader who is told of this attack alone (shared.js):
     no hostgroup, no ladder, no routes, and the filter is not "this machine's". */
  function sharedMitigation(a) {
    var id = "at-mit-title", m = a.method || "none";
    var kids = [title(id, a.stale ? "nav.bans" : a.active ? "at.mit.title" : "sh.p.mit.ended", [chip(m)])];
    if (m === "none") kids.push(note(I.t(a.active ? "at.mit.none" : "sh.p.none")));
    else if (a.dry_run) kids.push(note(I.t("sh.p.dry")));
    else if (a.active) kids.push(note(m === "dataplane" || m === "divert" ? I.t("sh.p.filter") : MIT_TEXT[m] ? I.t(MIT_TEXT[m]) : actName(m)));
    return section(id, "at-mit", kids);
  }
  V.sharedAttack = function (root, ctx, a, offline) {
    K.mount(root, [
      offline ? h("p", { class: "share-note", attrs: { role: "status" }, text: I.t("sh.p.down") }) : null,
      a.stale ? h("p", { class: "share-note", text: I.t("sh.p.stale", { t: I.datetime(new Date(a.as_of)) }) }) : null,
      pageHead(a, ctx),
      h("div", { class: "ov-row" }, [force(a, ctx), sharedMitigation(a)]),
      sources(a, ctx),
      flows(a, ctx),
      h("p", { class: "share-foot", text: I.t("sh.p.until", { t: I.datetime(new Date(a.expires_at)) }) })
    ]);
  };
  V.sharedTarget = function (a) { return isGroup(a) ? "" : targetOf(a); };
  V.copyText = copyText;

  V.attacks = attacks;
  V.attack = attackPage;
})(window);
