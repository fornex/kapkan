/* mitigation.js — the Mitigation section, one page: what Kapkan holds on the
   wire for attacked addresses right now, the operator's manual mitigation,
   the packet filters (where there are any) and the bans that were withdrawn
   or refused.

   Read from what the console already polls (bans, attacks, hosts, status) and
   from the packet-filter inventory app.js fetches on its own freshness guard;
   no new endpoint. What the API does not say is not made up: /status does not
   carry ban.ttl_seconds, so a row counts down to the moment its ban ends
   rather than drawing how much of its term is left. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h, V = w.Views;
  var A = K.atk, actName = A.actName, chip = A.chip, countdown = K.countdown;

  /* the order an operator reads them in: what also cuts legitimate traffic
     first, then the surgical ones */
  var SEVERITY = { blackhole: 0, divert: 1, flowspec: 2, dataplane: 3 };

  function note(text) { return h("p", { class: "at-note", text: text }); }
  function dot(tone) { return h("span", { class: "mi-dot tone-" + tone, attrs: { "aria-hidden": "true" } }); }
  function title(id, text, sub) {
    return h("div", {}, [h("h2", { class: "ov-card__title", id: id, text: text }), sub ? h("p", { class: "ov-card__sub", text: sub }) : null]);
  }
  function groupOf(ctx, name) {
    for (var i = 0; i < ctx.groups.length; i++) if (ctx.groups[i].name === name) return ctx.groups[i];
    return null;
  }
  /* a time of day, with the date when it was not today */
  function whenText(ms) {
    var d = new Date(ms);
    return d.toDateString() === new Date().toDateString() ? I.timeShort(d) : I.datetime(d);
  }
  /* the delays of a ladder, as the Overview's plan says them */
  function delayText(sec) {
    if (!sec) return I.t("ov.plan.now");
    return I.t("mi.man.after", { d: sec % 60 === 0 ? I.t("ov.plan.min", { n: I.num(sec / 60) }) : I.t("ov.plan.sec", { n: I.num(sec) }) });
  }
  var REJECT = { whitelisted: "reject.whitelisted", outside_networks: "reject.outside", cap: "reject.cap" };
  function rejectWhy(reason) { return REJECT[reason] ? I.t(REJECT[reason]) : (reason || ""); }

  /* The attack an address is held for: its live one, the incoming one when it
     is attacked both ways. A manual ban has none. */
  function attackOn(ctx, target) {
    var hit = null;
    ctx.attacks.active.forEach(function (a) {
      if (a.scope !== "group" && a.target === target && (!hit || a.direction !== "outgoing")) hit = a;
    });
    return hit;
  }

  /* ===================== in effect now ===================== */
  /* XDP counters the engine could not read lately: the numbers shown are the
     last good reading, and say so */
  function stale(b) {
    return b.method === "dataplane" && b.dataplane && b.dataplane.stale ? [" ", K.staleTag(b.dataplane)] : null;
  }
  /* a carpet ban: a prefix wider than one address (api.js keeps "/NN") */
  function isPrefix(b) { return !!b.prefix && b.prefix !== "/32" && b.prefix !== "/128"; }
  /* What is on the wire, in one line: the route a blackhole or a divert
     announces, or the rules FlowSpec and XDP filter by (the first, and how
     many more); the attack page has them all. */
  function ruleText(b, ctx) {
    var parts = [];
    if (b.method === "flowspec" || b.method === "dataplane") {
      var rules = b.flowspec || [];
      if (rules.length) parts.push(rules[0].match + " → " + rules[0].action);
      if (rules.length > 1) parts.push(I.plural(rules.length - 1, "miMoreRules"));
      /* the last successful reading; staleTag says when it is not current */
      if (b.method === "dataplane" && b.dataplane) parts.push(I.t(xdpWatching(b, ctx) ? "mi.matched" : "mi.dropped", { n: I.abbr(b.dataplane.packets || 0) }));
    } else {
      if (b.node) parts.push("→ " + b.node);
      if (b.next_hop) parts.push("next-hop " + b.next_hop);
      if (b.community) parts.push("community " + b.community);
      if (b.local_pref) parts.push("local-pref " + b.local_pref);
    }
    if (b.fell_back_from) parts.push(I.t("mi.fellback", { m: actName(b.fell_back_from) }));
    return parts.join(" · ");
  }
  /* when the current rung went up: the ladder moves at start + after_seconds */
  function rungSince(b) {
    var esc = b.escalation || [], st = esc[b.escalation_step || 0];
    return new Date(b.started_at).getTime() + (st ? st.after_seconds : 0) * 1000;
  }
  /* A live XDP ban whose rules sit in a kernel that only watches (a program
     adopted from a dry-run process, under an enforcing engine): the rules
     count what they match and let it through. The banner above says what
     to do. An ended ban's count is kept as it was. */
  function xdpWatching(b, ctx) {
    return !!ctx && b.state === "active" && b.method === "dataplane" && !b.dry_run && !!ctx.status.dataplane_dry_run;
  }
  /* Sent or not, per ban: watch-only builds the route and sends nothing, and
     that is a fact about this row — the mode itself is in the top bar. */
  function sentLine(b, ctx) {
    var t = I.timeShort(new Date(rungSince(b)));
    if (b.method === "dataplane") {
      if (b.dry_run) return ["elev", I.t("mi.notinstalled")];
      return xdpWatching(b, ctx) ? ["elev", I.t("mi.installed", { t: t }) + " · " + I.t("ov.sch.xdp.watch")] : ["calm", I.t("mi.installed", { t: t })];
    }
    return b.dry_run ? ["elev", I.t("mi.notsent")] : ["calm", I.t("mi.sent", { t: t })];
  }

  function activeRow(b, ctx) {
    var a = attackOn(ctx, b.target), esc = b.escalation || [];
    var origin = b.manual ? I.t("mi.origin.manual")
      : a ? I.t("mi.origin.auto", { type: I.label("attackType", a.classification.type) }) : I.t("mi.origin.calm");
    if (esc.length > 1) origin += " · " + I.t("mi.rung", { n: I.num((b.escalation_step || 0) + 1), of: I.num(esc.length) });
    var sent = sentLine(b, ctx), rule = ruleText(b, ctx);
    /* An automatic ban is renewed on every heartbeat of its attack and
       withdrawn when the attack ends, so its term would read a frozen 10:00:
       it is held while the attack lasts. A manual one runs its term. */
    var term = [];
    if (!b.manual && a) term.push(I.t("mi.held"));
    else if (b.expires_at) {
      /* a countdown while it reads at a glance; a ban.ttl_seconds of hours
         reads better as the time it ends */
      var end = new Date(b.expires_at).getTime();
      if (end - Date.now() > 3600000) term.push(I.t("mi.endsat", { t: whenText(end) }));
      else term.push(I.t("mi.ends") + " ", countdown(end));
    }
    var acts = [];
    if (a) acts.push(h("button", { class: "btn at-btn mi-btn", attrs: { type: "button" }, text: I.t("mi.toattack"),
      onclick: function () { ctx.actions.openAttack(a); } }));
    /* a carpet ban covers a prefix; the engine withdraws bans by address, so
       it ends with its attack or its term, not from here */
    if (ctx.role === "operator" && !isPrefix(b)) acts.push(h("button", { class: "btn at-withdraw mi-btn", attrs: { type: "button" }, text: I.t("ac.withdraw"),
      onclick: function (e) { ctx.actions.withdraw(e.currentTarget, b.target, b.method); } }));
    return h("article", { class: "mi-row", attrs: { "aria-label": I.t("mi.row.aria", { m: actName(b.method), t: b.target }) } }, [
      h("div", { class: "mi-row__id" }, [
        h("div", { class: "mi-row__ip mono", text: b.target + (b.prefix || "") }),
        h("div", { class: "mi-row__sub", text: origin })
      ]),
      h("div", { class: "mi-row__how" }, [chip(b.method), rule ? h("div", { class: "mi-row__rule mono" }, [rule, stale(b)]) : null]),
      h("div", { class: "mi-row__state" }, [
        h("div", { class: "mi-row__sent" }, [dot(sent[0]), sent[1]]),
        term.length ? h("div", { class: "mi-row__term" }, term) : null
      ]),
      acts.length ? h("div", { class: "mi-row__acts" }, acts) : null
    ]);
  }

  function activeCard(ctx) {
    var list = A.mitigating(ctx).slice().sort(function (x, y) {
      var sx = SEVERITY[x.method] != null ? SEVERITY[x.method] : 9, sy = SEVERITY[y.method] != null ? SEVERITY[y.method] : 9;
      return (sx - sy) || (x.target < y.target ? -1 : x.target > y.target ? 1 : 0);
    });
    var kids = [title("mi-active-title", I.t("mi.active.title"))];
    if (list.length) kids.push(h("div", { class: "mi-list" }, list.map(function (b) { return activeRow(b, ctx); })));
    else kids.push(h("div", { class: "mi-empty" }, [
      h("p", { class: "mi-empty__title", text: I.t("mi.active.empty") }),
      h("p", { class: "ov-card__sub", text: I.t("mi.active.empty.sub") })
    ]));
    /* Addresses under attack that nothing protects yet: a ladder's alert rung
       (or an alert-only group) reports and drops nothing, so they are not in
       the list above — said here, so the two counts on screen add up. */
    var seen = {}, unprot = 0;
    ctx.attacks.active.forEach(function (a) {
      /* by address: one attacked both ways is still one address */
      if (a.scope !== "group" && A.protOf(a, ctx) === "none" && !seen[a.target]) { seen[a.target] = true; unprot++; }
    });
    if (unprot) kids.push(h("div", { class: "mi-unprot" }, [
      h("span", { text: I.plural(unprot, "miUnprot") }),
      h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button" }, text: I.t("mi.unprot.show"),
        onclick: function () { ctx.actions.showAttacks({ scope: "host", prot: "none" }); } })
    ]));
    return h("section", { class: "ov-card mi-active", attrs: { "aria-labelledby": "mi-active-title" } }, kids);
  }

  /* ===================== manual mitigation ===================== */
  var MAN_INPUT = "mi-man-ip";
  /* The input is read from the page at the moment of the click: a re-render
     keeps the element the operator typed into and discards the fresh copy a
     closure would otherwise hold. */
  /* in the engine's own form, so "2001:DB8:0::1" finds the ban on 2001:db8::1 */
  function manualIp() { var el = document.getElementById(MAN_INPUT); return el ? K.canonIP(el.value) : ""; }
  function manualFocus() { var el = document.getElementById(MAN_INPUT); if (el) el.focus(); }

  /* What clicking "Mitigate" will do for this address. A manual ban runs the
     address's group ladder exactly as an attack would — first rung at once —
     so the plan is that ladder; it is known when Kapkan tracks the address
     (the host names its group). */
  function manualPlan(ctx, ip) {
    var parts = [], held = null;
    ctx.bans.active.forEach(function (b) { if (b.target === ip) held = b; });
    if (held) parts.push(I.t("mi.man.already", { t: ip, m: actName(held.method || "none") }));
    else {
      var gname = null;
      ctx.hosts.some(function (x) { if (x.target === ip) { gname = x.group; return true; } return false; });
      var g = gname ? groupOf(ctx, gname) : null, esc = g && g.escalation && g.escalation.length ? g.escalation : null;
      if (esc) {
        parts.push(I.t("mi.man.plan", { g: gname, list: esc.map(function (st) { return delayText(st.after_seconds) + " — " + actName(st.action); }).join(", ") }));
        if (esc.some(function (st) { return st.action === "blackhole"; })) parts.push(I.t("mi.man.bh"));
      } else parts.push(I.t("mi.man.unknown"));
      parts.push(I.t("mi.man.term"));
    }
    if (ctx.dryRun) parts.push(I.t("mi.man.dry"));
    return parts.join(" ");
  }

  function manualCard(ctx) {
    function start(e) {
      var ip = manualIp();
      if (!ip) { manualFocus(); return; }
      K.confirm(e.currentTarget, { title: I.t("mi.man.confirm", { t: ip }), text: manualPlan(ctx, ip), danger: true, wide: true,
        confirmLabel: I.t("mi.man.go"), onConfirm: function () { ctx.actions.ban(ip, clearInput); } });
    }
    function withdraw(e) {
      var ip = manualIp();
      if (!ip) { manualFocus(); return; }
      var held = null;
      ctx.bans.active.forEach(function (b) { if (b.target === ip) held = b; });
      if (!held) { K.toast(I.t("mi.man.nothing", { t: ip }), "warn"); return; }
      ctx.actions.withdraw(e.currentTarget, ip, held.method, clearInput);
    }
    function clearInput() { var el = document.getElementById(MAN_INPUT); if (el) el.value = ""; }
    return h("section", { class: "ov-card mi-man", attrs: { "aria-labelledby": "mi-man-title" } }, [
      title("mi-man-title", I.t("mi.man.title"), I.t("mi.man.sub")),
      h("div", { class: "mi-field" }, [
        h("label", { class: "mi-field__lbl", attrs: { for: MAN_INPUT }, text: I.t("mi.man.ip") }),
        h("input", { class: "mi-field__in mono", id: MAN_INPUT, type: "text", placeholder: "203.0.113.66",
          autocomplete: "off", spellcheck: "false", onkeydown: function (e) { if (e.key === "Enter") start(e); } })
      ]),
      h("div", { class: "mi-man__acts" }, [
        h("button", { class: "btn btn--danger mi-man__btn", attrs: { type: "button" }, text: I.t("mi.man.go"), onclick: start }),
        h("button", { class: "btn at-btn mi-man__btn", attrs: { type: "button" }, text: I.t("ac.withdraw"), onclick: withdraw })
      ]),
      h("p", { class: "mi-man__note", text: I.t("mi.man.note") })
    ]);
  }

  /* ===================== packet filters ===================== */
  /* Liveness and what is diverted to a node are Kapkan's own knowledge (the
     rules poll is the only liveness signal); load, drops, version and the
     node's mode are its own report — shown, never used for decisions. */
  function nodeRow(n) {
    var rep = n.report;
    var tone = n.alive ? "calm" : n.last_seen ? "attack" : "muted";
    var state = n.alive ? I.t(n.holding ? "mi.nd.polling" : "mi.nd.up") : I.t(n.last_seen ? "mi.nd.lost" : "mi.nd.never");
    function fact(label, value) {
      return h("span", { class: "mi-node__fact" }, [label + " ", h("span", { class: "mono mi-node__v", text: value })]);
    }
    var facts = [fact("next-hop", n.next_hop + (n.next_hop6 ? " · " + n.next_hop6 : ""))];
    if (rep) {
      var load = rep.load_mbps || 0;
      facts.push(fact(I.t("mi.nd.load"), n.capacity_mbps
        ? I.pct(Math.min(1, load / n.capacity_mbps)) + " · " + I.t("mi.nd.of", { v: I.mbps(load), c: I.mbps(n.capacity_mbps) })
        : I.mbps(load)));
      facts.push(fact(I.t("mi.nd.dropped"), I.abbr(rep.dropped_packets || 0)));
    }
    facts.push(h("span", { class: "mi-node__fact", text: I.plural(n.active_bans || 0, "miNdAddrs") }));
    facts.push((n.hostgroups || []).length ? fact(I.t("mi.nd.groups"), n.hostgroups.join(", ")) : h("span", { class: "mi-node__fact", text: I.t("mi.nd.anygroup") }));
    var agent = I.t("mi.nd.noreport");
    if (rep) {
      var said = [(rep.version || "—") + (rep.xdp_mode ? " · XDP " + rep.xdp_mode : "")];
      if (rep.dry_run) said.push(I.t("mi.nd.watch"));
      agent = I.t("mi.nd.agent", { v: said.join(" · ") }) + (n.reported_at ? " · " + I.rel(new Date(n.reported_at)) : "");
    }
    return h("li", { class: "mi-node" }, [
      h("div", { class: "mi-node__head" }, [
        h("span", { class: "mi-node__name" }, [dot(tone), h("span", { class: "mono", text: n.name }), h("span", { class: "mi-node__state" + (tone === "attack" ? " is-attack" : ""), text: state })]),
        h("span", { class: "mi-node__poll", text: n.last_seen ? I.t("mi.nd.poll", { t: I.rel(new Date(n.last_seen)) }) : "" })
      ]),
      h("div", { class: "mi-node__facts" }, facts),
      h("div", { class: "mi-node__agent", text: agent })
    ]);
  }
  function nodesCard(ctx) {
    var st = ctx.state.nodes, kids = [title("mi-nodes-title", I.t("nav.nodes"), I.t("mi.nd.sub"))];
    if (st.forbidden) kids.push(note(I.t("mi.nd.adminonly")));
    else if (!st.fetchedAt) kids.push(note(I.t("mi.nd.loading")));
    /* a failed read is an error, never an empty fleet: /status says the
       nodes exist, so "none" would be a false count during an incident */
    else if (!st.ok) kids.push(h("p", { class: "mi-alert", attrs: { role: "alert" }, text: I.t("mi.nd.error") }));
    else {
      kids.push(h("ul", { class: "mi-nodes" }, st.list.map(nodeRow)));
      kids.push(h("p", { class: "mi-foot", text: I.t("mi.nd.foot", { t: I.num(st.staleAfter) }) }));
    }
    return h("section", { class: "ov-card mi-nodes-card", attrs: { "aria-labelledby": "mi-nodes-title" } }, kids);
  }

  /* ===================== withdrawn and refused ===================== */
  var END = {
    "attack ended": "mi.end.calm", "carpet attack ended": "mi.end.calm",
    "ttl expired": "mi.end.ttl", "manual unban": "mi.end.manual",
    "target left configured networks": "mi.end.left", "prefix left configured networks": "mi.end.left",
    "target is now whitelisted": "mi.end.wl", "prefix contains whitelisted member": "mi.end.wl",
    "all scrubbing nodes lost": "mi.end.nodes",
    /* api.js folds both whitelist reasons into one token */
    whitelisted: "mi.end.wl"
  };
  function endOf(b) {
    if (b.state === "rejected") return ["elev", I.t("reject.label") + ": " + rejectWhy(b.reason)];
    var text = END[b.reason] ? I.t(END[b.reason]) : (b.reason || "—");
    /* the final tally stays on a withdrawn ban: the kernel's counters went
       with its rules, so this is the only answer to "how much did it catch" */
    if (b.method === "dataplane" && b.dataplane && b.dataplane.packets) text += " · " + I.t("mi.dropped", { n: I.abbr(b.dataplane.packets) });
    return ["calm", text, stale(b)];
  }
  /* A time the engine left unset arrives as year 1 (Go's zero time is not
     omitted from JSON), so only a positive instant counts. A refused manual
     ban is never in /bans: api.js keeps the ones this page was told about
     and stamps when. */
  function msOf(t) { var ms = t ? new Date(t).getTime() : NaN; return ms > 0 ? ms : 0; }
  function endedMs(b) { return msOf(b.withdrawn_at) || msOf(b.rejected_at) || msOf(b.started_at); }
  var HIST_ROWS = 10;
  function historyCard(ctx) {
    var list = ctx.bans.history.slice().sort(function (x, y) { return endedMs(y) - endedMs(x); });
    var open = ctx.state.expanded.has("mi:hist"), rows = open ? list : list.slice(0, HIST_ROWS);
    var kids = [title("mi-hist-title", I.t("mi.hist.title"), I.t("mi.hist.sub"))];
    if (!list.length) kids.push(note(I.t("mi.hist.empty")));
    else {
      var th = function (k, cls) { return h("th", { class: cls || null, attrs: { scope: "col" }, text: I.t(k) }); };
      kids.push(h("div", { class: "at-tbl__wrap" }, h("table", { class: "at-tbl mi-hist" }, [
        h("thead", {}, h("tr", {}, [th("mi.col.when"), th("at.col.target"), th("mi.col.method"), th("at.col.end")])),
        h("tbody", {}, rows.map(function (b) {
          var end = endOf(b), ms = endedMs(b);
          return h("tr", {}, [
            h("td", { class: "mono at-tbl__muted at-tbl__when", text: ms ? whenText(ms) : "—" }),
            h("td", { class: "mi-hist__target" }, [h("span", { class: "mono", text: b.target + (b.prefix || "") }),
              b.manual ? h("span", { class: "at-tbl__muted", text: " · " + I.t("mi.origin.manual") }) : null]),
            /* a refused ban never had a method: nothing went up */
            h("td", { class: "mi-hist__method", text: b.state === "rejected" ? "—" : actName(b.method || "none") }),
            h("td", {}, h("span", { class: "mi-end" }, [dot(end[0]), end[1], end[2] || null]))
          ]);
        }))
      ])));
      if (list.length > HIST_ROWS) kids.push(h("button", { class: "btn btn--ghost btn--sm at-more", attrs: { type: "button" },
        text: open ? I.t("at.less") : I.t("at.all", { n: I.num(list.length) }), onclick: function () { ctx.actions.toggleHost("mi:hist"); } }));
    }
    return h("section", { class: "ov-card mi-hist-card", attrs: { "aria-labelledby": "mi-hist-title" } }, kids);
  }

  /* ===================== the page ===================== */
  function bans(root, ctx) {
    var withNodes = ctx.status.nodes_total > 0;
    if (withNodes) ctx.actions.loadNodes();
    /* watch-only is said once, in the top bar; what stays here are the alarms
       about the data plane disagreeing with it, and the filter bypass */
    var dry = V.dryRunBanner(ctx);
    var alarms = [dry && dry.className.indexOf("banner--dry-loud") >= 0 ? dry : null, V.filterBypassBanner(ctx)];
    var top = [activeCard(ctx)];
    if (ctx.role === "operator") top.push(manualCard(ctx));
    var below = withNodes ? [nodesCard(ctx), historyCard(ctx)] : [historyCard(ctx)];
    K.mount(root, [V.viewHead(I.t("nav.bans"), I.t("mi.sub"))].concat(alarms, [
      h("div", { class: "ov-row" }, top),
      h("div", { class: "ov-row" }, below)
    ]));
  }

  V.bans = bans;
})(window);
