/* components.js — DOM helpers + reusable + signature components.
   All user-controlled values are written via textContent (XSS-safe).
   Dynamic dimensions are set via the CSSOM (.style.x) — never inline style
   attributes in markup — so the strict CSP (style-src 'self') is satisfied. */
(function (w) {
  "use strict";
  var I = w.I18N;
  var SVGNS = "http://www.w3.org/2000/svg";

  /* ---------- DOM builder ---------- */
  function h(tag, props, children) {
    var e = document.createElement(tag);
    if (props) for (var k in props) {
      var v = props[k];
      if (v == null) continue;
      if (k === "class") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k === "html") e.innerHTML = v;                  // trusted constants only
      else if (k === "dataset") for (var d in v) e.dataset[d] = v[d];
      else if (k === "style") for (var s in v) e.style[s] = v[s];
      else if (k === "attrs") { for (var an in v) if (v[an] != null) e.setAttribute(an, v[an]); }
      else if (k.indexOf("on") === 0 && typeof v === "function") e[k.toLowerCase()] = v;  // property, not addEventListener: lets reconcile() carry the fresh closure
      else e.setAttribute(k, v);
    }
    append(e, children);
    return e;
  }
  function append(e, c) {
    if (c == null) return;
    if (Array.isArray(c)) c.forEach(function (x) { append(e, x); });
    else if (c.nodeType) e.appendChild(c);
    else e.appendChild(document.createTextNode(String(c)));
  }
  function clear(e) { while (e.firstChild) e.removeChild(e.firstChild); return e; }

  /* ---------- incremental DOM reconcile ----------
     Morphs a parent's existing children to match a freshly-built node list,
     mutating in place so untouched nodes keep their identity. That preserves
     input focus/caret/value, scroll position, an open confirm popover's anchor,
     and CSS animations on unchanged nodes (e.g. the posture pulse) — so the 3s
     poll re-renders with no flicker and no focus-skip workarounds. mount() now
     reconciles instead of clear+append. */
  var EV_PROPS = ["onclick", "onchange", "oninput", "onkeydown", "onkeyup", "onsubmit", "onfocus", "onblur", "onmousedown", "onmouseup"];
  function flattenNodes(c, out) {
    if (c == null) return;
    if (Array.isArray(c)) { c.forEach(function (x) { flattenNodes(x, out); }); return; }
    out.push(c.nodeType ? c : document.createTextNode(String(c)));
  }
  function syncAttrs(oldEl, newEl) {
    var na = newEl.attributes, oa = oldEl.attributes, i, name;
    for (i = 0; i < na.length; i++) {
      name = na[i].name;
      /* The strict dashboard CSP (style-src 'self') blocks setAttribute('style',…)
         — it counts as an inline style. So sync style through the CSSOM, exactly
         like h() builds it (e.style.* is script-driven and CSP-permitted).
         Without this, every re-render silently failed to change an inline style:
         most visibly the host-detail expand (display:none -> block never applied). */
      if (name === "style") { syncStyle(oldEl.style, newEl.style); continue; }
      if (oldEl.getAttribute(name) !== na[i].value) oldEl.setAttribute(name, na[i].value);
    }
    for (i = oa.length - 1; i >= 0; i--) {
      name = oa[i].name;
      if (newEl.hasAttribute(name)) continue;
      if (name === "style") syncStyle(oldEl.style, newEl.style); /* newEl has none -> clears via CSSOM */
      else oldEl.removeAttribute(name);
    }
  }
  /* Reconcile one CSSStyleDeclaration into another via setProperty/removeProperty
     (CSSOM, not the style attribute) so the strict CSP never blocks it. */
  function syncStyle(os, ns) {
    if (os.cssText === ns.cssText) return;
    var i, p;
    for (i = os.length - 1; i >= 0; i--) { p = os[i]; if (!ns.getPropertyValue(p)) os.removeProperty(p); }
    for (i = 0; i < ns.length; i++) { p = ns[i]; os.setProperty(p, ns.getPropertyValue(p), ns.getPropertyPriority(p)); }
  }
  function morphNode(oldN, newN) {
    if (oldN.nodeType !== newN.nodeType) return newN;
    if (oldN.nodeType === 3) { if (oldN.nodeValue !== newN.nodeValue) oldN.nodeValue = newN.nodeValue; return oldN; }
    if (oldN.nodeType !== 1 || oldN.tagName !== newN.tagName || oldN.namespaceURI !== newN.namespaceURI) return newN;
    syncAttrs(oldN, newN);
    /* carry event-handler closures (set as properties by h()) from the fresh tree */
    for (var i = 0; i < EV_PROPS.length; i++) { var p = EV_PROPS[i]; if (oldN[p] !== newN[p]) oldN[p] = newN[p] || null; }
    /* never write a focusable input's live value/caret — only its attributes get synced above */
    reconcileChildren(oldN, newN);
    return oldN;
  }
  function reconcileChildren(oldEl, newEl) {
    var next = [], k = newEl.childNodes, i;
    for (i = 0; i < k.length; i++) next.push(k[i]); /* snapshot: appending moves nodes out of newEl */
    for (i = 0; i < next.length; i++) {
      var on = oldEl.childNodes[i];
      if (!on) { oldEl.appendChild(next[i]); continue; }
      var m = morphNode(on, next[i]);
      if (m !== on) oldEl.replaceChild(m, on);
    }
    while (oldEl.childNodes.length > next.length) oldEl.removeChild(oldEl.lastChild);
  }
  function reconcile(parent, children) {
    var next = []; flattenNodes(children, next);
    for (var i = 0; i < next.length; i++) {
      var on = parent.childNodes[i];
      if (!on) { parent.appendChild(next[i]); continue; }
      var m = morphNode(on, next[i]);
      if (m !== on) parent.replaceChild(m, on);
    }
    while (parent.childNodes.length > next.length) parent.removeChild(parent.lastChild);
    return parent;
  }
  function mount(e, children) { return reconcile(e, children); }

  function svg(tag, attrs, children) {
    var e = document.createElementNS(SVGNS, tag);
    if (attrs) for (var k in attrs) if (attrs[k] != null) e.setAttribute(k, attrs[k]);
    if (children) (Array.isArray(children) ? children : [children]).forEach(function (c) { if (c) e.appendChild(c); });
    return e;
  }

  /* ---------- atoms ---------- */
  /* title is optional; when given it becomes the hover tooltip (a real attribute,
     so it survives reconcile()'s attribute sync). */
  function badge(cls, label, iconName, title) {
    return h("span", { class: "badge " + cls, attrs: title ? { title: title } : null },
      [iconName ? w.icon(iconName) : null, h("span", { text: label })]);
  }
  function modeBadge(dry) {
    return dry
      ? badge("badge--dry", I.t("mode.dryrun"), "shield-alert")
      : badge("badge--calm", I.t("mode.live"), "shield-check");
  }
  /* ---------- the top bar's status chips ----------
     What is happening, in one chip: calm, under attack, or no connection. Red
     only ever means a live attack, so "mitigating" is red too: the attack is
     still live, and how far the response has gone is the Overview's to say.
     A chip that leads somewhere is a button: the attack chip opens Attacks. */
  function postureChip(state, onOpen) {
    var attack = state !== "calm";
    return h(attack ? "button" : "span", {
      class: "chip " + (attack ? "chip--attack" : "chip--calm"),
      attrs: attack ? { type: "button" } : null,
      onclick: attack ? onOpen : null
    }, [h("span", { class: "chip__dot", attrs: { "aria-hidden": "true" } }), h("span", { text: I.t(attack ? "posture.attack" : "posture.calm") })]);
  }
  /* Watch-only is the one mode worth a chip: live is the normal state and goes
     unmarked. Shown once, here; Settings explains it and how to turn it off,
     so the chip opens Settings. The short label is for phones. */
  function watchChip(onOpen) {
    return h("button", { class: "chip chip--watch", attrs: { type: "button", title: I.t("mode.dryrun.hint") }, onclick: onOpen }, [
      w.icon("eye"),
      h("span", { class: "chip__long", text: I.t("mode.dryrun") }),
      h("span", { class: "chip__short", attrs: { "aria-hidden": "true" }, text: I.t("mode.dryrun.short") })
    ]);
  }
  /* No poll has reached the engine: neither "calm" nor "under attack" can be
     claimed, so this stands where the posture was. */
  function offlineChip() {
    return h("span", { class: "chip" }, [h("span", { class: "chip__dot", attrs: { "aria-hidden": "true" } }), h("span", { text: I.t("duty.offline") })]);
  }

  /* ---------- charts (hand-rolled SVG) ---------- */
  /* `top` fixes the scale to 0..top, for a chart whose axis is printed; without
     it the line fills the height between its own lowest and highest value.
     `times` (ms, one per value) places the points by time instead of by number,
     and breaks the line where nothing was measured for longer than `gap`: a
     straight line across an outage would be data nobody has. */
  function buildPath(values, wd, ht, pad, top, times, gap) {
    var n = values.length;
    if (n < 2) { values = values.concat(values); n = values.length; times = null; }
    var mn = Math.min.apply(null, values), mx = Math.max.apply(null, values);
    if (top) { mn = 0; mx = top; }
    if (mx === mn) { mx = mn + 1; }
    var rng = mx - mn, innerH = ht - pad * 2, span = times ? times[n - 1] - times[0] : 0;
    if (span > 0 && !gap) gap = 3 * medianStep(times);
    var runs = [], run = null;
    values.forEach(function (v, i) {
      if (!run || span > 0 && times[i] - times[i - 1] > gap) runs.push(run = []);
      run.push([(span > 0 ? (times[i] - times[0]) / span : i / (n - 1)) * wd, pad + innerH - ((v - mn) / rng) * innerH]);
    });
    var line = "", area = "";
    runs.forEach(function (r) {
      /* a lone sample between two gaps still has to be seen */
      if (r.length < 2) { var x = Math.min(r[0][0], wd * 0.995); r = [[x, r[0][1]], [x + wd * 0.005, r[0][1]]]; }
      var d = r.map(function (p, i) { return (i ? "L" : "M") + p[0].toFixed(1) + " " + p[1].toFixed(1); }).join(" ");
      line += d + " ";
      area += d + " L" + r[r.length - 1][0].toFixed(1) + " " + ht + " L" + r[0][0].toFixed(1) + " " + ht + " Z ";
    });
    return { line: line.trim(), area: area.trim() };
  }
  function medianStep(times) {
    var d = [];
    for (var i = 1; i < times.length; i++) d.push(times[i] - times[i - 1]);
    d.sort(function (x, y) { return x - y; });
    return d[Math.floor(d.length / 2)] || 0;
  }
  function sparkline(values, opts) {
    opts = opts || {};
    var wd = 100, ht = opts.height || 34, color = opts.color || "var(--accent)";
    var p = buildPath(values, wd, ht, 3, opts.top, opts.times);
    var el = svg("svg", { viewBox: "0 0 " + wd + " " + ht, preserveAspectRatio: "none" }, [
      opts.area !== false ? svg("path", { d: p.area, class: "spark-area" }) : null,
      svg("path", { d: p.line, class: "spark-line" })
    ]);
    var area = el.querySelector(".spark-area"), line = el.querySelector(".spark-line");
    if (area) area.style.fill = color;
    line.style.stroke = color;
    return el;
  }
  function areaChart(values, opts) {
    opts = opts || {};
    var wd = 300, ht = opts.height || 72, color = opts.color || "var(--chart-in)";
    var p = buildPath(values, wd, ht, opts.top ? 0 : 4, opts.top, opts.times, opts.gap);
    var children = [];
    /* an axisChart draws its own lines, where its labels are */
    if (!opts.top) [0.25, 0.5, 0.75].forEach(function (f) {
      children.push(svg("line", { x1: 0, x2: wd, y1: ht * f, y2: ht * f, class: "chart-axis" }));
    });
    if (opts.markerFrac != null) {
      var mx = opts.markerFrac * wd;
      children.push(svg("rect", { x: mx, y: 0, width: wd - mx, height: ht, fill: "var(--active-soft)" }));
      children.push(svg("line", { x1: mx, x2: mx, y1: 0, y2: ht, stroke: "var(--active)", "stroke-width": 1, "stroke-dasharray": "3 3" }));
    }
    children.push(svg("path", { d: p.area, class: "spark-area" }));
    children.push(svg("path", { d: p.line, class: "spark-line" }));
    var el = svg("svg", { viewBox: "0 0 " + wd + " " + ht, preserveAspectRatio: "none" }, children);
    el.querySelector(".spark-area").style.fill = color;
    el.querySelector(".spark-line").style.stroke = color;
    return el;
  }

  /* a round top for a scale, close above the value: 520k reads against 600k,
     not against a million that leaves half the chart empty. Half of every top
     prints exactly too, since the middle line is labelled: hence no 1.5 or 2.5
     (half of 25 would print 13), and even numbers alone up to ten. */
  var NICE = [1, 1.2, 1.6, 2, 2.4, 3, 4, 5, 6, 8, 10];
  function niceCeil(v) {
    if (!(v > 2)) return 2;
    if (v <= 10) return 2 * Math.ceil(v / 2 - 1e-9);
    var p = Math.pow(10, Math.floor(Math.log(v) / Math.LN10)), n = v / p;
    for (var i = 0; i < NICE.length; i++) if (n <= NICE[i] + 1e-9) return Math.round(NICE[i] * p);
    return 10 * p;
  }
  /* The times under a chart, spread evenly. When a short window would print
     one of them twice, the ends alone are left: dropping just the repeat would
     slide the others off their places. */
  function timeAxis(texts) {
    var twice = texts.some(function (s, i) { return texts.indexOf(s) !== i; }), a = texts[0], z = texts[texts.length - 1];
    if (twice) texts = a === z ? [a] : [a, z];
    return h("div", { class: "at-chart__axis mono", attrs: { "aria-hidden": "true" } }, texts.map(function (s) { return h("span", { text: s }); }));
  }
  /* A line chart that can be read: volume on the right, from zero to a round
     top, and the time of day below. pts is [{t: ms, v}], oldest first; fmt
     prints a value; label names the chart for a screen reader; gap is in ms,
     see buildPath. */
  function axisChart(pts, opts) {
    var n = pts.length, max = 0;
    pts.forEach(function (p) { if (p.v > max) max = p.v; });
    var top = niceCeil(max * 1.02), t0 = pts[0].t, span = pts[n - 1].t - t0;
    var clock = function (d) { return span < 240000 ? I.time(d) : I.timeShort(d); };
    var chart = h("div", { class: "at-chart ax-chart", attrs: { role: "img",
      "aria-label": I.t("ax.aria", { what: opts.label, d: I.duration(span / 1000), now: opts.fmt(pts[n - 1].v), max: opts.fmt(max) }) } }, [
      h("div", { class: "at-chart__grid is-top" }, h("span", { class: "mono", text: opts.fmt(top) })),
      h("div", { class: "at-chart__grid is-mid" }, h("span", { class: "mono", text: opts.fmt(top / 2) })),
      h("div", { class: "at-chart__grid is-zero" }, h("span", { class: "mono", text: "0" })),
      h("div", { class: "at-chart__plot" }, areaChart(pts.map(function (p) { return p.v; }),
        { color: opts.color, height: 150, top: top, times: pts.map(function (p) { return p.t; }), gap: opts.gap }))
    ]);
    return [chart, timeAxis([0, 0.25, 0.5, 0.75, 1].map(function (q) { return clock(new Date(t0 + span * q)); }))];
  }

  /* ---------- ACTION / METHOD PRESENTATION ----------
     Lookups, deliberately, and never a chain of ternaries.

     Every one of these used to be written `x === "blackhole" ? a : x === "divert"
     ? b : c`, which is a two-way test with a catch-all. That shape does not fail
     when a new method appears — it silently renders the new thing as whatever sat
     in the final else. When `dataplane` landed server-side, an in-kernel drop
     would have been drawn with FlowSpec's lightning bolt in FlowSpec's colour: an
     operator reading the dashboard would have been told, wrongly and
     confidently, that a router upstream was filtering.

     A lookup plus an explicit unknown fallback fails VISIBLY instead: a kapkan
     newer than this console renders a muted badge with a neutral icon and the
     raw method name (I.label already falls back to the key), which reads as
     "this console does not know what that is" rather than as a wrong answer.

     The tone numbers are colour SLOTS, not severities — the ladder's ordering is
     the array's, not the tone's. Slot 5 is the data plane's own colour: it must
     not be slot 1 (green), because green means alert-only and the data plane
     really does drop; and it must not share flowspec's amber, because "this box's
     NIC" and "a router upstream" fail in completely different ways. */
  var ACTION_TONE = { none: 1, dataplane: 5, flowspec: 2, divert: 3, blackhole: 4 };
  var ACTION_ICON = { none: "bell", dataplane: "chip", flowspec: "zap", divert: "divert", blackhole: "slash" };

  /* Badge tone per mitigation METHOD (what a ban actually did), as opposed to
     per configured ACTION above. Same list, different vocabulary in the API. */
  var METHOD_BADGE = {
    dataplane: "badge--dp",
    flowspec:  "badge--accent",
    divert:    "badge--elev",
    blackhole: "badge--active"
  };
  var METHOD_ICON = { dataplane: "chip", flowspec: "zap", divert: "divert", blackhole: "slash" };

  /* The fallbacks are the point of this file's existence; see above. */
  function methodBadge(method) { return METHOD_BADGE[method] || "badge--muted"; }
  function methodIcon(method) { return METHOD_ICON[method] || "shield"; }
  function actionIcon(action) { return ACTION_ICON[action] || "shield"; }

  /* methodPill is the one renderer every table and detail row should use, so a
     sixth method needs exactly two lines added above and nothing hunted down. */
  function methodPill(method) {
    return badge(methodBadge(method), I.label("method", method), methodIcon(method));
  }

  function ladder(escalation, currentStep, opts) {
    opts = opts || {};
    var compact = opts.compact, config = opts.config, startedMs = opts.startedMs, live = opts.live;
    var rungs = escalation.map(function (stage, i) {
      var action = stage.action, tone = ACTION_TONE[action] || 0;
      var state = config ? "config" : (i < currentStep ? "is-done" : i === currentStep ? "is-current" : "is-future");
      var nameFull = I.label("action", action), nameShort = I.labelShort("action", action);

      var sub = null;
      if (config) {
        sub = h("div", { class: "rung__sub", text: i === 0 ? I.t("lad.alertonly") : "@ " + stage.after_seconds + "s" });
      } else if (state === "is-current" && live) {
        if (i >= escalation.length - 1) {
          sub = h("div", { class: "rung__sub", text: action === "blackhole" ? I.t("lad.atmax") : I.t("lad.holding") });
        } else {
          var nextMs = startedMs + escalation[i + 1].after_seconds * 1000;
          sub = h("div", { class: "rung__sub" }, [
            I.t("lad.nextin") + " ",
            h("span", { class: "mono", dataset: { cdTarget: nextMs } , text: I.countdown((nextMs - Date.now()) / 1000) })
          ]);
        }
      } else if (state === "is-done") {
        sub = h("div", { class: "rung__sub", text: "✓" });
      }

      /* progress bar */
      var barFill = h("i");
      if (config) { barFill.style.width = "0%"; }
      else if (state === "is-done") { barFill.style.width = "100%"; }
      else if (state === "is-current" && live && i < escalation.length - 1) {
        var startMs = startedMs + stage.after_seconds * 1000;
        var endMs = startedMs + escalation[i + 1].after_seconds * 1000;
        barFill.dataset.barStart = startMs; barFill.dataset.barEnd = endMs;
        var frac = (Date.now() - startMs) / (endMs - startMs);
        barFill.style.width = Math.max(0, Math.min(100, frac * 100)) + "%";
      } else if (state === "is-current") { barFill.style.width = "100%"; }
      else { barFill.style.width = "0%"; }

      var node = (state === "is-done")
        ? h("span", { class: "rung__node" }, w.icon("check-sm"))
        : h("span", { class: "rung__node" }, w.icon(actionIcon(action)));

      return h("div", { class: "rung " + (state === "config" ? "" : state), dataset: { tone: tone }, attrs: { title: nameFull } }, [
        h("div", { class: "rung__head" }, [node, h("span", { class: "rung__name", text: compact ? nameShort : nameFull })]),
        h("div", { class: "rung__bar" }, barFill),
        sub
      ]);
    });
    return h("div", { class: "ladder" + (compact ? " ladder--compact" : "") + (config ? " ladder--config" : "") }, rungs);
  }

  /* ---------- measured in-kernel drops ---------- */
  /* Binary byte sizes. Separate from I.abbr (which is decimal k/M/G for packet
     and flow counts) because these are memory and traffic volumes, where 1 MiB
     is 1048576 and rendering it as "1.0M B" reads as a typo. Unit symbols are
     the SI/IEC ones and are the same in every locale, like Mb/s next door. */
  function bytesFmt(n) {
    n = n || 0;
    var units = ["B", "KiB", "MiB", "GiB", "TiB"], i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return (i === 0 ? I.num(n) : I._nf1.format(n)) + " " + units[i];
  }

  /* The staleness marker. It exists because the alternative — showing zeros
     when the counters cannot be read — would say the datapath had stopped
     dropping, which is the one wrong answer an operator would act on. The
     numbers next to it are the last successful reading. */
  function staleTag(dp) {
    var when = dp.measured_at ? new Date(dp.measured_at) : null;
    var title = when && !isNaN(when.getTime()) && when.getTime() > 0
      ? I.t("dp.stale.title", { t: I.rel(when) })
      : I.t("dp.stale.never");
    return badge("badge--elev drop__stale", I.t("dp.stale"), "clock", title);
  }

  /* The "installed in kernel" panel: each announced rule beside what it caught.
     The join is BY INDEX — rule i of `flowspec` is counter i of
     `dataplane.rules` — because that is the only thing that pairs them; the
     counters carry no match of their own. The counter array may be SHORTER than
     the rule list (an entry already reaped), so a missing tail renders as
     "not measured" rather than as zero. */
  /* `watch`: the kernel only watches, so what the rules matched got through */
  function kernelRules(obj, watch) {
    var dp = obj.dataplane, rules = obj.flowspec || [];
    var counters = (dp && dp.rules) || [];
    var rows = rules.map(function (r, i) {
      var c = i < counters.length ? counters[i] : null;
      return h("div", { class: "kr__row" }, [
        h("span", { class: "kr__rule route__rule" }, [
          h("span", { text: r.match + " → " }),
          h("span", { class: r.action === "discard" ? "op-discard" : "op-rate", text: r.action })
        ]),
        c
          ? h("span", { class: "kr__n mono", text: I.abbr(c.packets || 0) + " · " + bytesFmt(c.bytes) })
          : h("span", { class: "kr__n td-muted", text: I.t("dp.notmeasured") })
      ]);
    });
    var foot = [];
    if (dp) {
      foot.push(h("span", { class: "kr__total" }, [
        h("span", { class: "td-muted", text: I.t(watch ? "dp.total.watch" : "dp.total") + " " }),
        h("span", { class: "mono", text: I.num(dp.packets || 0) + " · " + bytesFmt(dp.bytes) })
      ]));
      foot.push(dp.stale
        ? staleTag(dp)
        : h("span", { class: "td-muted kr__when", text: dp.measured_at ? I.rel(new Date(dp.measured_at)) : "" }));
    } else {
      /* Rules are announced but nothing has been measured. Said out loud
         because the honest reading is "no reading yet", not "no drops". */
      foot.push(h("span", { class: "td-muted", text: I.t("dp.pending") }));
    }
    return h("div", { class: "kr" }, [h("div", { class: "kr__rows" }, rows), h("div", { class: "kr__foot" }, foot)]);
  }

  /* ---------- rejection callout ---------- */
  function rejection(reason) {
    var key = { whitelisted: "reject.whitelisted", outside_networks: "reject.outside", cap: "reject.cap" }[reason] || "reject.label";
    return h("div", { class: "reject" }, [w.icon("info"), h("div", {}, [h("b", { text: I.t("reject.label") + ": " }), I.t(key)])]);
  }

  /* ---------- the attack model ----------
     Shared by the Overview and the Attacks screens, so "protected", "next
     rung" and the names of the actions mean one thing everywhere.

     The rung an address stands on decides how it is protected. The tone is
     the escalation ramp's colour slot (style.css --rung-N), shared with the
     ladder so a colour means the same thing on every screen; 0 is "not yet
     acted on". An action this console does not know (a newer kapkan) keeps
     its raw name and a neutral tone rather than borrowing another's. */
  var ACT = {
    none:      { tone: 0, name: "ov.act.none",      plan: "ov.plan.none",      now: "ov.now.none" },
    flowspec:  { tone: 2, name: "ov.act.flowspec",  plan: "ov.plan.flowspec",  now: "ov.now.flowspec" },
    divert:    { tone: 3, name: "ov.act.divert",    plan: "ov.plan.divert",    now: "ov.now.divert" },
    dataplane: { tone: 5, name: "ov.act.dataplane", plan: "ov.plan.dataplane", now: "ov.now.dataplane" },
    blackhole: { tone: 4, name: "ov.act.blackhole", plan: "ov.plan.blackhole", now: "ov.now.blackhole" }
  };
  function actName(act) { return ACT[act] ? I.t(ACT[act].name) : I.label("action", act); }
  function actTone(act) { return ACT[act] ? ACT[act].tone : 0; }
  /* the colour class of an action; the alert rung is grey, never green */
  function actToneClass(act) { return !act || act === "none" ? "alert" : actTone(act); }
  /* a method as a chip, in its ladder colour */
  function methodChip(act) {
    return h("span", { class: "at-chip tone-" + actToneClass(act) }, [h("span", { class: "at-chip__dot", attrs: { "aria-hidden": "true" } }), actName(act || "none")]);
  }
  /* the attack's target as the operator knows it */
  /* what an attack is on: a group's name, a carpet attack's prefix, an address */
  function targetOf(a) { return a.scope === "group" ? a.group : a.scope === "prefix" && a.prefix ? a.prefix : a.target; }
  function attackMult(a) { return a.threshold ? a.rate / a.threshold : null; }
  /* Which way an attack goes, told apart by colour, arrow and word: an incoming
     one is aimed at the host, an outgoing one is sent BY it, and the two call
     for different people. The colours are the traffic charts' own. */
  function dirTag(a) {
    var out = a.direction === "outgoing";
    /* the hint speaks of an address; a group or a prefix is not one */
    var hint = a.scope === "group" || a.scope === "prefix" ? null : I.t(out ? "at.dir.out.hint" : "at.dir.in.hint");
    return h("span", { class: "dir-tag " + (out ? "is-out" : "is-in"), attrs: { title: hint } },
      [w.icon(out ? "arrow-up" : "arrow-down"), h("span", { text: I.label("direction", out ? "outgoing" : "incoming") })]);
  }
  function multText(m) { return m >= 10 ? I.num(Math.round(m)) : I._nf1.format(m); }
  function startedMs(a) { return new Date(a.started_at).getTime(); }
  /* The protection an attacked address has right now: the method of its live
     ban — what the engine actually put in place, after any fallback — or
     "none" while the ladder is still on its alert rung. An ended attack has
     no live ban and reads "none" here; what it ended with is its own method. */
  function protOf(a, ctx) {
    var bans = ctx.bans.active;
    for (var i = 0; i < bans.length; i++) {
      if (bans[i].target === a.target) return bans[i].method || "none";
    }
    return "none";
  }
  /* Whether an operator can withdraw the protection an attack has: a group
     attack has none of its own, and a carpet ban is lifted only with its
     attack or its term (/unban takes one host's ban, never a prefix's). */
  function withdrawable(a, ctx) { return a.scope !== "group" && a.scope !== "prefix" && protOf(a, ctx) !== "none"; }
  /* The bans that mitigate. On a ladder's alert rung the engine already holds
     a ban for the target, with no method: it reports, it drops nothing, so it
     is counted as unprotected, never as mitigation. */
  function mitigating(ctx) {
    return ctx.bans.active.filter(function (b) { return b.method && b.method !== "none"; });
  }
  /* the next rung and when it fires, or null at the top of the ladder */
  function nextRung(a) {
    var esc = a.escalation || [], step = a.escalation_step || 0;
    if (!a.active || step + 1 >= esc.length) return null;
    return { action: esc[step + 1].action, atMs: ladderFrom(a) + esc[step + 1].after_seconds * 1000 };
  }
  /* when an attack's ladder started: the engine climbs from its ban's start
     (api.js passes it on), which can be earlier than the attack */
  function ladderFrom(a) { return a.escalation_from ? new Date(a.escalation_from).getTime() : startedMs(a); }
  /* A stable name for one attack across polls, given by the engine: an active
     attack keeps it when it ends and moves to the recent list, so a page open
     on it stays open. It is also the attack's part of the page's address. */
  function attackKey(a) { return a.id; }
  /* What an id says by itself, for an attack no longer in the list. An id comes
     from the address bar, that is from any link: null unless it has exactly the
     shape the engine gives one, so no other text gets onto the page. */
  var ID_TARGET = { host: /^[0-9a-f.:]{2,45}$/i, prefix: /^[0-9a-f.:]{2,45}\/\d{1,3}$/i, group: /^[A-Za-z0-9._-]{1,64}$/ };
  function parseId(id) {
    var m = /^(?:(group|prefix):)?(.+)\/(incoming|outgoing)\/(\d{1,12})$/.exec(id || ""), scope = m && (m[1] || "host");
    return m && ID_TARGET[scope].test(m[2]) ? { scope: scope, target: m[2], direction: m[3], startedMs: m[4] * 1000 } : null;
  }

  /* a live countdown: app.js's 1s tick rewrites every [data-cd-target] */
  function countdown(atMs) {
    return h("span", { class: "mono", dataset: { cdTarget: atMs }, text: I.countdown((atMs - Date.now()) / 1000) });
  }
  /* "for how long", live: app.js's 1s tick rewrites every [data-since] */
  function since(atMs) {
    return h("span", { dataset: { since: atMs }, text: I.duration((Date.now() - atMs) / 1000) });
  }
  /* I.mbps / I.pps render "9.8 Gb/s"; the big numbers set the unit smaller */
  function splitUnit(s) {
    var i = s.lastIndexOf(" ");
    return i < 0 ? [s, ""] : [s.slice(0, i), s.slice(i + 1)];
  }
  /* the round "go there" button a card carries into its section or page;
     `act` names it for keepFocus */
  function arrowBtn(label, onclick, act) {
    return h("button", { class: "icon-btn icon-btn--sm ov-go", attrs: { type: "button", "aria-label": label, title: label, "data-act": act || null }, onclick: onclick }, w.icon("arrow-ne"));
  }

  /* Re-render a list that is re-sorted by a live value and keep keyboard
     focus on the same item. reconcile() reuses nodes by position, so after a
     re-sort the focused button would quietly become another row's — Enter
     would then act on the wrong address. Items carry data-akey, their
     controls data-act. */
  function keepFocus(root, render) {
    var fo = document.activeElement;
    var row = fo && fo !== document.body && root.contains(fo) && fo.closest ? fo.closest("[data-akey]") : null;
    var key = row ? row.getAttribute("data-akey") : null, act = row ? fo.getAttribute("data-act") : null;
    render();
    if (key == null) return;
    var rows = root.querySelectorAll("[data-akey]"), t = null;
    for (var i = 0; i < rows.length; i++) {
      if (rows[i].getAttribute("data-akey") !== key) continue;
      t = act ? rows[i].querySelector('[data-act="' + act + '"]') : null;
      break;
    }
    if (t && t !== document.activeElement) t.focus({ preventScroll: true });
    else if (!t) {
      /* the item or its control is gone: focus must not stay on a stranger's
         control, nor drop to the page's start — it goes to the view's heading */
      var cur = document.activeElement, own = cur && cur.closest ? cur.closest("[data-akey]") : null;
      if (cur === fo && own && own.getAttribute("data-akey") !== key || !fo.isConnected) {
        var hd = root.querySelector("h1");
        if (hd) hd.focus({ preventScroll: true }); else if (fo.isConnected) fo.blur();
      }
    }
  }

  /* An address the way the engine prints it (Go's netip): IPv6 in lowercase,
     leading zeros dropped, the longest run of two or more zero groups as "::".
     Typed addresses are compared with the engine's in this form. Anything that
     is not a plain IPv6 address is returned trimmed, for the engine to judge. */
  function canonIP(s) {
    s = String(s == null ? "" : s).trim();
    if (s.indexOf(":") < 0 || s.indexOf(".") >= 0 || s.indexOf("%") >= 0) return s;
    var lo = s.toLowerCase(), halves = lo.split("::");
    if (halves.length > 2) return s;
    var head = halves[0] ? halves[0].split(":") : [], tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
    var fill = halves.length === 2 ? 8 - head.length - tail.length : 0;
    if (fill < 0 || (halves.length === 2 && fill < 1)) return s;
    var g = head.slice(), i;
    for (i = 0; i < fill; i++) g.push("0");
    g = g.concat(tail);
    if (g.length !== 8) return s;
    for (i = 0; i < 8; i++) {
      if (!/^[0-9a-f]{1,4}$/.test(g[i])) return s;
      g[i] = g[i].replace(/^0+(?=.)/, "");
    }
    var best = -1, bestLen = 1, run = -1, len = 0;
    for (i = 0; i <= 8; i++) {
      if (i < 8 && g[i] === "0") { if (run < 0) run = i; len++; continue; }
      if (len > bestLen) { best = run; bestLen = len; }
      run = -1; len = 0;
    }
    if (best < 0) return g.join(":");
    return g.slice(0, best).join(":") + "::" + g.slice(best + bestLen).join(":");
  }

  /* ---------- toast ---------- */
  function toast(msg, kind) {
    var host = document.getElementById("toasts");
    var ic = kind === "err" ? "x" : kind === "warn" ? "alert" : "check";
    var t = h("div", { class: "toast toast--" + (kind || "ok"), attrs: { role: "status" } }, [w.icon(ic), h("span", { text: msg })]);
    host.appendChild(t);
    setTimeout(function () { t.style.opacity = "0"; t.style.transform = "translateY(8px)"; setTimeout(function () { t.remove(); }, 250); }, 3200);
  }

  /* ---------- popover ----------
     A body-level panel anchored under a control: outside the view's reconciled
     tree, so the 3s poll re-renders underneath it without disturbing what the
     operator is filling in. One at a time, under one id, so Escape (app.js)
     closes every panel built on it.

     Focus moves into the panel on open and back to the control that opened it
     on close — the zone-history card's own return-focus treatment, and the only
     way a panel appended to <body> is reachable from the keyboard at all: it
     sits after the whole page in tab order. */
  function popover(anchor, children, opts) {
    closeConfirm();
    opts = opts || {};
    var pop = h("div", { class: "confirm" + (opts.cls ? " " + opts.cls : ""), id: "__confirm",
      attrs: { role: "dialog", "aria-label": opts.label || null } }, children);
    document.body.appendChild(pop);
    var r = anchor.getBoundingClientRect();
    var top = Math.min(r.bottom + 8, window.innerHeight - pop.offsetHeight - 12);
    var left = Math.min(r.left, window.innerWidth - pop.offsetWidth - 12);
    pop.style.top = Math.max(12, top) + "px"; pop.style.left = Math.max(12, left) + "px";
    setTimeout(function () { document.addEventListener("mousedown", outside); }, 0);
    function outside(e) { if (!pop.contains(e.target)) closeConfirm(); }
    pop._outside = outside;
    pop._return = anchor;
    var first = pop.querySelector("button, input, select, textarea, [tabindex]:not([tabindex='-1'])");
    if (first) first.focus();
    return pop;
  }
  function closeConfirm() {
    var p = document.getElementById("__confirm");
    if (!p) return;
    if (p._outside) document.removeEventListener("mousedown", p._outside);
    /* only take focus back when the panel still holds it: a click that landed
       on some other control has already chosen where focus belongs */
    var back = p._return && p.contains(document.activeElement) ? p._return : null;
    p.remove();
    if (back && document.body.contains(back)) back.focus();
  }

  /* ---------- confirm popover ---------- */
  function confirm(anchor, opts) {
    popover(anchor, [
      h("div", { class: "confirm__title", text: opts.title }),
      h("div", { class: "confirm__txt", text: opts.text }),
      h("div", { class: "confirm__actions" }, [
        h("button", { class: "btn btn--ghost btn--sm", text: I.t("confirm.cancel"), onclick: closeConfirm }),
        h("button", { class: "btn " + (opts.danger ? "btn--danger" : "btn--primary") + " btn--sm", text: opts.confirmLabel || I.t("confirm.confirm"),
          onclick: function () { closeConfirm(); opts.onConfirm && opts.onConfirm(); } })
      ])
    ], { label: opts.title, cls: opts.wide ? "confirm--wide" : null });
  }

  /* ---------- empty / loading / error blocks ---------- */
  function empty(iconName, title, sub, tone) {
    var ic = h("div", { class: "empty__icon" + (tone === "muted" ? " is-muted" : "") }, w.icon(iconName));
    return h("div", { class: "empty" }, [ic, h("div", { class: "empty__title", text: title }), h("div", { class: "empty__sub", text: sub })]);
  }
  function skeletonRows(n) {
    var rows = []; for (var i = 0; i < n; i++) rows.push(h("div", { class: "skel skel-row" }));
    return h("div", {}, rows);
  }

  w.K = {
    h: h, svg: svg, clear: clear, mount: mount, append: append,
    badge: badge, modeBadge: modeBadge, postureChip: postureChip, watchChip: watchChip, offlineChip: offlineChip,
    sparkline: sparkline, areaChart: areaChart, axisChart: axisChart, timeAxis: timeAxis, niceCeil: niceCeil,
    ladder: ladder,
    kernelRules: kernelRules, bytesFmt: bytesFmt, staleTag: staleTag, keepFocus: keepFocus, canonIP: canonIP,
    rejection: rejection, toast: toast, popover: popover, confirm: confirm, closeConfirm: closeConfirm,
    empty: empty, skeletonRows: skeletonRows,
    ACTION_ICON: ACTION_ICON, methodPill: methodPill,
    methodBadge: methodBadge, methodIcon: methodIcon, actionIcon: actionIcon,
    countdown: countdown, since: since, splitUnit: splitUnit, arrowBtn: arrowBtn,
    atk: {
      ACT: ACT, actName: actName, actTone: actTone, toneOf: actToneClass, chip: methodChip, targetOf: targetOf, mult: attackMult, multText: multText,
      startedMs: startedMs, protOf: protOf, withdrawable: withdrawable, mitigating: mitigating, nextRung: nextRung, ladderFrom: ladderFrom, key: attackKey, parseId: parseId, isAddr: function (s) { return ID_TARGET.host.test(s); }, dirTag: dirTag
    }
  };
})(window);
