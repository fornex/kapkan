/* shared.js — temporary read-only links to one attack, both ends of them: the
   operator's panel on the attack's page, and the page the link opens for
   someone without a token.

   The link's token is in the fragment (#/shared/<token>), which a browser never
   sends, and goes to the engine in a header. The guest page asks the engine for
   that one attack and nothing else: it starts none of the console's polling,
   and what it is not told (the hostgroup, the routers, the reason) it does not
   mention. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, API = w.API, h = K.h;
  var POLL_MS = 5000, KEY = "shared";

  /* ===================== the operator's panel ===================== */
  function panel(anchor, a) {
    var body = h("div", { class: "share" }), title = I.t("sh.title");
    K.popover(anchor, [h("div", { class: "confirm__title", text: title }), body], { label: title, cls: "confirm--wide" });
    draw(body, a, null, "");
    load(body, a, null);
  }
  function load(body, a, made) {
    API.getShares().then(function (r) { if (body.isConnected) draw(body, a, r, made); });
  }
  /* One open link with its Revoke. The link is named by its attack where the
     list holds more than one attack's. */
  function row(s, named, done) {
    var id = named ? K.atk.parseId(s.attack_id) : null, t = I.datetime(new Date(s.expires_at));
    return h("li", {}, [
      h("span", {}, [
        id ? h("span", { class: id.scope === "group" ? null : "mono", text: id.target }) : null,
        (id ? " · " : "") + (s.created_by ? I.t("sh.row", { t: t, who: s.created_by }) : I.t("sh.row.noname", { t: t }))
      ]),
      h("button", { class: "btn btn--ghost btn--sm", attrs: { type: "button", "aria-label": id ? I.t("sh.revoke") + ": " + id.target : null }, text: I.t("sh.revoke"), onclick: function (e) {
        var btn = e.currentTarget;
        btn.disabled = true;
        API.revokeShare(s.id).then(function (x) {
          btn.disabled = false;
          K.toast(I.t(x.ok ? "sh.revoked" : x.unsaved ? "sh.unsaved" : "sh.fail"), x.ok ? "ok" : "err");
          done(x);
        });
      } })
    ]);
  }
  /* r is the engine's list (null while it is being read), made the link just
     created: its token is shown this once and is kept nowhere, so it stays in
     the panel whatever the list says */
  function draw(body, a, r, made) {
    var kids = [], err = h("p", { class: "share__err", attrs: { role: "alert" } });
    if (made) {
      var field = h("input", { class: "input mono share__url", type: "text", attrs: { readonly: "", "aria-label": I.t("sh.title") } });
      field.value = made;
      field.onfocus = function () { field.select(); };
      kids.push(h("p", { class: "confirm__txt", text: I.t("sh.once") }), field,
        h("div", { class: "confirm__actions" }, h("button", { class: "btn btn--primary btn--sm", attrs: { type: "button" }, text: I.t("sh.copy"), onclick: function () {
          w.Views.copyText(made).then(function (ok) { K.toast(I.t(ok ? "sh.copied" : "at.copy.fail"), ok ? "ok" : "err"); });
        } })));
    } else if (r && !r.ok) kids.push(h("p", { class: "confirm__txt", text: I.t("sh.fail") }));
    else if (r && !r.ttlHours) kids.push(h("p", { class: "confirm__txt", text: I.t("sh.off") }));
    else {
      kids.push(h("p", { class: "confirm__txt", text: r ? I.t("sh.text", { d: I.duration(r.ttlHours * 3600) }) : "" }),
        h("div", { class: "confirm__actions" }, h("button", { class: "btn btn--primary btn--sm", attrs: { type: "button" }, disabled: r ? null : "", text: I.t("sh.make"), onclick: function (e) {
          var btn = e.currentTarget;
          btn.disabled = true; err.textContent = "";
          API.createShare(a.id).then(function (c) {
            if (!body.isConnected) return;
            if (!c.ok) { btn.disabled = false; err.textContent = I.t(c.limit ? "sh.limit" : "sh.fail"); return; }
            var url = c.url || w.location.origin + "/#/shared/" + c.token;
            draw(body, a, r, url);
            load(body, a, url);
          });
        } })));
    }
    var mine = r && r.ok ? r.shares.filter(function (s) { return s.attack_id === a.id; }) : [];
    if (mine.length) {
      kids.push(h("h3", { class: "share__sub", text: I.t("sh.open") }), h("ul", { class: "share__list" }, mine.map(function (s) {
        return row(s, false, function () { if (body.isConnected) load(body, a, made); });
      })));
    }
    kids.push(err);
    K.clear(body);
    kids.forEach(function (k) { body.appendChild(k); });
    var f = body.querySelector("input, button:not([disabled])");
    if (f) f.focus();
  }

  /* Every open link, in Settings: a link outlives its attack's place in the
     list, and with it the page that has the panel. Nothing when none is open. */
  function card(ctx) {
    if (ctx.role !== "operator" || !API.tokenPlace()) return null;
    ctx.actions.loadShares();
    var list = ctx.state.shares.list;
    if (!list.length) return null;
    return h("div", { class: "card mt-4" }, [
      h("div", { class: "card__head" }, h("div", { class: "card__title" }, [w.icon("share"), h("span", { text: I.t("sh.card") })])),
      h("div", { class: "card__body" }, h("ul", { class: "share__list is-card" }, list.map(function (s) {
        return row(s, true, function () { ctx.actions.loadShares(true); });
      })))
    ]);
  }

  /* ===================== the guest's page ===================== */
  function token() {
    var m = /^#\/shared\/([A-Za-z0-9_-]{1,128})\/?$/.exec(w.location.hash);
    return m ? m[1] : "";
  }
  function fetchShared(t) {
    /* given up after a while, like the console's own reads: a request that
       hangs would leave the page saying "going on" for good */
    var cut = new AbortController();
    setTimeout(function () { cut.abort(); }, 20000);
    return fetch("/api/v1/shared/attack", { headers: { Authorization: "Bearer " + t }, credentials: "omit", signal: cut.signal }).then(function (res) {
      if (res.status === 401) return { gone: true };
      if (!res.ok) throw new Error("shared attack -> " + res.status);
      return res.json();
    });
  }
  /* the engine's answer in the shape the attack page's own blocks read */
  function mapShared(r) {
    var a = r.attack;
    return {
      id: KEY, scope: a.scope, target: a.target || "", prefix: a.scope === "prefix" ? a.target : null, group: "",
      direction: a.direction, metric: a.metric, rate: a.rate, threshold: a.threshold, rates: a.rates || {}, active: !!a.active,
      started_at: a.started_at, ended_at: a.ended_at, classification: a.classification || { type: "mixed", confidence: 0 },
      sample: API.mapSample(a.sample), method: a.method, dry_run: !!a.dry_run, escalation: [], escalation_step: 0,
      stale: !!r.stale, as_of: a.as_of, expires_at: r.expires_at
    };
  }

  function open(t) {
    var root = document.getElementById("view-overview"), a = null, timer = null;
    var buf = { atk: {} }, state = { expanded: new Set(), atkMetric: null };
    buf.atk[KEY] = { t: [], v: [], pps: [], mbps: [], fps: [] };
    /* the shell without its navigation: there is nowhere to go from here */
    document.querySelectorAll(".topbar__nav, .topbar__status, .topbar__right, #tabbar").forEach(function (el) { el.remove(); });
    var brand = document.getElementById("brand");
    brand.replaceWith(h("div", { class: "brand is-static", attrs: { role: "img", "aria-label": "Kapkan" } }, [w.icon("brandmark"), w.icon("wordmark")]));

    function ctx() {
      return {
        guest: true, status: {}, attacks: { active: [], recent: [] }, groups: [], hosts: [], role: "guest", buf: buf, state: state,
        bans: { active: [], history: [] },
        actions: {
          toggleHost: function (k) { if (state.expanded.has(k)) state.expanded.delete(k); else state.expanded.add(k); draw(); },
          setAtkMetric: function (m) { state.atkMetric = m; draw(); }
        }
      };
    }
    function message(title, sub) {
      document.title = "Kapkan";
      K.mount(root, [h("section", { class: "ov-card at-calm" }, [
        h("h1", { class: "at-calm__title", text: title }), sub ? h("p", { class: "ov-card__sub", text: sub }) : null
      ])]);
    }
    function draw(offline) {
      document.title = (w.Views.sharedTarget(a) || I.label("attackType", a.classification.type)) + " — Kapkan";
      w.Views.sharedAttack(root, ctx(), a, offline);
    }
    function poll() {
      fetchShared(t).then(function (r) {
        if (r.gone) { a = null; message(I.t("sh.p.gone.title"), I.t("sh.p.gone.sub")); return; }
        a = mapShared(r);
        if (a.active && !a.stale) {
          var b = buf.atk[KEY];
          b.t.push(Date.now()); b.v.push(a.rate); b.pps.push(a.rates.pps || 0); b.mbps.push(a.rates.mbps || 0); b.fps.push(a.rates.flows_per_sec || 0);
          if (b.t.length > 720) for (var k in b) b[k].shift();
        }
        draw();
        /* an attack that is over does not change; the link's end is on the page */
        if (a.active && !a.stale) timer = setTimeout(poll, POLL_MS);
      }).catch(function (e) {
        if (w.console) w.console.warn("shared attack failed", e);
        if (a) draw(true); else message(I.t("sh.p.down"));
        timer = setTimeout(poll, POLL_MS);
      });
    }
    /* another address means another page: start over */
    w.addEventListener("hashchange", function () { clearTimeout(timer); w.location.reload(); });
    setInterval(function () {
      document.querySelectorAll("[data-since]").forEach(function (el) { el.textContent = I.duration((Date.now() - parseInt(el.dataset.since, 10)) / 1000); });
    }, 1000);
    poll();
  }

  w.Shared = { panel: panel, card: card, token: token, open: open };
})(window);
