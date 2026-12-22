/* views.js — what every screen shares: the view head (a section's title and
   tabs), the two page-level alarms and the old tables' header cells. The
   screens themselves are in their own files; each renders into a view root
   app.js reconciles every 3s poll, and UI state (filters, sort, expanded)
   lives in app.js and reaches them through ctx so it survives re-renders. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h;

  /* ===== shared building blocks ===== */
  /* A view in a section with tabs (the edge zones, Settings) is headed by
     the section's name with the tabs on the right; app.js supplies both
     through Views.section(), and null leaves the view's own title. */
  function viewHead(title, sub, actions) {
    var sec = w.Views.section ? w.Views.section() : null;
    var right = [].concat(actions || [], sec ? [sec.tabs] : []);
    return h("div", { class: "view-head" }, [
      h("div", {}, [h("h1", { class: "view-head__title", attrs: { tabindex: "-1" }, text: sec ? sec.title : title }), sub ? h("div", { class: "view-head__sub", text: sub }) : null]),
      right.length ? h("div", { class: "view-head__actions" }, right) : null
    ]);
  }

  /* ---------- DRY-RUN BANNERS ----------
     Returns null when there is nothing to say, so callers render it
     UNCONDITIONALLY. That matters: the loudest case here fires precisely when
     the global dry_run is FALSE, and the old `ctx.dryRun ? dryRunBanner() : null`
     guard would have skipped exactly the warning that needed shouting.

     The divergence being guarded is real and silent. dataplane dry_run lives in a
     kernel map, and an ADOPTED pin set carries the previous process's flag — so an
     operator can set dry_run: false, restart, watch every badge in this console
     flip to LIVE, and still have a datapath rewriting every drop into a pass.
     Nothing else on the page would contradict it. Hence a separate, louder banner
     rather than a nuance inside the existing one.

     Direction matters too, and the two directions are not symmetrical:

       dataplane simulating while the rest is live  -> DANGEROUS. The operator
         believes packets are being dropped and they are not. Loud, and shown to
         every role: a viewer looking at a drop that is not dropping should not be
         the last to know.

       dataplane enforcing while the rest simulates -> SURPRISING. Real packets
         are being dropped by a box the operator put in dry-run. Also loud, but
         only renderable for an admin, because "a data plane exists" is only
         knowable from the admin-only block — telling a viewer their data plane is
         enforcing when there may not be one at all would be a fabrication. */
  function dryRunBanner(ctx) {
    var globalDry = !!ctx.dryRun;
    var dpDry = !!ctx.status.dataplane_dry_run;
    var dpBlock = ctx.status.dataplane;                       /* admin-only */
    /* dpDry implies a data plane exists; the block is the only other evidence. */
    var dpKnownEnabled = dpDry || !!(dpBlock && dpBlock.enabled);

    if (dpDry && !globalDry) return banner(true, "dryrun.dp.simulating");
    if (globalDry && dpDry) return banner(false, "dryrun.banner", "dryrun.dp.also");
    if (globalDry && dpKnownEnabled) return banner(true, "dryrun.dp.enforcing");
    if (globalDry) return banner(false, "dryrun.banner");
    return null;

    /* loud adds the pulsing treatment and role="alert" so a screen reader
       announces it; both variants are class-only, never an inline style
       attribute, because the dashboard runs under style-src 'self'. */
    function banner(loud, key, extraKey) {
      var kids = [w.icon("shield-alert"), h("span", { class: "banner__txt", text: I.t(key) })];
      if (extraKey) kids.push(h("span", { class: "banner__more", text: I.t(extraKey) }));
      return h("div", {
        class: "banner " + (loud ? "banner--dry-loud" : "banner--dry"),
        attrs: loud ? { role: "alert" } : null
      }, kids);
    }
  }

  /* ---------- FILTER-BYPASS BANNER ----------
     The one signal on this dashboard that means the operator's rules did not
     run. The data plane walks a bounded number of IPv6 extension headers; a
     packet carrying more hits the cap and is FORWARDED without any rule being
     evaluated — allow-list, drop rule and rate limit alike. The verdict is PASS
     by charter (a parse budget must never become a default-deny), so being SEEN
     is the entire mitigation.

     Why a page-level banner and not just a counter in the data-plane card:
     nothing legitimate chains eight extension headers, so any non-zero value is
     worth a human's attention — but as one row among twenty-one parser
     statistics it reads as noise, and it stays SMALL in a real attack. A few
     thousand packets that skipped the filter will never win an attention
     contest against a drop counter in the millions, so it is not made to
     compete: it gets its own alert-role banner at the top of the page.

     Returns null when there is nothing to say, so callers render it
     unconditionally — the same contract as dryRunBanner.

     ADMIN-ONLY by construction, not by an explicit role check: the verdict
     counters ride in `status.dataplane`, which the API omits for a scoped
     token. A viewer therefore sees nothing here rather than a claim this
     console cannot substantiate. */
  function filterBypassBanner(ctx) {
    var dp = ctx.status.dataplane;
    if (!dp || !dp.enabled || !dp.verdicts) return null;
    var c = dp.verdicts["pass_exthdr_cap"];
    var pkts = (c && c.packets) || 0;
    if (!pkts) return null;
    return h("div", { class: "banner banner--dry-loud", attrs: { role: "alert" } }, [
      w.icon("shield-alert"),
      h("span", { class: "banner__txt", text: I.t("dp.bypass.banner", { n: I.abbr(pkts) }) }),
      h("span", { class: "banner__more", text: I.t("dp.bypass.act") })
    ]);
  }

  function th(key) { return h("th", { text: I.t(key) }); }
  function thNum(key) { return h("th", { class: "num", text: I.t(key) }); }

  w.Views = {
    viewHead: viewHead, th: th, thNum: thNum, dryRunBanner: dryRunBanner,
    filterBypassBanner: filterBypassBanner
  };
})(window);
