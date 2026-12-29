/* signin.js — the console's sign-in: one field for the API token and whether to
   keep it on this device. api.js opens it on a 401 and says whether a token
   works (`tryToken`), so a mistyped one is corrected here and never stored. It
   covers the page: nothing behind it can be read or used without a token. */
(function (w) {
  "use strict";
  var K = w.K, I = w.I18N, h = K.h;
  var ERR = { bad: "si.err.bad", role: "si.err.role", down: "si.err.down" };

  function ask(tryToken) {
    return new Promise(function (resolve) {
      var app = document.getElementById("app"), back = document.activeElement, busy = false;
      var input = h("input", { class: "input mono", id: "si-token", type: "password", autocomplete: "current-password", spellcheck: "false",
        attrs: { "aria-describedby": "si-err", autocapitalize: "off", required: "" } });
      var remember = h("input", { type: "checkbox", id: "si-remember", attrs: { "aria-describedby": "si-remember-sub" } });
      var err = h("p", { class: "signin__err", id: "si-err", attrs: { role: "alert" } });
      var go = h("button", { class: "btn btn--primary", attrs: { type: "submit" }, text: I.t("si.go") });
      var form = h("form", { class: "signin__card", attrs: { novalidate: "" } }, [
        h("h1", { class: "signin__title", id: "si-title", text: I.t("si.title") }),
        h("label", { class: "signin__field", attrs: { for: "si-token" } }, [h("span", { text: I.t("si.token") }), input]),
        err,
        h("div", { class: "signin__keep" }, [
          remember,
          h("div", {}, [
            h("label", { attrs: { for: "si-remember" }, text: I.t("si.remember") }),
            h("p", { class: "signin__sub", id: "si-remember-sub", text: I.t("si.remember.sub") })
          ])
        ]),
        go
      ]);
      form.addEventListener("submit", function (e) {
        e.preventDefault();
        var t = input.value.trim();
        if (busy) return;
        if (!t) { input.focus(); return; }
        busy = true; go.disabled = true; err.textContent = "";
        tryToken(t).then(function (r) {
          busy = false; go.disabled = false;
          if (r !== "ok") {
            err.textContent = I.t(ERR[r]);
            input.setAttribute("aria-invalid", "true");
            input.focus(); input.select();
            return;
          }
          app.inert = false;
          page.remove();
          if (back && back !== document.body && back.isConnected) back.focus();
          resolve({ token: t, remember: remember.checked });
        });
      });
      var page = h("div", { class: "signin", attrs: { role: "dialog", "aria-modal": "true", "aria-labelledby": "si-title" } }, form);
      K.closeConfirm();
      app.inert = true;
      document.body.appendChild(page);
      input.focus();
    });
  }

  w.SignIn = { ask: ask };
})(window);
