/* zs1n · presentación (raíz del sitio, tema «fósforo» = UI del hackbot).
   Tipea el whoami, muestra la hora UTC, reproduce el video (no con prefers-reduced-motion) y atajos:
   Enter / 1 ⇒ /blog/ · 2–4 ⇒ GitHub, LinkedIn, Hack The Box en pestaña nueva. */
(function () {
  "use strict";
  var intro = document.getElementById("intro");
  if (!intro) return;
  var calmo = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;

  function videos(play) {
    var vs = intro.querySelectorAll("video");
    for (var i = 0; i < vs.length; i++) {
      var v = vs[i];
      if (play && !calmo && getComputedStyle(v).display !== "none") {
        if (v.preload === "none") v.preload = "auto";
        var pr = v.play();
        if (pr && pr.catch) pr.catch(function () {});
      } else {
        v.pause();
      }
    }
  }

  (function escribir() {
    var el = intro.querySelector("[data-escribir]");
    if (!el) return;
    var txt = el.getAttribute("data-escribir");
    if (calmo) { el.textContent = txt; return; }
    el.textContent = "";
    var i = 0;
    (function paso() {
      if (i <= txt.length) { el.textContent = txt.slice(0, i++); setTimeout(paso, 120 + Math.random() * 90); }
    })();
  })();

  var reloj = intro.querySelector("[data-reloj]");
  function tic() {
    if (!reloj) return;
    var d = new Date(), dos = function (n) { return (n < 10 ? "0" : "") + n; };
    reloj.textContent = dos(d.getUTCHours()) + ":" + dos(d.getUTCMinutes()) + ":" + dos(d.getUTCSeconds()) + "Z";
  }
  tic();
  setInterval(tic, 1000);

  videos(true);
  document.addEventListener("visibilitychange", function () { videos(!document.hidden); });
  if (window.matchMedia) {
    var mq = window.matchMedia("(min-width: 900px)");
    var cambio = function () { videos(true); };
    if (mq.addEventListener) mq.addEventListener("change", cambio); else if (mq.addListener) mq.addListener(cambio);
  }

  var botones = intro.querySelectorAll(".intro__botones a");
  document.addEventListener("keydown", function (e) {
    if (e.metaKey || e.ctrlKey || e.altKey) return;
    var a = document.activeElement;
    if (e.key === "Enter" && (!a || a === document.body || a.hasAttribute("data-intro-entrar"))) {
      e.preventDefault(); location.href = botones[0].href;
    } else if (/^[1-4]$/.test(e.key)) {
      var b = botones[+e.key - 1];
      if (!b) return;
      e.preventDefault();
      if (b.target === "_blank") window.open(b.href, "_blank", "noopener"); else location.href = b.href;
    }
  });
})();
