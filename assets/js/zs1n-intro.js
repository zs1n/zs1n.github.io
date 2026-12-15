/* zs1n · presentación inicial (tema «fósforo», UI del hackbot).
   - Se muestra si <html> trae `intro-on` (lo decide head/custom.html antes de pintar: portada, una vez por sesión, o ?intro).
   - «Blog» / Enter / Esc la cierran y dejan el blog en la MISMA URL (https://zs1n.github.io/). 1–4 activan los botones.
   - «Presentación» en el menú la vuelve a abrir sin recargar (en la portada) o lleva a /?intro (en otra página).
   - prefers-reduced-motion: sin tipeo ni animaciones, el video queda en su póster. */
(function () {
  "use strict";
  var raiz = document.documentElement;
  var intro = document.getElementById("intro");
  var calmo = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  var reloj = null;

  function enLaPortada() {
    return location.pathname.replace(/index\.html$/, "") === "/";
  }

  function videos(play) {
    if (!intro) return;
    var vs = intro.querySelectorAll("video");
    for (var i = 0; i < vs.length; i++) {
      var v = vs[i];
      var visible = v.offsetParent !== null || getComputedStyle(v).position === "fixed";
      if (play && !calmo && visible && getComputedStyle(v).display !== "none") {
        if (v.preload === "none") v.preload = "auto";
        var pr = v.play();
        if (pr && pr.catch) pr.catch(function () {});
      } else {
        v.pause();
      }
    }
  }

  function escribir() {
    var el = intro && intro.querySelector("[data-escribir]");
    if (!el) return;
    var txt = el.getAttribute("data-escribir");
    if (calmo) { el.textContent = txt; return; }
    el.textContent = "";
    var i = 0;
    (function paso() {
      if (i <= txt.length) { el.textContent = txt.slice(0, i++); setTimeout(paso, 120 + Math.random() * 90); }
    })();
  }

  function tic() {
    var el = intro && intro.querySelector("[data-reloj]");
    if (!el) return;
    var d = new Date();
    var dos = function (n) { return (n < 10 ? "0" : "") + n; };
    el.textContent = dos(d.getUTCHours()) + ":" + dos(d.getUTCMinutes()) + ":" + dos(d.getUTCSeconds()) + "Z";
  }

  function focoInicial() {
    var b = intro.querySelector("[data-intro-entrar]");
    if (b) b.focus({ preventScroll: true });
  }

  function abrir() {
    if (!intro) return;
    if (intro.parentNode !== document.body) document.body.insertBefore(intro, document.body.firstChild);
    raiz.classList.add("intro-on", "intro-abierta");
    raiz.classList.remove("intro-saliendo");
    intro.hidden = false;
    escribir();
    tic();
    clearInterval(reloj);
    reloj = setInterval(tic, 1000);
    videos(true);
    setTimeout(focoInicial, 60);
  }

  function cerrar() {
    if (!intro || intro.hidden) return;
    try { sessionStorage.setItem("zs1n-intro", "vista"); } catch (e) {}
    raiz.classList.add("intro-saliendo");
    var fin = function () {
      raiz.classList.remove("intro-on", "intro-abierta", "intro-saliendo");
      intro.hidden = true;
      videos(false);
      clearInterval(reloj);
      if (/[?&]intro\b/.test(location.search) && history.replaceState) history.replaceState(null, "", location.pathname);
      var destino = document.getElementById("main") || document.querySelector(".initial-content");
      if (destino) { destino.setAttribute("tabindex", "-1"); destino.focus({ preventScroll: true }); }
    };
    if (calmo) fin(); else setTimeout(fin, 520);
  }

  function boton(n) {
    var bs = intro.querySelectorAll(".intro__botones a");
    var b = bs[n - 1];
    if (!b) return;
    if (b.hasAttribute("data-intro-entrar")) cerrar();
    else window.open(b.href, "_blank", "noopener");
  }

  // el foco no sale de la presentación mientras está abierta (es un diálogo)
  function atrapar(e) {
    var foc = intro.querySelectorAll("a[href], button, [tabindex]:not([tabindex='-1'])");
    if (!foc.length) return;
    var pri = foc[0], ult = foc[foc.length - 1];
    if (e.shiftKey && document.activeElement === pri) { e.preventDefault(); ult.focus(); }
    else if (!e.shiftKey && document.activeElement === ult) { e.preventDefault(); pri.focus(); }
  }

  document.addEventListener("keydown", function (e) {
    if (!intro || intro.hidden) return;
    if (e.key === "Escape") { e.preventDefault(); cerrar(); }
    else if (e.key === "Enter" && (!document.activeElement || !document.activeElement.closest(".intro__botones a:not([data-intro-entrar])"))) { e.preventDefault(); cerrar(); }
    else if (/^[1-4]$/.test(e.key) && !e.metaKey && !e.ctrlKey && !e.altKey) { e.preventDefault(); boton(+e.key); }
    else if (e.key === "Tab") atrapar(e);
  });

  document.addEventListener("click", function (e) {
    var entrar = e.target.closest && e.target.closest("[data-intro-entrar]");
    if (entrar && intro && !intro.hidden) { e.preventDefault(); cerrar(); return; }
    var reabrir = e.target.closest && e.target.closest("[data-intro-abrir]");
    if (reabrir && intro && enLaPortada()) { e.preventDefault(); window.scrollTo(0, 0); abrir(); }
  });

  document.addEventListener("visibilitychange", function () {
    if (intro && !intro.hidden) videos(!document.hidden);
  });

  if (raiz.classList.contains("intro-on")) {
    if (intro) abrir(); else raiz.classList.remove("intro-on");
  }
})();
