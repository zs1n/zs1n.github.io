/* zs1n · presentación (raíz del sitio, tema «fósforo» = UI del hackbot).
   Tipea el whoami, muestra la hora UTC, reproduce el video (no con prefers-reduced-motion) y atajos:
   Enter / 1 ⇒ /blog/ · 2–4 ⇒ GitHub, LinkedIn, Hack The Box en pestaña nueva.
   Idioma ES / EN: textos de la presentación (data-i18n*), recuerda la elección; la 1.ª vez, el idioma del navegador. */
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


  // ── idioma (sólo los textos de la presentación; los writeups siguen en español)
  var TXT = {
    es: {
      lang_grupo: "Idioma", estado: "enlace estable", kicker: "presentación", term_ok: "comando ejecutado",
      titulo: "Construyo, rompo y documento lo que aprendo en <span>ciberseguridad_</span>",
      bajada: "Seguridad ofensiva, AppSec e investigación en seguridad de IA. Writeups de Hack The Box, laboratorios, CTF y notas de bug bounty, escritas como notas de campo.",
      destinos_nav: "Destinos", boot1: "montando notas de campo", boot2: "etiquetas indexadas", boot3: "sin escáneres sin permiso",
      boot3b: "poc o nada", boot4: "esperando operador", pie_blog: "entrar al blog", pie_destinos: "destinos",
      video: "Animación «Grew Up Unfortunately» de DeeKay: una figura con maletín espera en un cruce peatonal japonés"
    },
    en: {
      lang_grupo: "Language", estado: "link stable", kicker: "introduction", term_ok: "command executed",
      titulo: "Building, breaking, and documenting what I learn in <span>cybersecurity_</span>",
      bajada: "Offensive security, AppSec and AI security research. Hack The Box writeups, labs, CTFs and bug bounty notes, written as field notes.",
      destinos_nav: "Destinations", boot1: "mounting field notes", boot2: "tags indexed", boot3: "no scanners without permission",
      boot3b: "poc or nothing", boot4: "awaiting operator", pie_blog: "enter the blog", pie_destinos: "destinations",
      video: "\u201cGrew Up Unfortunately\u201d animation by DeeKay: a figure with a briefcase waits at a Japanese crosswalk"
    }
  };
  function idioma(l) {
    var t = TXT[l] || TXT.es;
    document.documentElement.lang = l;
    var i, els = document.querySelectorAll("[data-i18n]");
    for (i = 0; i < els.length; i++) { var k = els[i].getAttribute("data-i18n"); if (t[k] != null) els[i].textContent = t[k]; }
    els = document.querySelectorAll("[data-i18n-html]");          // textos propios y fijos (no hay entrada del usuario)
    for (i = 0; i < els.length; i++) { var h = els[i].getAttribute("data-i18n-html"); if (t[h] != null) els[i].innerHTML = t[h]; }
    els = document.querySelectorAll("[data-i18n-attr]");
    for (i = 0; i < els.length; i++) {
      var par = els[i].getAttribute("data-i18n-attr").split(":");
      if (t[par[1]] != null) els[i].setAttribute(par[0], t[par[1]]);
    }
    var bs = document.querySelectorAll(".idioma [data-lang]");
    for (i = 0; i < bs.length; i++) bs[i].setAttribute("aria-pressed", bs[i].getAttribute("data-lang") === l ? "true" : "false");
  }
  var guardado = null;
  try { guardado = localStorage.getItem("zs1n-lang"); } catch (e) {}
  var nav = ((navigator.languages && navigator.languages[0]) || navigator.language || "es").toLowerCase();
  idioma(guardado && TXT[guardado] ? guardado : (nav.indexOf("es") === 0 ? "es" : "en"));
  intro.addEventListener("click", function (e) {
    var b = e.target.closest && e.target.closest(".idioma [data-lang]");
    if (!b) return;
    var l = b.getAttribute("data-lang");
    try { localStorage.setItem("zs1n-lang", l); } catch (err) {}
    idioma(l);
  });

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
