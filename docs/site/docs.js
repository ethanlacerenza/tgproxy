/* SPDX-License-Identifier: AGPL-3.0-or-later
   Copyright (C) 2026 eth3rn5l */
"use strict";
/* Language selector: remembers the choice and keeps the current section when
   switching, since sections share the same id in both languages. */
(function () {
  function save(l) { try { localStorage.setItem("tgp_docs_lang", l); } catch (e) {} }
  function saved() { try { return localStorage.getItem("tgp_docs_lang"); } catch (e) { return null; } }
  var lang = document.documentElement.getAttribute("lang");
  var chooser = document.querySelector("[data-chooser]");
  if (chooser) {
    var pick = saved() || ((navigator.languages || [navigator.language || "it"])[0].toLowerCase().indexOf("it") === 0 ? "it" : "en");
    if (location.search.indexOf("choose") < 0) location.replace(pick + "/" + location.hash);
    return;
  }
  if (lang) save(lang);
  document.querySelectorAll("[data-lang-link]").forEach(function (a) {
    a.addEventListener("click", function () {
      save(a.getAttribute("data-lang-link"));
      a.href = a.href.split("#")[0] + location.hash;
    });
  });
})();
