"use strict";
// Motyw jasny / ciemny. Ładowany w <head> bez defer, żeby motyw był ustawiony przed pierwszym rysowaniem strony.
// Wybór użytkownika zapamiętuje localStorage (tylko w tej przeglądarce); bez wyboru – ustawienie systemu.
(() => {
  const KEY = "corporatechat-theme";
  const root = document.documentElement;
  const system = window.matchMedia("(prefers-color-scheme: dark)");

  function saved() {
    try {
      const value = localStorage.getItem(KEY);
      return value === "dark" || value === "light" ? value : null;
    } catch (_) { return null; }  // np. zablokowany dostęp do pamięci strony
  }

  function apply(theme) {
    root.dataset.theme = theme;
    for (const button of document.querySelectorAll("[data-theme-toggle]")) {
      const dark = theme === "dark";
      const label = button.querySelector("[data-theme-label]") || button;  // napis dla czytników ekranu
      label.textContent = dark ? "Tryb jasny" : "Tryb ciemny";
      button.setAttribute("aria-pressed", String(dark));
      button.title = dark ? "Przełącz na tryb jasny" : "Przełącz na tryb ciemny";
    }
  }

  apply(saved() || (system.matches ? "dark" : "light"));
  system.addEventListener("change", e => { if (!saved()) apply(e.matches ? "dark" : "light"); });

  document.addEventListener("DOMContentLoaded", () => {
    apply(root.dataset.theme);
    for (const button of document.querySelectorAll("[data-theme-toggle]")) {
      button.addEventListener("click", () => {
        const next = root.dataset.theme === "dark" ? "light" : "dark";
        try { localStorage.setItem(KEY, next); } catch (_) { /* wybór działa do zamknięcia strony */ }
        apply(next);
      });
    }
  });
})();
