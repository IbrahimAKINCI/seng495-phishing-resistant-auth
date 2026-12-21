// Dark theme by default, with a button at the top right to switch to light (and back).
// The choice is kept in this browser (localStorage). This file is loaded in <head>, before the
// page is drawn, so the page does not flash white. It has no inline code (CSP, Issue #35).
(() => {
  const KEY = "theme";
  const stored = () => { try { return localStorage.getItem(KEY); } catch { return null; } };
  const apply = (theme) => document.documentElement.setAttribute("data-theme", theme);
  apply(stored() === "light" ? "light" : "dark");

  document.addEventListener("DOMContentLoaded", () => {
    const button = document.createElement("button");
    button.id = "theme-toggle";
    button.type = "button";
    button.className = "secondary small";
    const show = () => {
      const light = document.documentElement.getAttribute("data-theme") === "light";
      button.textContent = light ? "Dark" : "Light";
      button.setAttribute("aria-label", light ? "Switch to dark theme" : "Switch to light theme");
    };
    button.addEventListener("click", () => {
      const next = document.documentElement.getAttribute("data-theme") === "light" ? "dark" : "light";
      apply(next);
      try { localStorage.setItem(KEY, next); } catch { /* storage blocked: the choice lasts for this page only */ }
      show();
    });
    show();
    document.body.appendChild(button);
  });
})();
