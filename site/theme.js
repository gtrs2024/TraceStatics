// Runs before the page is drawn, so that dark mode never starts with a white flash.
// The page follows the computer's setting until the visitor chooses.

const root = document.documentElement;
const preference = matchMedia("(prefers-color-scheme: dark)");

function saved() {
  try {
    return localStorage.getItem("theme");
  } catch {
    return null; // The browser keeps nothing. The switch still works on this page.
  }
}

function apply(theme) {
  root.dataset.theme = theme;
  document.querySelector("[data-theme-switch]")?.setAttribute("aria-pressed", String(theme === "dark"));
}

const wanted = () => saved() ?? (preference.matches ? "dark" : "light");

apply(wanted());
addEventListener("DOMContentLoaded", () => apply(root.dataset.theme));
preference.addEventListener("change", () => apply(wanted()));

document.addEventListener("click", (event) => {
  if (!event.target.closest("[data-theme-switch]")) return;
  const theme = root.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("theme", theme);
  } catch {
    // See saved.
  }
  apply(theme);
});
