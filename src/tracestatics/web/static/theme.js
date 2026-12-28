// Runs before the page is drawn, so that dark mode never starts with a white flash.
// The page is light until the person asks for dark, and the choice is remembered.

const root = document.documentElement;

function applyTheme(theme) {
  root.dataset.theme = theme === "dark" ? "dark" : "light";
  for (const button of document.querySelectorAll("[data-theme-switch][aria-pressed]")) {
    button.setAttribute("aria-pressed", String(theme === "dark"));
  }
}

function savedTheme() {
  try {
    return localStorage.getItem("theme");
  } catch {
    return null; // The browser keeps nothing. The switch still works on this page.
  }
}

applyTheme(savedTheme());
addEventListener("DOMContentLoaded", () => applyTheme(root.dataset.theme));
addEventListener("storage", () => applyTheme(savedTheme())); // Changed in another tab.

document.addEventListener("click", (event) => {
  if (!event.target.closest("[data-theme-switch]")) return;
  const theme = root.dataset.theme === "dark" ? "light" : "dark";
  try {
    localStorage.setItem("theme", theme);
  } catch {
    // See savedTheme.
  }
  if (document.startViewTransition) document.startViewTransition(() => applyTheme(theme));
  else applyTheme(theme);
});
