// Every page works without this script: filters, sorting and the inspector are plain links.
// The script makes them quicker by replacing only the parts of the page that changed, and
// adds the search window and the keyboard shortcuts.

const find = (selector, inside = document) => inside.querySelector(selector);
const findAll = (selector, inside = document) => [...inside.querySelectorAll(selector)];

// --- Changing parts of the page ------------------------------------------------------------

let latest = 0;

async function visit(address, { history: remember = "push", quiet = false } = {}) {
  const turn = ++latest;
  try {
    const answer = await fetch(address, { cache: "no-store" });
    const text = await answer.text();
    if (turn !== latest) return; // Something newer was asked for in the meantime.
    if (!answer.ok) throw new Error(answer.statusText);
    if (remember === "push") history.pushState(null, "", address);
    if (remember === "replace") history.replaceState(null, "", address);
    swap(new DOMParser().parseFromString(text, "text/html"));
  } catch {
    // Let the browser show what is wrong. While refreshing, keep asking instead.
    if (!quiet && turn === latest) location.href = address;
  }
}

function swap(page) {
  const scrolled = findAll("[data-keep-scroll]").map((box) => [box.id, box.dataset.keepScroll, box.scrollTop]);
  const focused = document.activeElement?.id;
  for (const old of findAll("[data-region]")) {
    const current = page.getElementById(old.id);
    if (current && current.outerHTML !== old.outerHTML) old.replaceWith(document.adoptNode(current));
  }
  for (const [id, subject, top] of scrolled) {
    const box = document.getElementById(id);
    if (box?.dataset.keepScroll === subject) box.scrollTop = top;
  }
  if (focused && document.activeElement === document.body) document.getElementById(focused)?.focus({ preventScroll: true });
  const filter = find(".filter input");
  if (filter && filter !== document.activeElement) filter.value = new URL(location).searchParams.get("q") ?? "";
  hideTip();
  if (location.hash.length > 1) showPlace(location.hash);
}

function showPlace(hash) {
  const place = document.getElementById(decodeURIComponent(hash.slice(1)));
  place?.scrollIntoView({ block: "start" });
}

const isSamePage = (address) =>
  address.origin === location.origin && address.pathname === location.pathname && find("[data-region]");

document.addEventListener("click", (event) => {
  if (event.defaultPrevented || event.button || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey) return;
  const link = event.target.closest("a[href]");
  if (link) {
    const address = new URL(link.getAttribute("href"), location); // Works in drawings too.
    if (link.hasAttribute("target") || !isSamePage(address)) return;
    if (address.search === location.search && address.hash) return; // Only a jump within the page.
    event.preventDefault();
    visit(address.href);
    return;
  }
  // Anywhere on a row, not only on its name.
  if (!event.target.closest("button") && !String(getSelection())) {
    event.target.closest("[data-item]")?.querySelector(".row-link").click();
  }
});

addEventListener("popstate", () => {
  if (find("[data-region]")) visit(location.href, { history: "no" });
});

// --- While files are being analyzed --------------------------------------------------------

const isPending = () => find("[data-region][data-pending]");

async function refresh() {
  // After a problem with a form, the page's own address is that of the form.
  const page = find("[data-live]").dataset.live;
  await visit(location.pathname === page ? location.href : page, { history: "no", quiet: true });
  if (isPending()) setTimeout(refresh, 1200);
}
if (isPending()) setTimeout(refresh, 800);

// --- Filter --------------------------------------------------------------------------------

const filter = find(".filter input");
let typing;

function applyFilter() {
  clearTimeout(typing);
  const address = new URL(filter.form.action);
  const state = new URL(location).searchParams;
  for (const name of ["sort", "open"]) if (state.has(name)) address.searchParams.set(name, state.get(name));
  if (filter.value.trim()) address.searchParams.set("q", filter.value);
  visit(address.href, { history: "replace" });
}

filter?.addEventListener("input", () => {
  clearTimeout(typing);
  typing = setTimeout(applyFilter, 120);
});
filter?.form.addEventListener("submit", (event) => {
  event.preventDefault();
  applyFilter();
});

// --- Search window -------------------------------------------------------------------------

const palette = find("#palette");
const paletteInput = find("input", palette);
const options = findAll("[role=option]", palette);
options.forEach((option, index) => (option.id = `option-${index}`));

const shownOptions = () => options.filter((option) => !option.hidden);

function choose(option) {
  for (const other of options) other.setAttribute("aria-selected", String(other === option));
  paletteInput.setAttribute("aria-activedescendant", option?.id ?? "");
  option?.scrollIntoView({ block: "nearest" });
}

function search() {
  const words = paletteInput.value.toLowerCase().split(/\s+/);
  for (const option of options) {
    const text = option.textContent.toLowerCase();
    option.hidden = !words.every((word) => text.includes(word));
  }
  for (const group of findAll("[role=group]", palette)) {
    group.hidden = !findAll("[role=option]", group).some((option) => !option.hidden);
  }
  find(".nothing", palette).hidden = shownOptions().length > 0;
  choose(shownOptions()[0]);
}

paletteInput.addEventListener("input", search);
palette.addEventListener("beforetoggle", (event) => {
  if (event.newState !== "open") return;
  paletteInput.value = "";
  search();
});
palette.addEventListener("keydown", (event) => {
  const shown = shownOptions();
  const index = shown.findIndex((option) => option.getAttribute("aria-selected") === "true");
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  if (step && shown.length) choose(shown[(index + step + shown.length) % shown.length]);
  else if (event.key === "Enter") shown[index]?.click();
  else return;
  event.preventDefault();
});
palette.addEventListener("pointermove", (event) => {
  const option = event.target.closest("[role=option]");
  if (option && option.getAttribute("aria-selected") !== "true") choose(option);
});
palette.addEventListener("click", (event) => {
  // A button that opens another window closes this one by itself.
  if (event.target.closest("[role=option]:not([popovertarget])")) palette.hidePopover();
});

// --- Keyboard ------------------------------------------------------------------------------

const isMac = navigator.platform.startsWith("Mac");
for (const key of findAll("[data-command-key]")) key.textContent = isMac ? "⌘K" : "Ctrl K";

const selectedRow = () => find("[data-item].selected");

function move(step) {
  const rows = findAll("[data-item]");
  const index = rows.indexOf(selectedRow());
  const next = rows[index < 0 ? 0 : index + step];
  if (!next) return;
  // Shown at once, so that holding the key down feels immediate.
  selectedRow()?.classList.remove("ink", "selected");
  next.classList.add("ink", "selected");
  next.scrollIntoView({ block: "nearest" });
  visit(find(".row-link", next).href, { history: "replace" });
}

document.addEventListener("keydown", (event) => {
  if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") {
    event.preventDefault();
    palette.togglePopover();
    return;
  }
  if (event.metaKey || event.ctrlKey || event.altKey || find("[popover]:popover-open")) return;
  if (event.target.closest("input, textarea, select")) {
    if (event.key === "Escape") event.target.blur();
    return;
  }
  const onControl = event.target.closest("a, button");
  const actions = {
    "/": filter && (() => filter.select()),
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: event.target.closest("#files") && (() => move(1)),
    ArrowUp: event.target.closest("#files") && (() => move(-1)),
    Enter: !onControl && selectedRow() && (() => (location.href = find(".row-link", selectedRow()).dataset.page)),
    c: selectedRow() && (() => copy(find(".row-link", selectedRow()).dataset.hash, `SHA-256 of ${selectedRow().dataset.item} copied`)),
    d: () => find(".top [data-theme-switch]").click(),
    Escape: find("[data-close]") && (() => find("[data-close]").click()),
  };
  const action = actions[event.key.length === 1 ? event.key.toLowerCase() : event.key];
  if (!action) return;
  event.preventDefault();
  action();
});

// --- Copying and small messages ------------------------------------------------------------

const toast = find("#toast");
let toastTimer;

function say(message) {
  toast.textContent = message;
  toast.classList.add("shown");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toast.classList.remove("shown"), 2200);
}

async function copy(text, message) {
  try {
    await navigator.clipboard.writeText(text);
    say(message);
  } catch {
    say("The browser did not allow copying.");
  }
}

document.addEventListener("click", (event) => {
  const button = event.target.closest("[data-copy]");
  if (button) copy(button.dataset.copy, button.dataset.copied);
});

const tip = find("#tip");

function hideTip() {
  tip.hidden = true;
}

function showTip(event) {
  const mark = event.target.closest?.("[data-tip]");
  if (!mark) return hideTip();
  const title = document.createElement("strong");
  title.textContent = mark.dataset.tip; // Names come from files, so they are only ever text.
  tip.replaceChildren(title, mark.dataset.tipMore);
  tip.hidden = false;
  const box = mark.getBoundingClientRect();
  const left = Math.min(Math.max(8, box.left + box.width / 2 - tip.offsetWidth / 2), innerWidth - tip.offsetWidth - 8);
  const above = box.top - tip.offsetHeight - 8;
  tip.style.left = `${left}px`;
  tip.style.top = `${above < 8 ? box.bottom + 8 : above}px`;
}
document.addEventListener("pointerover", showTip);
document.addEventListener("focusin", showTip);
document.addEventListener("scroll", hideTip, true);

// --- Forms ---------------------------------------------------------------------------------

const upload = find("form[data-upload]");

upload?.addEventListener("submit", () => {
  const files = [...upload.elements.files.files];
  upload.elements.modified.value = files.map((file) => file.lastModified).join(",");
});

// Without this, a file dropped beside the field would be opened by the browser itself.
addEventListener("dragover", (event) => event.preventDefault());
addEventListener("dragenter", (event) => {
  if (upload && event.dataTransfer?.types.includes("Files")) find("#add-files").showPopover();
});
addEventListener("drop", (event) => {
  event.preventDefault();
  if (upload && event.dataTransfer?.files.length) upload.elements.files.files = event.dataTransfer.files;
});

document.addEventListener("submit", (event) => {
  const button = find("button[data-busy]", event.target);
  if (!button) return;
  // After the browser has read the form, so that nothing is left out of it.
  setTimeout(() => {
    button.dataset.label = button.textContent;
    button.textContent = button.dataset.busy + "…";
    button.disabled = true;
  });
});

// Coming back with the Back button shows the old page again, so free its buttons.
addEventListener("pageshow", () => {
  for (const button of findAll("button[data-label]")) {
    button.textContent = button.dataset.label;
    button.disabled = false;
  }
});

find("[popover][data-show]")?.showPopover();
if (selectedRow() && new URL(location).searchParams.get("open")) selectedRow().scrollIntoView({ block: "nearest" });
