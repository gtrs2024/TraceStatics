// Two small extras. Without them the page is complete: every layer is open, and commands
// can be selected by hand.

const calm = matchMedia("(prefers-reduced-motion: reduce)").matches;

// The example opens layer by layer, once, in the order in which TraceStatics unpacks it.
const layers = [...document.querySelectorAll(".exhibit details")];
if (layers.length && !calm) {
  for (const layer of layers) layer.open = false;
  let touched = false;
  document.querySelector(".exhibit").addEventListener("click", () => (touched = true), { once: true });
  layers.forEach((layer, depth) => {
    setTimeout(() => {
      if (!touched) layer.open = true;
    }, 350 + depth * 550);
  });
}

for (const block of document.querySelectorAll(".command")) {
  const button = document.createElement("button");
  button.type = "button";
  button.textContent = "Copy";
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(block.querySelector("code").textContent);
      button.textContent = "Copied";
    } catch {
      getSelection().selectAllChildren(block.querySelector("code"));
      button.textContent = "Selected";
    }
    setTimeout(() => (button.textContent = "Copy"), 1600);
  });
  block.append(button);
}
