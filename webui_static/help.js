"use strict";
// The information panel and the small tooltips. The text comes from help.json and
// is only ever set with textContent. Wrapped so it shares no names with app.js.
(() => {
  const byId = (id) => document.getElementById(id);
  const dialog = byId("help");
  const tip = byId("tip");
  const meanings = {};  // verdict name -> its sentence, for the tooltips
  let tipOwner = null;

  // "**NAME**: text" -> text nodes, with the starred parts in <strong>
  function rich(tag, text) {
    const el = document.createElement(tag);
    text.split(/\*\*(.+?)\*\*/).forEach((part, i) => {
      if (!part) return;
      const node = document.createElement(i % 2 ? "strong" : "span");
      node.textContent = part;
      el.appendChild(node);
    });
    return el;
  }

  let help = null;  // help.json, rendered again when the open scan changes between local and remote

  // a scan made with a remote model was not explained by the local one
  const worded = (text) => (document.body && document.body.dataset.remote
    ? text.replace("local model", "remote model") : text);

  function render(data) {
    help = data;
    byId("help-title").textContent = data.title;
    const body = byId("help-body");
    body.replaceChildren();
    for (const section of data.sections) {
      body.appendChild(rich("h3", section.heading));
      const list = document.createElement("ul");
      for (const item of section.items) {
        list.appendChild(rich("li", worded(item)));
        const verdict = item.match(/^\*\*([A-Z_]+)\*\*:\s*(.+)$/);
        if (verdict) meanings[verdict[1]] = verdict[2];
      }
      body.appendChild(list);
    }
  }

  function hideTip() {
    if (tipOwner) tipOwner.removeAttribute("aria-describedby");
    tipOwner = null;
    tip.hidden = true;
  }

  function showTip(target) {
    const owner = target && target.closest && target.closest("[data-tip], [data-verdict-tip]");
    if (!owner) return;
    const text = owner.dataset.tip || meanings[owner.dataset.verdictTip];
    if (!text) return;
    hideTip();
    tipOwner = owner;
    owner.setAttribute("aria-describedby", "tip");
    tip.textContent = text;
    tip.hidden = false;
    // under the element, kept inside the window; above it when there is no room below
    const box = owner.getBoundingClientRect();
    const left = Math.min(box.left, window.innerWidth - tip.offsetWidth - 10);
    const below = box.bottom + 8;
    tip.style.left = `${Math.max(10, left)}px`;
    tip.style.top = `${below + tip.offsetHeight > window.innerHeight ? box.top - tip.offsetHeight - 8 : below}px`;
  }

  document.addEventListener("mouseover", (e) => showTip(e.target));
  document.addEventListener("mouseout", hideTip);
  document.addEventListener("click", hideTip);
  // on focus only for keyboard users: a mouse click must not leave a tooltip behind
  document.addEventListener("focusin", (e) => {
    if (e.target.matches && e.target.matches(":focus-visible")) showTip(e.target);
  });
  document.addEventListener("focusout", hideTip);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") hideTip(); });
  window.addEventListener("scroll", hideTip, true);

  // showModal keeps keyboard focus inside the panel. Every way of closing goes
  // through closePanel, so the way out is animated and focus returns to the icon.
  const SLIDE_MS = 270;  // the same as in style.css
  const opener = byId("help-open");
  let closing = null;  // timer while the panel slides out
  let pressedOutside = false;

  function finishClose() {
    clearTimeout(closing);
    closing = null;
    dialog.classList.remove("closing");
    if (dialog.open) dialog.close();
    opener.focus({ preventScroll: true });
  }

  function closePanel() {
    if (closing) return;
    if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return finishClose();
    dialog.classList.add("closing");
    closing = setTimeout(finishClose, SLIDE_MS);
  }

  // a click on the dimmed page: the dialog is its target, left of the panel itself
  const outside = (e) => e.target === dialog && e.clientX < dialog.getBoundingClientRect().left;

  opener.addEventListener("click", () => { hideTip(); if (help) render(help); dialog.showModal(); });
  byId("help-close").addEventListener("click", closePanel);
  // both ends must be outside, so selecting text and letting go there does not close it
  dialog.addEventListener("mousedown", (e) => { pressedOutside = outside(e); });
  dialog.addEventListener("click", (e) => { if (pressedOutside && outside(e)) closePanel(); });
  dialog.addEventListener("keydown", (e) => {
    if (e.key === "Escape") { e.preventDefault(); closePanel(); }
  });
  dialog.addEventListener("cancel", (e) => { e.preventDefault(); closePanel(); });
  // should the browser close it on its own, leave nothing half done behind
  dialog.addEventListener("close", () => { if (closing) finishClose(); });

  fetch("/static/help.json")
    .then((res) => res.json())
    .then(render)
    .catch(() => { byId("help-body").textContent = "The help text could not be loaded (webui_static/help.json)."; });
})();
