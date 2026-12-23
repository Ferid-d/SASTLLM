"use strict";
// Filters the findings the server already rendered: by category, verdict and file name.
// The category is kept in the address (#category=sql-injection), so Back, a reload and
// a shared link keep it.
const verdict = document.getElementById("verdict");
const search = document.getElementById("search");
const chips = [...document.querySelectorAll("button.tag")];

// The chip the address names, or the "All" chip (always the first one).
function selectedChip() {
  const m = location.hash.match(/^#category=([a-z0-9-]+)$/);
  return (m && chips.find((chip) => chip.dataset.category === m[1])) || chips[0];
}

function selectCategory(category) {
  if (category !== selectedChip().dataset.category) {
    history.pushState(null, "", location.pathname + location.search + (category ? `#category=${category}` : ""));
  }
  apply();
}

function apply() {
  const selected = selectedChip();
  const category = selected.dataset.category;
  for (const chip of chips) chip.setAttribute("aria-pressed", String(chip === selected));
  const wanted = verdict.value;
  const text = search.value.trim().toLowerCase();
  const filtering = Boolean(wanted || text);
  let total = 0;
  let totalLower = 0;
  for (const section of document.querySelectorAll(".category")) {
    let visible = 0;
    for (const finding of section.querySelectorAll(".finding")) {
      const show = (!wanted || finding.dataset.verdict === wanted) && finding.dataset.file.includes(text);
      finding.hidden = !show;
      if (show) visible += 1;
    }
    const lower = section.querySelector(".lower");
    if (lower) {
      const matches = lower.querySelectorAll(".finding:not([hidden])").length;
      lower.hidden = matches === 0;
      lower.open = filtering && matches > 0;  // a match must not stay folded away
    }
    // the header counts the cards of this section as they are now, not the totals
    const below = lower ? lower.querySelectorAll(".finding:not([hidden])").length : 0;
    section.querySelector(".count").textContent = visible - below;
    const more = section.querySelector(".more");
    if (more) {
      more.textContent = `(+${below} lower priority)`;
      more.hidden = below === 0;
    }
    const inCategory = !category || section.id === `cat-${category}`;
    section.hidden = !inCategory || (filtering && visible === 0);
    if (inCategory) {
      total += visible;
      totalLower += below;
    }
  }
  const parts = [category ? selected.dataset.name : "all categories"];
  if (wanted) parts.push(wanted);
  if (text) parts.push(`file name "${text}"`);
  const lowerText = totalLower ? ` + ${totalLower} lower priority` : "";
  document.getElementById("showing-text").textContent =
    `Showing: ${parts.join(", ")} (${total - totalLower}${lowerText}).`;
  document.getElementById("showing").hidden = !category && !filtering;
  document.getElementById("shown").textContent = filtering ? `${total} finding(s) match` : "";
}

for (const more of document.querySelectorAll(".more")) {
  // open the folded area and go there, without replacing the category in the address
  more.addEventListener("click", (event) => {
    event.preventDefault();
    const lower = more.closest(".category").querySelector(".lower");
    lower.open = true;
    lower.scrollIntoView();
  });
}
for (const chip of chips) {
  chip.addEventListener("click", () => {
    // a second click on the selected chip shows everything again
    const category = chip === selectedChip() ? "" : chip.dataset.category;
    selectCategory(category);
    if (category) document.getElementById("filters").scrollIntoView();
  });
}
document.getElementById("show-all").addEventListener("click", () => {
  verdict.value = "";
  search.value = "";
  selectCategory("");
  chips[0].focus({ preventScroll: true });  // this button is hidden now
});
window.addEventListener("hashchange", apply);  // Back, Forward or an edited address
verdict.addEventListener("change", apply);
search.addEventListener("input", apply);
apply();  // the browser may keep the old values after a reload
