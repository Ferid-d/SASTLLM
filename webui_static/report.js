"use strict";
// Filters the findings the server already rendered: by verdict and by file name.
const verdict = document.getElementById("verdict");
const search = document.getElementById("search");

function apply() {
  const wanted = verdict.value;
  const text = search.value.trim().toLowerCase();
  const filtering = Boolean(wanted || text);
  let total = 0;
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
    section.hidden = filtering && visible === 0;
    total += visible;
  }
  document.getElementById("shown").textContent = filtering ? `${total} finding(s) match` : "";
}

for (const more of document.querySelectorAll(".more")) {
  // the link scrolls to the folded area; open it so the cards are there to see
  more.addEventListener("click", () => { more.closest(".category").querySelector(".lower").open = true; });
}
verdict.addEventListener("change", apply);
search.addEventListener("input", apply);
apply();  // the browser may keep the old values after a reload
