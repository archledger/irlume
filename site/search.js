// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
(function () {
  const input = document.getElementById("docs-search");
  const clearBtn = document.getElementById("docs-search-clear");
  const countEl = document.getElementById("docs-search-count");
  const resultsEl = document.getElementById("docs-search-results");
  const browseEl = document.getElementById("docs-browse");
  const filterBtns = Array.from(document.querySelectorAll(".docs-filter-btn"));
  const index = Array.isArray(window.IRLUME_SEARCH_INDEX) ? window.IRLUME_SEARCH_INDEX : [];

  if (!input || !countEl || !resultsEl || !index.length) return;

  // Resolve root-relative index URLs safely for both /docs/ and staged preview prefixes.
  function toHref(rootRelUrl) {
    const clean = rootRelUrl.startsWith("/") ? rootRelUrl.slice(1) : rootRelUrl;
    return clean ? "../" + clean : "../";
  }

  let activeCategory = "all";

  function scoreEntry(entry, tokens) {
    if (!tokens.length) return 1;
    const title = entry.title.toLowerCase();
    const summary = entry.summary.toLowerCase();
    const keywords = entry.keywords.toLowerCase();
    const url = entry.url.toLowerCase();
    const category = entry.category.toLowerCase();
    let score = 0;

    for (const tok of tokens) {
      let matched = false;
      if (title.includes(tok)) {
        score += 10;
        if (title.startsWith(tok)) score += 4;
        matched = true;
      }
      if (url.includes(tok)) {
        score += 6;
        matched = true;
      }
      if (keywords.includes(tok)) {
        score += 4;
        matched = true;
      }
      if (summary.includes(tok)) {
        score += 3;
        matched = true;
      }
      if (category.includes(tok)) {
        score += 2;
        matched = true;
      }
      if (!matched) return 0;
    }
    return score;
  }

  function render() {
    const rawQuery = input.value;
    const trimmed = rawQuery.trim().toLowerCase();
    const tokens = trimmed ? trimmed.split(/\s+/).filter(Boolean) : [];
    const filtering = tokens.length > 0 || activeCategory !== "all";

    if (clearBtn) {
      clearBtn.classList.toggle("hidden", !filtering);
    }

    if (!filtering) {
      resultsEl.replaceChildren();
      resultsEl.classList.add("hidden");
      if (browseEl) browseEl.classList.remove("hidden");
      countEl.textContent = `Search across all ${index.length} pages on irlume.org (zero telemetry, local index). Press / to focus.`;
      return;
    }

    const matches = [];
    for (const entry of index) {
      if (activeCategory !== "all" && entry.category.toLowerCase() !== activeCategory) {
        continue;
      }
      const score = scoreEntry(entry, tokens);
      if (score > 0) {
        matches.push({ entry, score });
      }
    }
    matches.sort((a, b) => b.score - a.score || a.entry.title.localeCompare(b.entry.title));

    resultsEl.classList.remove("hidden");
    if (browseEl) browseEl.classList.add("hidden");

    const catLabel = activeCategory === "all" ? "" : ` in ${activeCategory}`;
    if (!matches.length) {
      countEl.textContent = `0 matching pages${catLabel} for "${rawQuery.trim()}"`;
      const empty = document.createElement("div");
      empty.className = "search-empty";

      const msg = document.createElement("p");
      msg.textContent = `No on-site documentation matches "${rawQuery.trim()}"${catLabel}. Try broader terms like "keyring", "fedora", "howdy", "uvc", or "tpm".`;

      const resetBtn = document.createElement("button");
      resetBtn.type = "button";
      resetBtn.className = "btn-secondary btn-sm";
      resetBtn.textContent = "Reset search and filters";
      resetBtn.addEventListener("click", resetSearch);

      empty.append(msg, resetBtn);
      resultsEl.replaceChildren(empty);
      return;
    }

    countEl.textContent = `${matches.length} of ${index.length} pages${catLabel}${trimmed ? ` matching "${rawQuery.trim()}"` : ""}`;

    const frag = document.createDocumentFragment();
    for (const { entry } of matches) {
      const card = document.createElement("a");
      card.className = "search-result-card";
      card.href = toHref(entry.url);

      const head = document.createElement("div");
      head.className = "search-result-head";

      const badge = document.createElement("span");
      badge.className = "search-result-cat";
      badge.textContent = entry.category;

      const path = document.createElement("span");
      path.className = "search-result-path mono";
      path.textContent = entry.url;

      head.append(badge, path);

      const title = document.createElement("div");
      title.className = "search-result-title";
      title.textContent = entry.title;

      const summary = document.createElement("p");
      summary.className = "search-result-summary";
      summary.textContent = entry.summary;

      card.append(head, title, summary);
      frag.append(card);
    }
    resultsEl.replaceChildren(frag);
  }

  function resetSearch() {
    input.value = "";
    activeCategory = "all";
    filterBtns.forEach((btn) => {
      btn.setAttribute("aria-pressed", String(btn.dataset.category === "all"));
    });
    render();
    input.focus();
  }

  input.addEventListener("input", render);
  input.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && (input.value || activeCategory !== "all")) {
      e.preventDefault();
      resetSearch();
    }
  });

  if (clearBtn) {
    clearBtn.addEventListener("click", resetSearch);
  }

  filterBtns.forEach((btn) => {
    btn.addEventListener("click", () => {
      activeCategory = btn.dataset.category || "all";
      filterBtns.forEach((b) => {
        b.setAttribute("aria-pressed", String(b === btn));
      });
      render();
    });
  });

  document.addEventListener("keydown", (e) => {
    if (e.key !== "/" || e.ctrlKey || e.metaKey || e.altKey) return;
    const active = document.activeElement;
    if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.isContentEditable)) {
      return;
    }
    e.preventDefault();
    input.focus();
    input.select();
  });

  // Support Schema.org SearchAction deep links: /docs/?q=tpm
  try {
    const params = new URLSearchParams(window.location.search);
    const initialQ = params.get("q");
    if (initialQ) {
      input.value = initialQ;
    }
  } catch (_) {}

  render();
})();
