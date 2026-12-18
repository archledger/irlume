// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
(function () {
  document.documentElement.classList.add("has-js");
  try {
    var saved = localStorage.getItem("irlume-theme");
    var theme = saved === "light" || saved === "dark" ? saved : "dark";
    document.documentElement.setAttribute("data-theme", theme);
  } catch (_) {
    document.documentElement.setAttribute("data-theme", "dark");
  }
})();
