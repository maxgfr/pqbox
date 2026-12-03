// pqbox site: language tabs and copy buttons. Progressive enhancement only: without JavaScript
// every code sample is shown under its own heading. No network access, no storage, no tracking.
"use strict";

(function () {
  // Tabs: each [data-tabs] container holds .tabpanel sections, each with a .tab-heading.
  document.querySelectorAll("[data-tabs]").forEach(function (group, groupIndex) {
    var panels = Array.prototype.slice.call(group.querySelectorAll(":scope > .tabpanel"));
    if (panels.length < 2) return;

    var list = document.createElement("div");
    list.className = "tablist";
    list.setAttribute("role", "tablist");
    list.setAttribute("aria-label", group.getAttribute("data-tabs"));

    var tabs = panels.map(function (panel, i) {
      var heading = panel.querySelector(".tab-heading");
      var tab = document.createElement("button");
      var id = "tab-" + groupIndex + "-" + i;
      tab.type = "button";
      tab.id = id;
      tab.textContent = heading ? heading.textContent : "Tab " + (i + 1);
      tab.setAttribute("role", "tab");
      tab.setAttribute("aria-controls", panel.id);
      panel.setAttribute("role", "tabpanel");
      panel.setAttribute("aria-labelledby", id);
      panel.tabIndex = 0;
      list.appendChild(tab);
      return tab;
    });

    function select(index, focus) {
      tabs.forEach(function (tab, i) {
        var on = i === index;
        tab.setAttribute("aria-selected", on ? "true" : "false");
        tab.tabIndex = on ? 0 : -1;
        panels[i].hidden = !on;
      });
      if (focus) tabs[index].focus();
    }

    tabs.forEach(function (tab, i) {
      tab.addEventListener("click", function () {
        select(i, false);
      });
      tab.addEventListener("keydown", function (event) {
        var next = null;
        if (event.key === "ArrowRight") next = (i + 1) % tabs.length;
        else if (event.key === "ArrowLeft") next = (i - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") next = 0;
        else if (event.key === "End") next = tabs.length - 1;
        if (next !== null) {
          event.preventDefault();
          select(next, true);
        }
      });
    });

    group.insertBefore(list, panels[0]);
    group.classList.add("tabs-ready");
    select(0, false);
  });

  // Copy buttons on code blocks.
  if (!navigator.clipboard || !window.isSecureContext) return;
  document.querySelectorAll(".code").forEach(function (block) {
    var pre = block.querySelector("pre");
    if (!pre) return;
    var button = document.createElement("button");
    button.type = "button";
    button.className = "copy";
    button.textContent = "Copy";
    button.setAttribute("aria-live", "polite");
    button.addEventListener("click", function () {
      navigator.clipboard.writeText(pre.innerText.replace(/\n$/, "")).then(
        function () {
          button.textContent = "Copied";
          setTimeout(function () {
            button.textContent = "Copy";
          }, 1500);
        },
        function () {
          button.textContent = "Copy failed";
        }
      );
    });
    block.appendChild(button);
  });
})();
