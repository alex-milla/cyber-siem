// Comportamiento común de la consola (sin JS inline: compatible con CSP).
(function () {
  "use strict";

  var root = document.documentElement;
  var STORAGE_NAV = "siem-sidebar-collapsed";
  var STORAGE_GROUPS = "siem-nav-groups";

  function storeGet(key) {
    try { return window.localStorage.getItem(key); } catch (e) { return null; }
  }
  function storeSet(key, value) {
    try { window.localStorage.setItem(key, value); } catch (e) { /* modo privado */ }
  }

  // ---- Tema claro/oscuro: cookie siem_theme (el servidor pinta data-theme sin parpadeo)
  function setTheme(theme) {
    var next = theme === "light" ? "light" : "dark";
    root.setAttribute("data-theme", next);
    document.cookie = "siem_theme=" + next + "; path=/; max-age=31536000; SameSite=Lax";
    document.querySelectorAll("[data-theme-toggle]").forEach(function (btn) {
      btn.setAttribute("aria-label", "Cambiar a tema " + (next === "light" ? "oscuro" : "claro"));
      btn.setAttribute("title", "Cambiar a tema " + (next === "light" ? "oscuro" : "claro"));
    });
    try { document.dispatchEvent(new CustomEvent("siem:theme", { detail: { theme: next } })); } catch (e) { /* IE */ }
  }
  document.addEventListener("click", function (ev) {
    var btn = ev.target && ev.target.closest ? ev.target.closest("[data-theme-toggle]") : null;
    if (btn) setTheme(root.getAttribute("data-theme") === "light" ? "dark" : "light");
  });

  // ---- Sidebar: rail de iconos en escritorio, off-canvas en móvil
  var sidebar = document.getElementById("sidebar");
  var collapseBtn = document.getElementById("sidebar-collapse");
  var openBtn = document.getElementById("sidebar-open");
  var overlay = document.getElementById("sidebar-overlay");
  var desktop = window.matchMedia ? window.matchMedia("(min-width: 901px)") : null;
  var groupEntries = [];

  function isCollapsed() { return document.body.classList.contains("sidebar-collapsed"); }
  function isRail() { return isCollapsed() && (!desktop || desktop.matches); }

  function refreshGroupsForRail() {
    var rail = isRail();
    groupEntries.forEach(function (entry) {
      entry.items.hidden = rail ? false : entry.group.classList.contains("collapsed");
    });
  }

  function syncRailLinks() {
    if (!sidebar) return;
    var collapsed = isRail();
    sidebar.querySelectorAll(".nav a").forEach(function (a) {
      var label = a.getAttribute("data-label") || "";
      if (collapsed) a.setAttribute("title", label); else a.removeAttribute("title");
    });
    if (collapseBtn) {
      collapseBtn.setAttribute("aria-expanded", collapsed ? "false" : "true");
      collapseBtn.setAttribute("aria-label", collapsed ? "Expandir menú" : "Colapsar menú");
      collapseBtn.setAttribute("title", collapsed ? "Expandir menú" : "Colapsar menú");
    }
  }

  function setCollapsed(collapsed) {
    document.body.classList.toggle("sidebar-collapsed", collapsed);
    storeSet(STORAGE_NAV, collapsed ? "1" : "0");
    refreshGroupsForRail();
    syncRailLinks();
  }

  if (sidebar) {
    if (storeGet(STORAGE_NAV) === "1") document.body.classList.add("sidebar-collapsed");
    syncRailLinks();
    if (collapseBtn) {
      collapseBtn.addEventListener("click", function () { setCollapsed(!isCollapsed()); });
    }
    if (openBtn) {
      openBtn.addEventListener("click", function () {
        document.body.classList.add("sidebar-open");
        openBtn.setAttribute("aria-expanded", "true");
      });
    }
    function closeMobile() {
      document.body.classList.remove("sidebar-open");
      if (openBtn) openBtn.setAttribute("aria-expanded", "false");
    }
    if (overlay) overlay.addEventListener("click", closeMobile);
    document.addEventListener("keydown", function (ev) { if (ev.key === "Escape") closeMobile(); });
    if (desktop) {
      var onMediaChange = function () {
        if (desktop.matches) closeMobile();
        refreshGroupsForRail();
        syncRailLinks();
      };
      if (desktop.addEventListener) desktop.addEventListener("change", onMediaChange);
      else if (desktop.addListener) desktop.addListener(onMediaChange);
    }
  }

  // ---- Grupos plegables de la sidebar (solo los que tienen más de un enlace)
  var groups = sidebar ? Array.prototype.slice.call(sidebar.querySelectorAll(".nav-group[data-collapsible]")) : [];
  if (groups.length) {
    var saved = [];
    try { saved = JSON.parse(storeGet(STORAGE_GROUPS) || "[]"); } catch (e) { saved = []; }
    if (!Array.isArray(saved)) saved = [];

    function persistGroups() {
      var collapsed = groups.filter(function (g) { return g.classList.contains("collapsed"); })
        .map(function (g) { return g.getAttribute("data-nav-group"); });
      storeSet(STORAGE_GROUPS, JSON.stringify(collapsed));
    }

    groups.forEach(function (group) {
      var name = group.getAttribute("data-nav-group");
      var head = group.querySelector(".nav-group-head");
      var items = group.querySelector(".nav-group-items");
      if (!head || !items) return;
      function apply(collapsed) {
        group.classList.toggle("collapsed", collapsed);
        items.hidden = collapsed && !isRail();
        head.setAttribute("aria-expanded", collapsed ? "false" : "true");
      }
      groupEntries.push({ group: group, head: head, items: items });
      apply(saved.indexOf(name) !== -1);
      head.addEventListener("click", function () {
        apply(!group.classList.contains("collapsed"));
        persistGroups();
      });
    });
  }

  // Selectores del ámbito (tenant/dominio): envían el formulario al cambiar.
  document.addEventListener("change", function (ev) {
    var el = ev.target;
    if (el && el.matches && el.matches("select[data-autosubmit]")) {
      if (el.form) el.form.submit();
    }
  });

  // Confirmación antes de acciones destructivas: <form data-confirm="...">
  document.addEventListener("submit", function (ev) {
    var form = ev.target;
    if (form && form.matches && form.matches("form[data-confirm]")) {
      var msg = form.getAttribute("data-confirm") || "¿Seguro?";
      if (!window.confirm(msg)) {
        ev.preventDefault();
      }
    }
  });
})();
