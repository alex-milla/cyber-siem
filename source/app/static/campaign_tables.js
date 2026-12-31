// Tablas de la ficha de campaña: filtro en cliente y "mostrar todas/menos" (v0.0.0.19).
// Contrato HTML: .table-filter[data-table="id"] + .table-toggle[data-table="id"][data-max="N"]
// sobre una tabla #id: las filas más allá de data-max se ocultan hasta pulsar el
// botón; mientras el filtro tiene texto se busca en TODAS las filas.
(function () {
  "use strict";

  function rowsOf(table) {
    return Array.prototype.slice.call(table.querySelectorAll("tbody tr"));
  }

  function maxOf(btn) {
    return parseInt(btn.getAttribute("data-max") || "0", 10) || 0;
  }

  function applyLimit(btn, table, expand) {
    var max = maxOf(btn);
    var rows = rowsOf(table);
    rows.forEach(function (tr) {
      var idx = parseInt(tr.getAttribute("data-idx") || "0", 10);
      tr.style.display = (expand || idx <= max) ? "" : "none";
    });
    btn.textContent = expand ? "Mostrar menos" : "Mostrar todas (" + rows.length + ")";
    btn.setAttribute("aria-expanded", expand ? "true" : "false");
  }

  function applyFilter(input, table, btn) {
    var query = (input.value || "").trim().toLowerCase();
    var expand = btn ? btn.getAttribute("aria-expanded") === "true" : false;
    var max = btn ? maxOf(btn) : 0;
    rowsOf(table).forEach(function (tr) {
      var idx = parseInt(tr.getAttribute("data-idx") || "0", 10);
      var matches = !query || tr.textContent.toLowerCase().indexOf(query) !== -1;
      // Con texto en el filtro se busca en todas las filas (el límite no aplica);
      // sin texto se respeta el estado expandido/limitado del botón.
      var withinLimit = expand || !btn || idx <= max;
      tr.style.display = (matches && (query ? true : withinLimit)) ? "" : "none";
    });
  }

  function init() {
    Array.prototype.slice.call(document.querySelectorAll(".table-toggle")).forEach(function (btn) {
      var table = document.getElementById(btn.getAttribute("data-table") || "");
      if (!table) return;
      var rows = rowsOf(table);
      rows.forEach(function (tr, i) { tr.setAttribute("data-idx", String(i)); });
      if (rows.length > maxOf(btn)) {
        btn.hidden = false;
        applyLimit(btn, table, false);
        btn.addEventListener("click", function () {
          var expand = btn.getAttribute("aria-expanded") !== "true";
          applyLimit(btn, table, expand);
          var input = document.querySelector('.table-filter[data-table="' + table.id + '"]');
          if (input && (input.value || "").trim()) applyFilter(input, table, btn);
        });
      }
    });
    Array.prototype.slice.call(document.querySelectorAll(".table-filter")).forEach(function (input) {
      var table = document.getElementById(input.getAttribute("data-table") || "");
      if (!table) return;
      var btn = document.querySelector('.table-toggle[data-table="' + table.id + '"]');
      input.addEventListener("input", function () { applyFilter(input, table, btn); });
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", init);
  } else {
    init();
  }
})();
