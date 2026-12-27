// Comportamiento común de la consola (sin JS inline: compatible con CSP).
(function () {
  "use strict";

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
