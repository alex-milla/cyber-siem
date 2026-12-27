// Página de actualizaciones: sigue el estado del actualizador mientras corre.
// Tolera que la consola se reinicie (fetch falla unos segundos y reintenta).
(function () {
  "use strict";

  var STATE_LABELS = {
    idle: "Sin actividad",
    running: "En curso",
    success: "Completada",
    failed: "Fallida",
    rolled_back: "Revertida"
  };
  var PHASES = {
    downloading: "Descargando release",
    backing_up: "Creando copia de seguridad",
    installing_deps: "Revisando dependencias",
    validating: "Validando el código nuevo",
    swapping: "Instalando el código nuevo",
    migrating: "Aplicando migraciones",
    restarting: "Reiniciando el servicio",
    rolling_back: "Revirtiendo al backup",
    done: "Terminado"
  };

  function setText(id, text) {
    var el = document.getElementById(id);
    if (el) el.textContent = text || "";
  }

  document.addEventListener("DOMContentLoaded", function () {
    var panel = document.getElementById("update-status");
    if (!panel) return;
    if (panel.getAttribute("data-running") !== "1") return;

    var url = panel.getAttribute("data-url");
    var failures = 0;

    function schedule(ms) {
      window.setTimeout(poll, ms);
    }

    function poll() {
      fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (resp) {
          if (!resp.ok) throw new Error("HTTP " + resp.status);
          return resp.json();
        })
        .then(function (data) {
          failures = 0;
          var st = data.status || {};
          var badge = document.getElementById("update-state");
          if (badge) {
            badge.className = "badge state-badge state-" + (st.state || "idle");
            badge.textContent = STATE_LABELS[st.state] || st.state || "";
          }
          setText("update-message", st.message || "");
          setText("update-phase", st.phase && st.phase !== "done" ? (PHASES[st.phase] || st.phase) + "…" : "");
          var errEl = document.getElementById("update-error");
          if (errEl) {
            if (st.error) {
              errEl.textContent = st.error;
              errEl.hidden = false;
            } else {
              errEl.hidden = true;
            }
          }
          var logEl = document.getElementById("update-log");
          if (logEl && typeof data.log_tail === "string" && data.log_tail) {
            logEl.hidden = false;
            logEl.textContent = data.log_tail;
            logEl.scrollTop = logEl.scrollHeight;
          }
          if (!data.running) {
            // Terminado: recarga la página para ver la versión y las copias nuevas
            schedule(1200);
            return;
          }
          schedule(2000);
        })
        .catch(function () {
          failures += 1;
          setText("update-phase", "Servicio reiniciándose…");
          schedule(Math.min(2000 + failures * 1000, 6000));
        });
    }

    schedule(1500);
  });
})();
