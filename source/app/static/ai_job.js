// Polling del estado de un trabajo IA (#ai-job): progreso por partes y recarga al terminar.
(function () {
  "use strict";

  var LABELS = { queued: "En cola", running: "Ejecutando", done: "Terminado", failed: "Fallido", cancelled: "Cancelado" };

  document.addEventListener("DOMContentLoaded", function () {
    var panel = document.getElementById("ai-job");
    if (!panel) return;
    var url = panel.getAttribute("data-url");
    var reloadUrl = panel.getAttribute("data-reload-url") || window.location.pathname;
    var statusEl = document.getElementById("ai-job-status");
    var barEl = document.getElementById("ai-job-bar");
    var errEl = document.getElementById("ai-job-error");

    function poll() {
      fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
        .then(function (resp) {
          if (!resp.ok) throw new Error("HTTP " + resp.status);
          return resp.json();
        })
        .then(function (job) {
          var text = LABELS[job.status] || job.status || "";
          if (job.status === "running") {
            if (job.phase) text += " · " + job.phase;
            if (job.parts_total > 1) text += " (" + job.parts_done + "/" + job.parts_total + ")";
          }
          if (statusEl) statusEl.textContent = text;
          if (barEl) barEl.style.width = Math.max(2, Math.min(100, Number(job.progress) || 0)) + "%";
          if (job.status === "done") {
            window.setTimeout(function () { window.location.href = reloadUrl; }, 600);
            return;
          }
          if (job.status === "failed" || job.status === "cancelled") {
            if (errEl) {
              errEl.textContent = job.error || ("El trabajo ha terminado como " + job.status);
              errEl.hidden = false;
            }
            return;
          }
          window.setTimeout(poll, 1500);
        })
        .catch(function () {
          window.setTimeout(poll, 2500);
        });
    }

    poll();
  });
})();
