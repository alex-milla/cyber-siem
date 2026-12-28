// Gráfico del dashboard: serie diaria de KPIs (ECharts, datos de /api/stats/daily).
(function () {
  "use strict";

  function showMessage(el, text) {
    el.innerHTML = "";
    var p = document.createElement("p");
    p.className = "muted";
    p.textContent = text;
    el.appendChild(p);
  }

  function cssVar(name, fallback) {
    var value = "";
    try { value = getComputedStyle(document.documentElement).getPropertyValue(name); } catch (e) { value = ""; }
    return (value || "").trim() || fallback;
  }

  function buildOption(data) {
    return {
      backgroundColor: "transparent",
      color: [cssVar("--chart-1", "#f58220"), cssVar("--chart-2", "#d9534f"), cssVar("--chart-3", "#3b9bd6")],
      tooltip: {
        trigger: "axis",
        backgroundColor: cssVar("--panel", "#243240"),
        borderColor: cssVar("--border", "#33475b"),
        textStyle: { color: cssVar("--text", "#dfe7ef") }
      },
      legend: {
        data: ["Peticiones", "Bloqueos", "Eventos firewall"],
        textStyle: { color: cssVar("--muted", "#93a5b8") },
        top: 0
      },
      grid: { left: 64, right: 24, top: 40, bottom: 32 },
      xAxis: {
        type: "category",
        data: data.labels,
        axisLabel: { color: cssVar("--muted", "#93a5b8") },
        axisLine: { lineStyle: { color: cssVar("--border", "#33475b") } }
      },
      yAxis: {
        type: "value",
        axisLabel: { color: cssVar("--muted", "#93a5b8") },
        splitLine: { lineStyle: { color: cssVar("--border-soft", "#2a3b4d") } }
      },
      series: [
        { name: "Peticiones", type: "bar", data: data.series.requests, barMaxWidth: 18 },
        { name: "Bloqueos", type: "line", smooth: true, data: data.series.blocked, symbolSize: 5 },
        { name: "Eventos firewall", type: "line", smooth: true, data: data.series.threats, symbolSize: 5 }
      ]
    };
  }

  document.addEventListener("DOMContentLoaded", function () {
    var el = document.getElementById("daily-chart");
    if (!el || typeof window.echarts === "undefined") return;

    var url = el.getAttribute("data-url");
    var chart = window.echarts.init(el);
    var lastData = null;
    window.addEventListener("resize", function () { chart.resize(); });

    // El cambio de tema (app.js) recolorea el gráfico sin recargar la página.
    document.addEventListener("siem:theme", function () {
      if (lastData) chart.setOption(buildOption(lastData));
    });

    fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (data) {
        lastData = data;
        chart.setOption(buildOption(data));
      })
      .catch(function (err) {
        showMessage(el, "No se pudo cargar la serie diaria (" + err.message + ").");
      });
  });
})();
