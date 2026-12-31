// Gráfico de la ficha de campaña: eventos por minuto (ECharts, datos embebidos).
(function () {
  "use strict";

  function cssVar(name, fallback) {
    var value = "";
    try { value = getComputedStyle(document.documentElement).getPropertyValue(name); } catch (e) { value = ""; }
    return (value || "").trim() || fallback;
  }

  function buildOption(points) {
    return {
      backgroundColor: "transparent",
      color: [cssVar("--chart-1", "#f58220")],
      tooltip: {
        trigger: "axis",
        backgroundColor: cssVar("--panel", "#243240"),
        borderColor: cssVar("--border", "#33475b"),
        textStyle: { color: cssVar("--text", "#dfe7ef") }
      },
      grid: { left: 56, right: 20, top: 28, bottom: 52 },
      xAxis: {
        type: "category",
        data: points.map(function (p) { return p.label; }),
        axisLabel: { color: cssVar("--muted", "#93a5b8"), rotate: 35, fontSize: 10 },
        axisLine: { lineStyle: { color: cssVar("--border", "#33475b") } }
      },
      yAxis: {
        type: "value",
        name: "Eventos",
        nameTextStyle: { color: cssVar("--muted", "#93a5b8") },
        axisLabel: { color: cssVar("--muted", "#93a5b8") },
        splitLine: { lineStyle: { color: cssVar("--border-soft", "#2a3b4d") } }
      },
      series: [
        { name: "Eventos", type: "bar", data: points.map(function (p) { return p.count; }), barMaxWidth: 14 }
      ]
    };
  }

  document.addEventListener("DOMContentLoaded", function () {
    var dataEl = document.getElementById("campaign-timeline-data");
    var el = document.getElementById("campaign-timeline-chart");
    if (!dataEl || !el || typeof window.echarts === "undefined") return;

    var points = [];
    try {
      var raw = JSON.parse(dataEl.textContent || "[]");
      if (Array.isArray(raw)) {
        points = raw.map(function (item) {
          var minute = String((item && item.minute) || "");
          // Formato esperado: 2026-12-26T22:00:00Z (o con espacio)
          var label = minute.replace("T", " ").slice(11, 16) || minute;
          return { label: label, count: Number((item && item.count) || 0) };
        });
      }
    } catch (e) {
      points = [];
    }
    if (!points.length) return;
    var chart = window.echarts.init(el);
    chart.setOption(buildOption(points));
    window.addEventListener("resize", function () { chart.resize(); });
    document.addEventListener("siem:theme", function () { chart.setOption(buildOption(points)); });
  });
})();
