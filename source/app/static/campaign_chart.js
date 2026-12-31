// Gráfico de la ficha de campaña: eventos por minuto/hora/día (ECharts, datos embebidos).
(function () {
  "use strict";

  var MESES = ["ene", "feb", "mar", "abr", "may", "jun",
               "jul", "ago", "sep", "oct", "nov", "dic"];

  function cssVar(name, fallback) {
    var value = "";
    try { value = getComputedStyle(document.documentElement).getPropertyValue(name); } catch (e) { value = ""; }
    return (value || "").trim() || fallback;
  }

  // '2026-12-26T22:04:00Z' -> '26 dic 22:04' (o '26 dic' para bucket de día)
  function fmtLabel(value, bucket) {
    var m = String(value || "").replace("T", " ").replace("Z", "");
    var parts = m.slice(0, 10).split("-");
    var time = m.slice(11, 16);
    if (parts.length !== 3) return String(value);
    var month = parseInt(parts[1], 10);
    var label = parseInt(parts[2], 10) + " " + (MESES[month - 1] || parts[1]);
    if (bucket === "day") return label;
    return label + " " + time;
  }

  function buildOption(points, bucket) {
    return {
      backgroundColor: "transparent",
      color: [cssVar("--chart-1", "#f58220")],
      tooltip: {
        trigger: "axis",
        backgroundColor: cssVar("--panel", "#243240"),
        borderColor: cssVar("--border", "#33475b"),
        textStyle: { color: cssVar("--text", "#dfe7ef") }
      },
      grid: { left: 56, right: 20, top: 28, bottom: 56 },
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
    var metaEl = document.getElementById("campaign-timeline-meta");
    var el = document.getElementById("campaign-timeline-chart");
    if (!dataEl || !el || typeof window.echarts === "undefined") return;

    var bucket = "minute";
    try {
      var meta = JSON.parse(metaEl ? (metaEl.textContent || "{}") : "{}");
      if (meta && meta.bucket) bucket = String(meta.bucket);
    } catch (e) { bucket = "minute"; }

    var points = [];
    try {
      var raw = JSON.parse(dataEl.textContent || "[]");
      if (Array.isArray(raw)) {
        points = raw.map(function (item) {
          var minute = String((item && item.minute) || "");
          return { label: fmtLabel(minute, bucket), count: Number((item && item.count) || 0) };
        });
      }
    } catch (e) {
      points = [];
    }
    if (!points.length) return;
    var chart = window.echarts.init(el);
    chart.setOption(buildOption(points, bucket));
    window.addEventListener("resize", function () { chart.resize(); });
    document.addEventListener("siem:theme", function () { chart.setOption(buildOption(points, bucket)); });
  });
})();
