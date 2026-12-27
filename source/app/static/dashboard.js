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

  document.addEventListener("DOMContentLoaded", function () {
    var el = document.getElementById("daily-chart");
    if (!el || typeof window.echarts === "undefined") return;

    var url = el.getAttribute("data-url");
    var chart = window.echarts.init(el);
    window.addEventListener("resize", function () { chart.resize(); });

    fetch(url, { credentials: "same-origin", headers: { "Accept": "application/json" } })
      .then(function (resp) {
        if (!resp.ok) throw new Error("HTTP " + resp.status);
        return resp.json();
      })
      .then(function (data) {
        var option = {
          backgroundColor: "transparent",
          color: ["#38bdf8", "#ef4444", "#a78bfa"],
          tooltip: {
            trigger: "axis",
            backgroundColor: "#111923",
            borderColor: "#223041",
            textStyle: { color: "#dbe4ee" }
          },
          legend: {
            data: ["Peticiones", "Bloqueos", "Eventos firewall"],
            textStyle: { color: "#8797aa" },
            top: 0
          },
          grid: { left: 64, right: 24, top: 40, bottom: 32 },
          xAxis: {
            type: "category",
            data: data.labels,
            axisLabel: { color: "#8797aa" },
            axisLine: { lineStyle: { color: "#223041" } }
          },
          yAxis: {
            type: "value",
            axisLabel: { color: "#8797aa" },
            splitLine: { lineStyle: { color: "#16212e" } }
          },
          series: [
            { name: "Peticiones", type: "bar", data: data.series.requests, barMaxWidth: 18 },
            { name: "Bloqueos", type: "line", smooth: true, data: data.series.blocked, symbolSize: 5 },
            { name: "Eventos firewall", type: "line", smooth: true, data: data.series.threats, symbolSize: 5 }
          ]
        };
        chart.setOption(option);
      })
      .catch(function (err) {
        showMessage(el, "No se pudo cargar la serie diaria (" + err.message + ").");
      });
  });
})();
