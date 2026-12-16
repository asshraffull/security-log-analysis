"use strict";
/*
 * Security Log Analysis dashboard charts.
 * All numbers below come from analysis/analyze.py run on data/login_logs.csv
 * (synthetic data) and match analysis/insights.md exactly.
 * Plain canvas, no libraries, works fully offline.
 */

// Failed logins by hour of day, 00-23. Total = 158.
const failuresByHour = [0, 0, 0, 0, 0, 0, 3, 5, 7, 55, 3, 7, 7, 7, 41, 7, 4, 0, 3, 1, 3, 5, 0, 0];

// Top source IPs by failed logins.
const topIps = [
  { ip: "203.0.113.77", failures: 48 },
  { ip: "198.51.100.214", failures: 36 },
  { ip: "192.0.2.17", failures: 7 },
  { ip: "192.0.2.15", failures: 7 },
  { ip: "192.0.2.12", failures: 6 }
];

const COLORS = {
  bar: "#3ecf8e",
  spike: "#ff6b6b",
  text: "#9db0c6",
  grid: "#2a3c55"
};

// Draw a simple labelled bar chart. `highlight` marks indexes drawn in red.
function drawBarChart(canvas, labels, values, highlight) {
  const ctx = canvas.getContext("2d");
  const W = canvas.width;
  const H = canvas.height;
  const padLeft = 44, padRight = 12, padTop = 26, padBottom = 42;
  const plotW = W - padLeft - padRight;
  const plotH = H - padTop - padBottom;
  const max = Math.max.apply(null, values) || 1;
  const slot = plotW / values.length;
  const barW = Math.max(4, slot * 0.62);

  ctx.clearRect(0, 0, W, H);
  ctx.font = "12px system-ui, sans-serif";

  // Horizontal gridlines at 0, 25%, 50%, 75%, 100% of max
  for (let i = 0; i <= 4; i++) {
    const y = padTop + plotH - (plotH * i) / 4;
    ctx.strokeStyle = COLORS.grid;
    ctx.beginPath();
    ctx.moveTo(padLeft, y);
    ctx.lineTo(padLeft + plotW, y);
    ctx.stroke();
    ctx.fillStyle = COLORS.text;
    ctx.textAlign = "right";
    ctx.fillText(String(Math.round((max * i) / 4)), padLeft - 6, y + 4);
  }

  values.forEach(function (value, i) {
    const barH = (value / max) * plotH;
    const x = padLeft + i * slot + (slot - barW) / 2;
    const y = padTop + plotH - barH;
    ctx.fillStyle = highlight.indexOf(i) !== -1 ? COLORS.spike : COLORS.bar;
    ctx.fillRect(x, y, barW, barH);

    // Value label above taller bars (and every bar on the small IP chart)
    if (value > 0 && (values.length <= 6 || value >= 7)) {
      ctx.fillStyle = "#e8eef6";
      ctx.textAlign = "center";
      ctx.fillText(String(value), x + barW / 2, y - 6);
    }
    // X-axis label: every hour on the 24-bar chart would crowd, so show every 2nd
    if (values.length <= 6 || i % 2 === 0) {
      ctx.fillStyle = COLORS.text;
      ctx.textAlign = "center";
      ctx.fillText(labels[i], x + barW / 2, padTop + plotH + 18);
    }
  });
}

function init() {
  const hourLabels = failuresByHour.map(function (_, h) {
    return (h < 10 ? "0" : "") + h;
  });
  // Highlight the two attack spikes: 09:00 (55) and 14:00 (41)
  drawBarChart(document.getElementById("hourChart"), hourLabels, failuresByHour, [9, 14]);

  drawBarChart(
    document.getElementById("ipChart"),
    topIps.map(function (d) { return d.ip; }),
    topIps.map(function (d) { return d.failures; }),
    [0, 1]
  );

  // Flagged-events table filter
  const buttons = document.querySelectorAll(".filter-btn");
  const rows = document.querySelectorAll("#flagTable tbody tr");
  buttons.forEach(function (btn) {
    btn.addEventListener("click", function () {
      buttons.forEach(function (b) { b.classList.remove("active"); });
      btn.classList.add("active");
      const filter = btn.getAttribute("data-filter");
      rows.forEach(function (row) {
        const show = filter === "all" || row.getAttribute("data-category") === filter;
        row.style.display = show ? "" : "none";
      });
    });
  });
}

document.addEventListener("DOMContentLoaded", init);
