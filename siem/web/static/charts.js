/* Zenith.renderChart - dependency-free inline-SVG charts (line/bar/pie).
 * spec for line/bar: {kind, x: [labels], series: {name: [values]}}
 * spec for pie:       {kind: 'pie', labels: [...], values: [...]}
 */
(function () {
  const NS = "http://www.w3.org/2000/svg";
  const PALETTE = ["#4da3ff", "#3ecf8e", "#f5c144", "#ff5c6c", "#b388ff", "#4dd0e1", "#ff9e5e", "#9ccc65"];

  function el(tag, attrs) {
    const e = document.createElementNS(NS, tag);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    return e;
  }

  function addLegend(container, names) {
    if (names.length <= 1) return;
    const legend = document.createElement("div");
    legend.className = "chart-legend";
    names.forEach((name, i) => {
      const item = document.createElement("span");
      const swatch = document.createElement("i");
      swatch.style.background = PALETTE[i % PALETTE.length];
      item.appendChild(swatch);
      item.appendChild(document.createTextNode(name));
      legend.appendChild(item);
    });
    container.appendChild(legend);
  }

  function renderLine(container, spec) {
    const width = container.clientWidth || 600, height = 260;
    const padding = { top: 20, right: 20, bottom: 30, left: 45 };
    const seriesNames = Object.keys(spec.series || {});
    const allVals = seriesNames.flatMap((n) => spec.series[n]);
    const maxV = Math.max(1, ...allVals);
    const n = (spec.x || []).length;
    const plotW = width - padding.left - padding.right;
    const plotH = height - padding.top - padding.bottom;
    const xStep = n > 1 ? plotW / (n - 1) : 0;

    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, width: "100%", height });
    svg.appendChild(el("line", { x1: padding.left, y1: height - padding.bottom, x2: width - padding.right, y2: height - padding.bottom, class: "chart-axis" }));
    svg.appendChild(el("line", { x1: padding.left, y1: padding.top, x2: padding.left, y2: height - padding.bottom, class: "chart-axis" }));

    const yTop = el("text", { x: 4, y: padding.top + 4, class: "chart-axis-label" });
    yTop.textContent = maxV;
    svg.appendChild(yTop);

    seriesNames.forEach((name, si) => {
      const vals = spec.series[name];
      let d = "";
      vals.forEach((v, i) => {
        const x = padding.left + i * xStep;
        const y = height - padding.bottom - (v / maxV) * plotH;
        d += (i === 0 ? "M" : "L") + x.toFixed(1) + "," + y.toFixed(1) + " ";
      });
      svg.appendChild(el("path", { d, fill: "none", stroke: PALETTE[si % PALETTE.length], "stroke-width": 2 }));
    });

    // A handful of x-axis time labels so it stays readable.
    const labelEvery = Math.max(1, Math.ceil(n / 6));
    (spec.x || []).forEach((label, i) => {
      if (i % labelEvery !== 0) return;
      const x = padding.left + i * xStep;
      const t = el("text", { x, y: height - padding.bottom + 14, "text-anchor": "middle", class: "chart-axis-label" });
      t.textContent = String(label).slice(5, 16).replace("T", " ");
      svg.appendChild(t);
    });

    container.appendChild(svg);
    addLegend(container, seriesNames);
  }

  function renderBar(container, spec) {
    const labels = spec.x || [];
    const seriesNames = Object.keys(spec.series || {});
    const width = container.clientWidth || 600, height = 260;
    const padding = { top: 20, right: 20, bottom: 46, left: 40 };
    const plotW = width - padding.left - padding.right;
    const plotH = height - padding.top - padding.bottom;
    const allVals = seriesNames.flatMap((n) => spec.series[n]);
    const maxV = Math.max(1, ...allVals);

    const svg = el("svg", { viewBox: `0 0 ${width} ${height}`, width: "100%", height });
    svg.appendChild(el("line", { x1: padding.left, y1: height - padding.bottom, x2: width - padding.right, y2: height - padding.bottom, class: "chart-axis" }));

    const n = labels.length;
    const groupW = n > 0 ? plotW / n : 0;
    const barW = (groupW / Math.max(1, seriesNames.length)) * 0.7;

    labels.forEach((label, i) => {
      seriesNames.forEach((name, si) => {
        const v = spec.series[name][i] || 0;
        const barH = (v / maxV) * plotH;
        const x = padding.left + i * groupW + si * (groupW / seriesNames.length) + (groupW / seriesNames.length - barW) / 2;
        const y = height - padding.bottom - barH;
        svg.appendChild(el("rect", { x: x.toFixed(1), y: y.toFixed(1), width: barW.toFixed(1), height: barH.toFixed(1), fill: PALETTE[si % PALETTE.length], rx: 2 }));
      });
      const t = el("text", { x: padding.left + i * groupW + groupW / 2, y: height - padding.bottom + 14, "text-anchor": "middle", class: "chart-axis-label" });
      const s = String(label);
      t.textContent = s.length > 12 ? s.slice(0, 11) + "…" : s;
      svg.appendChild(t);
    });

    container.appendChild(svg);
    addLegend(container, seriesNames);
  }

  function renderPie(container, spec) {
    const labels = spec.labels || [], values = spec.values || [];
    const total = values.reduce((a, b) => a + b, 0) || 1;
    const size = 220, r = 90, cx = 110, cy = 110;
    const svg = el("svg", { viewBox: `0 0 ${size + 170} ${size}`, width: "100%", height: size });
    let angle = -Math.PI / 2;
    labels.forEach((label, i) => {
      const frac = values[i] / total;
      const nextAngle = angle + frac * 2 * Math.PI;
      const x1 = cx + r * Math.cos(angle), y1 = cy + r * Math.sin(angle);
      const x2 = cx + r * Math.cos(nextAngle), y2 = cy + r * Math.sin(nextAngle);
      const largeArc = frac > 0.5 ? 1 : 0;
      const d = `M${cx},${cy} L${x1.toFixed(1)},${y1.toFixed(1)} A${r},${r} 0 ${largeArc} 1 ${x2.toFixed(1)},${y2.toFixed(1)} Z`;
      svg.appendChild(el("path", { d, fill: PALETTE[i % PALETTE.length] }));
      angle = nextAngle;
    });
    labels.forEach((label, i) => {
      const ly = 16 + i * 20;
      svg.appendChild(el("rect", { x: size + 10, y: ly, width: 10, height: 10, fill: PALETTE[i % PALETTE.length] }));
      const t = el("text", { x: size + 26, y: ly + 9, class: "chart-legend-label" });
      t.textContent = `${label} (${values[i]})`;
      svg.appendChild(t);
    });
    container.appendChild(svg);
  }

  function renderChart(container, spec, fallbackKind) {
    container.innerHTML = "";
    const kind = (spec && spec.kind) || fallbackKind || "bar";
    const empty = !spec ||
      (kind === "pie" ? !(spec.labels && spec.labels.length) : !(spec.x && spec.x.length));
    if (empty) {
      container.innerHTML = '<p class="empty">No data.</p>';
      return;
    }
    if (kind === "line") renderLine(container, spec);
    else if (kind === "pie") renderPie(container, spec);
    else renderBar(container, spec);
  }

  window.Zenith = window.Zenith || {};
  window.Zenith.renderChart = renderChart;
})();
