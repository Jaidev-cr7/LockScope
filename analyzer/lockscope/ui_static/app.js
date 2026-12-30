/* LockScope Browser Web UI — strict DOM/SVG construction (safe textContent nodes only). */
"use strict";

(function () {
  const SVG_NS = "http://www.w3.org/2000/svg";

  const state = {
    payload: null,
    health: null,
    zoom: 1,
    selectedNode: "",
    filters: {
      proc: "",
      conn: "",
      resource: "",
      severity: "all",
      tFromMs: null,
      tToMs: null,
    },
    eventsPage: {
      limit: 50,
      offset: 0,
      total: 0,
      conn: "",
      type: "",
    },
  };

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function el(tag, attrs, children) {
    const node = document.createElement(tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined || v === false) continue;
        if (k === "class") node.className = String(v);
        else if (k === "text") node.textContent = String(v);
        else if (k.startsWith("on") && typeof v === "function") {
          node.addEventListener(k.slice(2).toLowerCase(), v);
        } else {
          node.setAttribute(k, String(v));
        }
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined || child === false) continue;
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function svgEl(tag, attrs, children) {
    const node = document.createElementNS(SVG_NS, tag);
    if (attrs) {
      for (const [k, v] of Object.entries(attrs)) {
        if (v === null || v === undefined) continue;
        node.setAttribute(k, String(v));
      }
    }
    if (children !== undefined && children !== null) {
      const list = Array.isArray(children) ? children : [children];
      for (const child of list) {
        if (child === null || child === undefined) continue;
        if (typeof child === "string" || typeof child === "number") {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      }
    }
    return node;
  }

  function fmtMs(val) {
    const n = Number(val || 0);
    if (n >= 1000) return (n / 1000).toFixed(2) + " s";
    return n.toFixed(2) + " ms";
  }

  function nsToRelMs(ns, tMin) {
    return (Number(ns) - Number(tMin)) / 1_000_000;
  }

  function showTooltip(evt, title, rows) {
    const tip = document.getElementById("tooltip");
    clearNode(tip);
    tip.appendChild(el("div", { class: "tooltip-title", text: title }));
    for (const row of rows) {
      if (!row) continue;
      tip.appendChild(el("div", { class: "tooltip-row", text: row }));
    }
    tip.classList.remove("hidden");
    const pad = 14;
    let x = evt.clientX + pad;
    let y = evt.clientY + pad;
    const rect = tip.getBoundingClientRect();
    if (x + rect.width > window.innerWidth - 8) x = Math.max(8, evt.clientX - rect.width - pad);
    if (y + rect.height > window.innerHeight - 8) y = Math.max(8, evt.clientY - rect.height - pad);
    tip.style.left = x + "px";
    tip.style.top = y + "px";
  }

  function hideTooltip() {
    document.getElementById("tooltip").classList.add("hidden");
  }

  function openDetailDrawer(title, fields, sqlText, connKey) {
    const drawer = document.getElementById("detail-drawer");
    clearNode(drawer);
    const header = el("div", { class: "detail-header" }, [
      el("strong", { text: title }),
      el("div", {}, [
        connKey
          ? el("button", {
              type: "button",
              class: "btn btn-ghost",
              text: "Inspect raw events",
              onClick: () => {
                state.eventsPage.conn = connKey;
                state.eventsPage.offset = 0;
                document.getElementById("events-conn-input").value = connKey;
                activateTab("events");
                loadEvents();
              },
            })
          : null,
        el("button", {
          type: "button",
          class: "btn btn-ghost",
          text: "Close",
          onClick: () => drawer.classList.add("hidden"),
        }),
      ]),
    ]);
    drawer.appendChild(header);

    const grid = el("div", { class: "detail-grid" });
    for (const [label, value] of fields) {
      grid.appendChild(
        el("div", {}, [
          el("div", { class: "sub-heading", text: label }),
          el("div", { class: "mono", text: value }),
        ])
      );
    }
    drawer.appendChild(grid);
    if (sqlText) {
      drawer.appendChild(el("div", { class: "sub-heading", text: "SQL" }));
      drawer.appendChild(el("pre", { class: "sql-block", text: sqlText }));
    }
    drawer.classList.remove("hidden");
  }

  function renderHeaderAndKpis() {
    const { report } = state.payload;
    const health = state.health || {};
    document.getElementById("version-badge").textContent = "v" + (report.lockscope_version || health.version || "0.1.0");
    document.getElementById("run-id-badge").textContent = report.inputs.run_id || "run";
    document.getElementById("trace-dir-label").textContent = health.trace_dir || "Localhost trace";

    const warnCrit = report.summary.findings_warning_or_critical || 0;
    const totalFindings = (report.findings || []).length;
    document.getElementById("kpi-incidents").textContent = String(warnCrit);
    document.getElementById("kpi-incidents-sub").textContent = totalFindings + " total findings";

    document.getElementById("kpi-max-wait").textContent = fmtMs(report.summary.max_wait_ms || 0);
    document.getElementById("kpi-waits-sub").textContent = (report.summary.waits || 0) + " waits observed";

    document.getElementById("kpi-events").textContent = String(report.integrity.events || 0);
    document.getElementById("kpi-events-sub").textContent =
      (report.integrity.dropped || 0) > 0 ? report.integrity.dropped + " dropped" : "0 dropped";

    const procs = report.inputs.processes || [];
    const instCount = procs.filter((p) => p.instrumented).length;
    const extCount = procs.length - instCount;
    document.getElementById("kpi-procs").textContent = String(procs.length);
    document.getElementById("kpi-procs-sub").textContent = instCount + " instrumented, " + extCount + " external";

    const dbs = report.databases || [];
    document.getElementById("kpi-dbs").textContent = String(dbs.length);
    const modes = Array.from(new Set(dbs.map((d) => d.journal_mode || "unknown")));
    document.getElementById("kpi-dbs-sub").textContent = modes.length ? modes.join(", ") : "none";
  }

  function renderIntegrityBanner() {
    const banner = document.getElementById("integrity-banner");
    clearNode(banner);
    const obs = state.payload.observability || {};
    const osCap = obs.os_lock_capability || {};
    const osLimits = osCap.limits || [];

    const issues = [];
    if (obs.dropped_events > 0) issues.push({ level: "crit", text: "Dropped events: " + obs.dropped_events });
    if ((obs.blind_windows || []).length > 0) issues.push({ level: "crit", text: "Blind windows: " + obs.blind_windows.length });
    if (obs.model_divergence > 0) issues.push({ level: "crit", text: "Model divergence: " + obs.model_divergence });
    if (obs.ordering_overlaps > 0) issues.push({ level: "warn", text: "Ordering overlaps: " + obs.ordering_overlaps });
    if ((obs.ambiguous_connections || []).length > 0) {
      issues.push({ level: "warn", text: "Shared-cache ambiguous files: " + obs.ambiguous_connections.length });
    }
    if ((obs.wal_exclusive_no_shm || []).length > 0) {
      issues.push({ level: "warn", text: "WAL locking_mode=EXCLUSIVE (no -shm): " + obs.wal_exclusive_no_shm.length });
    }
    if (obs.trace_v2_replaced) issues.push({ level: "warn", text: "sqlite3_trace_v2 replaced suspected" });
    if (obs.ns_mismatch) issues.push({ level: "warn", text: "PID namespace mismatch" });
    if (obs.time_ns_drift) issues.push({ level: "warn", text: "Time namespace / clock drift" });
    if (!osCap.supported || osLimits.length > 0) {
      issues.push({
        level: osCap.supported ? "warn" : "warn",
        text: "OS lock capability (" + (osCap.platform || "unknown") + "): " + (osCap.granularity || "limited"),
      });
    }

    banner.className = "integrity-banner";
    if (issues.length === 0) {
      banner.classList.add("ok");
      banner.appendChild(
        el("div", { class: "integrity-row" }, [
          el("div", {}, [
            el("span", { class: "badge badge-ok", text: "Trace Integrity Verified" }),
            el("span", {
              class: "muted",
              text: "  0 dropped events · 0 blind windows · 0 model divergences · full OS lock visibility",
            }),
          ]),
          el("span", {
            class: "badge badge-muted mono",
            text: "os=" + (osCap.platform || "linux") + "/" + (osCap.granularity || "full_proc_locks"),
          }),
        ])
      );
      return;
    }

    const hasCrit = issues.some((i) => i.level === "crit");
    banner.classList.add(hasCrit ? "crit" : "warn");
    banner.appendChild(
      el("div", { class: "integrity-row" }, [
        el("span", {
          class: hasCrit ? "badge badge-critical" : "badge badge-warning",
          text: hasCrit ? "Trace Integrity Compromised" : "Reduced Observability Notice",
        }),
        el("span", {
          class: "muted",
          text: "Interpret blocker attribution with these explicit observability limits in mind.",
        }),
      ])
    );

    const chips = el("div", { class: "integrity-chips" });
    for (const iss of issues) {
      chips.appendChild(
        el("span", {
          class: iss.level === "crit" ? "badge badge-critical" : "badge badge-warning",
          text: iss.text,
        })
      );
    }
    banner.appendChild(chips);

    const allWarnings = [...(obs.warnings || []), ...osLimits];
    if (allWarnings.length > 0) {
      const ul = el("ul", { class: "integrity-warnings" });
      for (const w of allWarnings) {
        ul.appendChild(el("li", { text: w }));
      }
      banner.appendChild(ul);
    }
  }

  function populateFilterOptions() {
    const { report, timeline } = state.payload;
    const procSel = document.getElementById("filter-proc");
    const connSel = document.getElementById("filter-conn");
    const resSel = document.getElementById("filter-resource");

    clearNode(procSel);
    procSel.appendChild(el("option", { value: "", text: "All processes" }));
    for (const p of report.inputs.processes || []) {
      const lbl = p.proc_id + " (pid " + p.pid + (p.exe ? " · " + p.exe.split("/").pop() : "") + ")";
      procSel.appendChild(el("option", { value: p.proc_id, text: lbl }));
    }

    clearNode(connSel);
    connSel.appendChild(el("option", { value: "", text: "All connections" }));
    for (const c of timeline.connections || []) {
      const lbl = c.tag ? c.tag + " (" + c.key + ")" : c.key + " (pid " + c.pid + ")";
      connSel.appendChild(el("option", { value: c.key, text: lbl }));
    }

    const resources = new Set();
    for (const h of timeline.holds || []) {
      if (h.resource) resources.add(h.resource);
      if (h.level) resources.add(h.level);
    }
    for (const w of timeline.waits || []) {
      if (w.resource) resources.add(w.resource);
      if (w.level_req) resources.add(w.level_req);
    }
    clearNode(resSel);
    resSel.appendChild(el("option", { value: "", text: "All resources" }));
    for (const r of Array.from(resources).sort()) {
      resSel.appendChild(el("option", { value: r, text: r }));
    }
  }

  function timeMatches(startNs, endNs) {
    const tMin = state.payload.timeline.t_min_ns || 0;
    const relStart = nsToRelMs(startNs, tMin);
    const relEnd = nsToRelMs(endNs, tMin);
    if (state.filters.tFromMs !== null && relEnd < state.filters.tFromMs) return false;
    if (state.filters.tToMs !== null && relStart > state.filters.tToMs) return false;
    return true;
  }

  function connMatches(connKey, procId) {
    if (state.selectedNode && connKey !== state.selectedNode) return false;
    if (state.filters.conn && connKey !== state.filters.conn) return false;
    if (state.filters.proc && procId !== state.filters.proc) return false;
    return true;
  }

  function resourceMatches(resource, level) {
    const f = state.filters.resource;
    if (!f) return true;
    return resource === f || level === f;
  }

  function holdColor(level) {
    const u = String(level || "").toUpperCase();
    if (u.includes("EXCLUSIVE")) return "#f87171";
    if (u.includes("PENDING") || u.includes("RESERVED") || u.includes("WRITE") || u.includes("CKPT")) return "#f59e0b";
    return "#2dd4bf";
  }

  function renderTimeline() {
    const host = document.getElementById("timeline-container");
    clearNode(host);
    const tl = state.payload.timeline;
    const tMin = tl.t_min_ns || 0;
    const tMax = Math.max(tMin + 1_000_000, tl.t_max_ns || tMin + 1_000_000);
    const spanNs = tMax - tMin;

    const conns = (tl.connections || []).filter((c) => connMatches(c.key, c.proc_id));
    if (conns.length === 0) {
      host.appendChild(el("div", { class: "empty-state", text: "No connections match the current filters." }));
      return;
    }

    const holds = (tl.holds || []).filter(
      (h) => connMatches(h.conn_key, h.proc_id) && resourceMatches(h.resource, h.level) && timeMatches(h.start_ns, h.end_ns)
    );
    const waits = (tl.waits || []).filter(
      (w) => connMatches(w.conn_key, w.proc_id) && resourceMatches(w.resource, w.level_req) && timeMatches(w.start_ns, w.end_ns)
    );
    const invals = (tl.invalidations || []).filter((inv) => timeMatches(inv.start_ns, inv.end_ns));

    const labelW = 190;
    const basePlotW = Math.max(760, host.clientWidth - labelW - 24);
    const plotW = Math.round(basePlotW * state.zoom);
    const totalW = labelW + plotW + 24;
    const laneH = 42;
    const topH = 30;
    const totalH = topH + conns.length * laneH + 14;

    const xOf = (ns) => labelW + ((Math.max(tMin, Math.min(tMax, ns)) - tMin) / spanNs) * plotW;

    const svg = svgEl("svg", { width: totalW, height: totalH, viewBox: "0 0 " + totalW + " " + totalH });

    // Time ruler ticks
    const tickCount = Math.min(24, Math.max(6, Math.round(6 * state.zoom)));
    for (let i = 0; i <= tickCount; i++) {
      const frac = i / tickCount;
      const x = labelW + frac * plotW;
      const msVal = (frac * spanNs) / 1_000_000;
      svg.appendChild(svgEl("line", { x1: x, y1: topH - 6, x2: x, y2: totalH - 8, stroke: "#1f2a3d", "stroke-width": 1 }));
      const isLast = i === tickCount;
      svg.appendChild(
        svgEl(
          "text",
          {
            x: isLast ? x - 3 : x + 3,
            y: 18,
            "text-anchor": isLast ? "end" : "start",
            fill: "#8b9bb4",
            "font-size": 10,
            "font-family": "monospace",
          },
          msVal.toFixed(msVal >= 100 ? 0 : 1) + "ms"
        )
      );
    }

    const laneIdx = new Map();
    conns.forEach((c, idx) => {
      laneIdx.set(c.key, idx);
      const y = topH + idx * laneH;
      if (idx % 2 === 1) {
        svg.appendChild(svgEl("rect", { x: 0, y, width: totalW, height: laneH, fill: "rgba(255,255,255,0.015)" }));
      }
      svg.appendChild(svgEl("line", { x1: 0, y1: y + laneH, x2: totalW, y2: y + laneH, stroke: "#1a2333", "stroke-width": 1 }));
      const labelText = c.tag ? c.tag : c.key;
      const subText = "pid " + c.pid + (c.ambiguous ? " · AMBIG" : "");
      svg.appendChild(
        svgEl("text", { x: 10, y: y + 18, fill: "#e6edf7", "font-size": 12, "font-weight": 600 }, labelText.slice(0, 22))
      );
      svg.appendChild(
        svgEl("text", { x: 10, y: y + 32, fill: c.ambiguous ? "#fbbf24" : "#64748b", "font-size": 10, "font-family": "monospace" }, subText)
      );
    });

    // Lock hold bars
    for (const h of holds) {
      const idx = laneIdx.get(h.conn_key);
      if (idx === undefined) continue;
      const y = topH + idx * laneH + 7;
      const x1 = xOf(h.start_ns);
      const x2 = xOf(h.end_ns);
      const w = Math.max(3, x2 - x1);
      const rect = svgEl("rect", {
        x: x1,
        y,
        width: w,
        height: 15,
        rx: 3,
        fill: holdColor(h.level),
        "fill-opacity": 0.85,
        stroke: "#0b0f17",
        "stroke-width": 0.7,
        style: "cursor:pointer",
      });
      rect.addEventListener("mousemove", (evt) => {
        showTooltip(evt, "HOLD · " + h.resource + " (" + h.level + ")", [
          "Conn: " + (h.tag || h.conn_key) + " (pid " + h.pid + ")",
          "Duration: " + fmtMs(h.duration_ms),
          "Refs: " + h.start_ref + " → " + h.end_ref,
          h.sql ? "SQL: " + h.sql.slice(0, 90) : "",
        ]);
      });
      rect.addEventListener("mouseleave", hideTooltip);
      rect.addEventListener("click", () => {
        openDetailDrawer(
          "Lock Hold " + h.id + " — " + h.resource + " (" + h.level + ")",
          [
            ["Connection", (h.tag ? h.tag + " · " : "") + h.conn_key],
            ["Duration", fmtMs(h.duration_ms)],
            ["Start → End (ms)", nsToRelMs(h.start_ns, tMin).toFixed(2) + " → " + nsToRelMs(h.end_ns, tMin).toFixed(2)],
            ["Event Refs", h.start_ref + " → " + h.end_ref],
          ],
          h.sql,
          h.conn_key
        );
      });
      svg.appendChild(rect);
    }

    // Wait overlays
    for (const w of waits) {
      const idx = laneIdx.get(w.conn_key);
      if (idx === undefined) continue;
      const y = topH + idx * laneH + 24;
      const x1 = xOf(w.start_ns);
      const x2 = xOf(w.end_ns);
      const width = Math.max(5, x2 - x1);
      const rect = svgEl("rect", {
        x: x1,
        y,
        width,
        height: 11,
        rx: 2,
        fill: w.unexplained ? "#fbbf24" : "#f87171",
        stroke: "#fef2f2",
        "stroke-width": 0.9,
        style: "cursor:pointer",
      });
      const blkList = (w.blockers || []).map((b) => b.key + " (" + b.level + "/" + b.certainty + ")").join(", ") || "none";
      rect.addEventListener("mousemove", (evt) => {
        showTooltip(evt, "WAIT " + w.id + " · " + w.resource + " req=" + w.level_req, [
          "Conn: " + (w.tag || w.conn_key) + " · outcome=" + w.outcome,
          "Duration: " + fmtMs(w.duration_ms),
          "Blockers: " + blkList,
          w.sql ? "SQL: " + w.sql.slice(0, 90) : "",
        ]);
      });
      rect.addEventListener("mouseleave", hideTooltip);
      rect.addEventListener("click", () => {
        openDetailDrawer(
          "Wait " + w.id + " — " + w.resource + " (" + w.level_req + ")",
          [
            ["Waiter", (w.tag ? w.tag + " · " : "") + w.conn_key],
            ["Duration", fmtMs(w.duration_ms)],
            ["Outcome / Intent", w.outcome + " / " + w.intent],
            ["Blockers", blkList],
            ["Attempts", (w.attempts || []).slice(0, 6).join(", ") || "—"],
          ],
          w.sql,
          w.conn_key
        );
      });
      svg.appendChild(rect);
    }

    // Stale-snapshot invalidation markers (purple dashed vertical markers)
    for (const inv of invals) {
      const idx = laneIdx.get(inv.waiter);
      if (idx === undefined) continue;
      const x = xOf(inv.start_ns);
      const y = topH + idx * laneH;
      const marker = svgEl("g", { style: "cursor:pointer" }, [
        svgEl("line", { x1: x, y1: y + 3, x2: x, y2: y + laneH - 3, stroke: "#c084fc", "stroke-width": 2, "stroke-dasharray": "4,3" }),
        svgEl("circle", { cx: x, cy: y + laneH / 2, r: 4.5, fill: "#c084fc", stroke: "#0b0f17", "stroke-width": 1 }),
      ]);
      marker.addEventListener("mousemove", (evt) => {
        showTooltip(evt, "STALE SNAPSHOT (invalidated_by)", [
          "Victim: " + inv.waiter,
          "Invalidated by: " + inv.holder,
          "Resource: " + inv.resource + " (" + inv.certainty + ")",
          "Evidence: " + (inv.evidence || []).join(", "),
        ]);
      });
      marker.addEventListener("mouseleave", hideTooltip);
      svg.appendChild(marker);
    }

    host.appendChild(svg);
  }

  function renderGraph() {
    const host = document.getElementById("graph-container");
    clearNode(host);
    const report = state.payload.report;
    const edges = (report.edges || []).filter((e) => {
      if (state.filters.resource && e.resource !== state.filters.resource) return false;
      if (!timeMatches(e.start_ns, e.end_ns)) return false;
      if (state.filters.proc) {
        if (!e.waiter.startsWith(state.filters.proc) && !e.holder.startsWith(state.filters.proc)) return false;
      }
      if (state.filters.conn) {
        if (e.waiter !== state.filters.conn && e.holder !== state.filters.conn) return false;
      }
      return true;
    });

    if (edges.length === 0) {
      host.appendChild(el("div", { class: "empty-state", text: "No blocking or invalidation edges match current filters." }));
      return;
    }

    const connTagMap = new Map();
    for (const c of state.payload.timeline.connections || []) {
      connTagMap.set(c.key, c.tag || c.key);
    }

    const rootSet = new Set(report.summary.root_blockers || []);
    const nodesSet = new Set();
    const outMap = new Map();
    const inDeg = new Map();

    // Deduplicate visual edges by (waiter, holder, kind)
    const edgeMap = new Map();
    for (const e of edges) {
      nodesSet.add(e.waiter);
      nodesSet.add(e.holder);
      const k = e.waiter + "->" + e.holder + "|" + e.kind;
      if (!edgeMap.has(k)) {
        edgeMap.set(k, { ...e, count: 1 });
        if (!outMap.has(e.waiter)) outMap.set(e.waiter, []);
        outMap.get(e.waiter).push(e.holder);
        inDeg.set(e.holder, (inDeg.get(e.holder) || 0) + 1);
      } else {
        edgeMap.get(k).count += 1;
      }
    }

    // Layered left-to-right layout: waiters on left, root blockers on right
    const layer = new Map();
    for (const n of nodesSet) layer.set(n, 0);
    for (let iter = 0; iter < nodesSet.size; iter++) {
      for (const e of edgeMap.values()) {
        const cur = layer.get(e.holder) || 0;
        const cand = (layer.get(e.waiter) || 0) + 1;
        if (cand > cur && cand < 6) layer.set(e.holder, cand);
      }
    }

    const cols = new Map();
    for (const [n, col] of layer.entries()) {
      if (!cols.has(col)) cols.set(col, []);
      cols.get(col).push(n);
    }
    const maxCol = Math.max(...cols.keys());
    const maxRows = Math.max(...Array.from(cols.values()).map((arr) => arr.length));

    const colW = 210;
    const rowH = 86;
    const svgW = Math.max(480, (maxCol + 1) * colW + 40);
    const svgH = Math.max(260, maxRows * rowH + 50);

    const pos = new Map();
    for (const [col, arr] of cols.entries()) {
      arr.sort();
      const yOffset = (svgH - arr.length * rowH) / 2;
      arr.forEach((n, i) => {
        pos.set(n, { x: 105 + col * colW, y: yOffset + i * rowH + rowH / 2 });
      });
    }

    const svg = svgEl("svg", { width: svgW, height: svgH, viewBox: "0 0 " + svgW + " " + svgH });
    const defs = svgEl("defs", {}, [
      svgEl("marker", { id: "arrow-blocked", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, [
        svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: "#f87171" }),
      ]),
      svgEl("marker", { id: "arrow-inval", viewBox: "0 0 10 10", refX: 9, refY: 5, markerWidth: 7, markerHeight: 7, orient: "auto-start-reverse" }, [
        svgEl("path", { d: "M 0 1 L 10 5 L 0 9 z", fill: "#c084fc" }),
      ]),
    ]);
    svg.appendChild(defs);

    const nodeW = 148;
    const nodeH = 44;

    // Edges
    for (const e of edgeMap.values()) {
      const a = pos.get(e.waiter);
      const b = pos.get(e.holder);
      if (!a || !b) continue;
      const isInval = e.kind === "invalidated_by";
      const dx = b.x - a.x;
      const x1 = a.x + (dx >= 0 ? nodeW / 2 : -nodeW / 2);
      const x2 = b.x - (dx >= 0 ? nodeW / 2 + 4 : -nodeW / 2 - 4);
      const y1 = a.y;
      const y2 = b.y;
      const mx = (x1 + x2) / 2;
      const d = "M " + x1 + " " + y1 + " C " + mx + " " + y1 + ", " + mx + " " + y2 + ", " + x2 + " " + y2;

      const path = svgEl("path", {
        d,
        fill: "none",
        stroke: isInval ? "#c084fc" : "#f87171",
        "stroke-width": 2,
        "stroke-dasharray": isInval ? "6,4" : null,
        "marker-end": isInval ? "url(#arrow-inval)" : "url(#arrow-blocked)",
      });
      path.addEventListener("mousemove", (evt) => {
        showTooltip(evt, e.kind + " (" + e.certainty + ")", [
          "Waiter: " + e.waiter,
          "Holder: " + e.holder,
          "Resource: " + e.resource + " · occurrences=" + e.count,
        ]);
      });
      path.addEventListener("mouseleave", hideTooltip);
      svg.appendChild(path);
    }

    // Nodes
    for (const [n, pt] of pos.entries()) {
      const isRoot = rootSet.has(n);
      const isSelected = state.selectedNode === n;
      const g = svgEl("g", { style: "cursor:pointer" });

      if (isRoot) {
        g.appendChild(
          svgEl("rect", {
            x: pt.x - nodeW / 2 - 4,
            y: pt.y - nodeH / 2 - 4,
            width: nodeW + 8,
            height: nodeH + 8,
            rx: 11,
            fill: "none",
            stroke: "#fbbf24",
            "stroke-opacity": 0.55,
            "stroke-width": 2.5,
          })
        );
      }

      g.appendChild(
        svgEl("rect", {
          x: pt.x - nodeW / 2,
          y: pt.y - nodeH / 2,
          width: nodeW,
          height: nodeH,
          rx: 8,
          fill: isSelected ? "#1e3a5f" : "#182233",
          stroke: isSelected ? "#60a5fa" : isRoot ? "#fbbf24" : "#2c3b55",
          "stroke-width": isSelected || isRoot ? 2 : 1.2,
        })
      );

      const lbl = connTagMap.get(n) || n;
      g.appendChild(
        svgEl("text", { x: pt.x, y: pt.y - 3, "text-anchor": "middle", fill: "#e6edf7", "font-size": 12, "font-weight": 600 }, lbl.slice(0, 18))
      );
      g.appendChild(
        svgEl(
          "text",
          { x: pt.x, y: pt.y + 13, "text-anchor": "middle", fill: isRoot ? "#fbbf24" : "#8b9bb4", "font-size": 10, "font-family": "monospace" },
          isRoot ? "ROOT · " + n.slice(0, 14) : n.slice(0, 20)
        )
      );

      g.addEventListener("click", () => {
        state.selectedNode = state.selectedNode === n ? "" : n;
        renderAllDynamic();
      });
      svg.appendChild(g);
    }

    host.appendChild(svg);
  }

  function findingMatches(f) {
    if (state.filters.severity !== "all" && f.severity !== state.filters.severity) return false;
    const subjStr = JSON.stringify(f.subjects || {});
    if (state.selectedNode && !subjStr.includes(state.selectedNode)) return false;
    if (state.filters.conn && !subjStr.includes(state.filters.conn)) return false;
    if (state.filters.proc && !subjStr.includes(state.filters.proc)) return false;
    return true;
  }

  function renderFindings() {
    const host = document.getElementById("findings-list");
    clearNode(host);
    const all = state.payload.report.findings || [];
    const filtered = all.filter(findingMatches);
    document.getElementById("findings-count-sub").textContent =
      filtered.length + " of " + all.length + " findings shown";

    if (filtered.length === 0) {
      host.appendChild(
        el("div", {
          class: "empty-state",
          text: all.length === 0 ? "No contention findings (healthy workload)." : "No findings match current filters.",
        })
      );
      return;
    }

    filtered.forEach((f, idx) => {
      const card = el("article", { class: "finding-card" });
      const body = el("div", { class: idx === 0 ? "finding-body" : "finding-body hidden" });

      const sevClass =
        f.severity === "critical" ? "badge-critical" : f.severity === "warning" ? "badge-warning" : "badge-info";
      const conf = f.confidence || { level: "low", score: 0, factors: [] };
      const confClass =
        conf.level === "high" ? "badge-ok" : conf.level === "medium" ? "badge-warning" : "badge-critical";

      const headerBtn = el(
        "button",
        {
          type: "button",
          class: "finding-header",
          onClick: () => body.classList.toggle("hidden"),
        },
        [
          el("div", { class: "finding-top-row" }, [
            el("div", { class: "finding-title" }, [
              el("span", { class: "badge " + sevClass, text: (f.severity || "info").toUpperCase() }),
              el("span", { class: "mono", text: f.id }),
              el("span", { text: f.classification }),
            ]),
            el("div", { class: "chip-row" }, [
              el("span", { class: "badge " + confClass, text: conf.level + " " + Number(conf.score || 0).toFixed(2) }),
              el("span", { class: "badge badge-muted mono", text: fmtMs(f.wait_ms || 0) }),
            ]),
          ]),
          el("div", { class: "muted", text: f.explanation || "" }),
        ]
      );
      card.appendChild(headerBtn);

      // Confidence factor chips
      if ((conf.factors || []).length > 0) {
        const frow = el("div", { class: "chip-row" });
        for (const fac of conf.factors) {
          frow.appendChild(el("span", { class: "chip", text: fac }));
        }
        body.appendChild(el("div", {}, [el("div", { class: "sub-heading", text: "Confidence Factors" }), frow]));
      }

      // SQL block
      if (f.sql && f.sql.text) {
        body.appendChild(
          el("div", {}, [
            el("div", { class: "sub-heading", text: "SQL (" + (f.sql.ctx_level || "N") + ")" }),
            el("pre", { class: "sql-block", text: f.sql.text }),
          ])
        );
      }

      // Observed Facts
      if ((f.facts || []).length > 0) {
        const ul = el("ul", { class: "fact-list" });
        for (const fact of f.facts) {
          const chips = el("span", { class: "chip-row" });
          for (const evRef of fact.events || []) {
            chips.appendChild(el("span", { class: "chip", text: evRef }));
          }
          ul.appendChild(el("li", {}, [fact.text, chips]));
        }
        body.appendChild(el("div", {}, [el("div", { class: "sub-heading", text: "Observed Facts" }), ul]));
      }

      // Inferred Causes
      if ((f.inferences || []).length > 0) {
        const ul = el("ul", { class: "inf-list" });
        for (const inf of f.inferences) {
          const basis = (inf.basis || []).join(", ");
          ul.appendChild(
            el("li", {}, [
              el("span", { class: "badge badge-purple mono", text: inf.rule }),
              " " + inf.claim + (basis ? " (basis: " + basis + ")" : ""),
            ])
          );
        }
        body.appendChild(el("div", {}, [el("div", { class: "sub-heading", text: "Inferred Causes" }), ul]));
      }

      // Remediation
      if ((f.remediation || []).length > 0) {
        const ul = el("ul", { class: "rem-list" });
        for (const rem of f.remediation) {
          ul.appendChild(el("li", { text: rem }));
        }
        body.appendChild(el("div", {}, [el("div", { class: "sub-heading", text: "Remediation" }), ul]));
      }

      // Uncertainty Limits
      if ((f.limits || []).length > 0) {
        const lrow = el("div", { class: "chip-row" });
        for (const lim of f.limits) {
          lrow.appendChild(el("span", { class: "badge badge-warning", text: lim }));
        }
        body.appendChild(el("div", {}, [el("div", { class: "sub-heading", text: "Uncertainty Limits" }), lrow]));
      }

      card.appendChild(body);
      host.appendChild(card);
    });
  }

  function renderExplorerTables() {
    const procHost = document.getElementById("tab-processes");
    const connHost = document.getElementById("tab-connections");
    clearNode(procHost);
    clearNode(connHost);

    const procs = state.payload.report.inputs.processes || [];
    const pTable = el("table", {}, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Proc ID" }),
          el("th", { text: "PID" }),
          el("th", { text: "Mode" }),
          el("th", { text: "Exit Status" }),
          el("th", { text: "Events / Dropped" }),
          el("th", { text: "Executable" }),
        ]),
      ]),
      el(
        "tbody",
        {},
        procs.map((p) =>
          el("tr", {}, [
            el("td", { class: "mono", text: p.proc_id }),
            el("td", { class: "mono", text: String(p.pid) }),
            el("td", {}, [
              el("span", {
                class: p.instrumented ? "badge badge-ok" : "badge badge-warning",
                text: p.instrumented ? "instrumented" : "external",
              }),
            ]),
            el("td", {}, [
              el("span", {
                class: p.ended === "clean" ? "badge badge-ok" : "badge badge-warning",
                text: p.ended || "unknown",
              }),
            ]),
            el("td", { class: "mono", text: p.events_emitted + " / " + p.events_dropped }),
            el("td", { class: "mono", text: p.exe || "—" }),
          ])
        )
      ),
    ]);
    procHost.appendChild(el("div", { class: "table-wrap" }, [pTable]));

    const conns = state.payload.timeline.connections || [];
    const cTable = el("table", {}, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Connection" }),
          el("th", { text: "Tag" }),
          el("th", { text: "PID" }),
          el("th", { text: "DBs" }),
          el("th", { text: "Ambiguous" }),
          el("th", { text: "Holds" }),
          el("th", { text: "Waits" }),
          el("th", { text: "Total Wait" }),
        ]),
      ]),
      el(
        "tbody",
        {},
        conns.map((c) =>
          el("tr", {}, [
            el("td", { class: "mono", text: c.key }),
            el("td", { text: c.tag || "—" }),
            el("td", { class: "mono", text: String(c.pid) }),
            el("td", { class: "mono", text: (c.db_ids || []).join(", ") || "—" }),
            el("td", {}, [
              c.ambiguous
                ? el("span", { class: "badge badge-warning", text: "shared-cache" })
                : el("span", { class: "muted", text: "no" }),
            ]),
            el("td", { class: "mono", text: String(c.hold_count || 0) }),
            el("td", { class: "mono", text: String(c.wait_count || 0) }),
            el("td", { class: "mono", text: fmtMs(c.total_wait_ms || 0) }),
          ])
        )
      ),
    ]);
    connHost.appendChild(el("div", { class: "table-wrap" }, [cTable]));
  }

  async function loadEvents() {
    const p = state.eventsPage;
    const qs = new URLSearchParams({
      limit: String(p.limit),
      offset: String(p.offset),
      conn: p.conn,
      type: p.type,
    });
    const res = await fetch("/api/events?" + qs.toString());
    if (!res.ok) return;
    const data = await res.json();
    p.total = data.total || 0;

    const start = p.total === 0 ? 0 : p.offset + 1;
    const end = Math.min(p.total, p.offset + (data.events || []).length);
    document.getElementById("events-page-info").textContent = start + "–" + end + " of " + p.total;

    const host = document.getElementById("events-table-host");
    clearNode(host);
    const tMin = state.payload ? state.payload.timeline.t_min_ns : 0;

    const table = el("table", {}, [
      el("thead", {}, [
        el("tr", {}, [
          el("th", { text: "Ref" }),
          el("th", { text: "Rel ms" }),
          el("th", { text: "Conn" }),
          el("th", { text: "Type" }),
          el("th", { text: "Summary" }),
        ]),
      ]),
      el(
        "tbody",
        {},
        (data.events || []).map((ev) =>
          el("tr", {}, [
            el("td", { class: "mono", text: ev.ref }),
            el("td", { class: "mono", text: nsToRelMs(ev.ts, tMin).toFixed(3) }),
            el("td", { class: "mono", text: ev.conn_key || "—" }),
            el("td", {}, [el("span", { class: "chip", text: ev.t })]),
            el("td", { class: "mono", text: ev.summary || "" }),
          ])
        )
      ),
    ]);
    host.appendChild(el("div", { class: "table-wrap" }, [table]));
  }

  function activateTab(tabName) {
    document.querySelectorAll(".tab").forEach((btn) => {
      const active = btn.getAttribute("data-tab") === tabName;
      btn.classList.toggle("active", active);
      btn.setAttribute("aria-selected", active ? "true" : "false");
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === "tab-" + tabName);
    });
    if (tabName === "events") {
      loadEvents();
    }
  }

  function renderAllDynamic() {
    renderTimeline();
    renderGraph();
    renderFindings();
  }

  async function loadAll(forceReload) {
    const [healthRes, reportRes] = await Promise.all([
      fetch("/api/health"),
      fetch(forceReload ? "/api/report?reload=1" : "/api/report"),
    ]);
    state.health = await healthRes.json();
    state.payload = await reportRes.json();

    renderHeaderAndKpis();
    renderIntegrityBanner();
    populateFilterOptions();
    renderAllDynamic();
    renderExplorerTables();
  }

  function exportReportJson() {
    if (!state.payload || !state.payload.report) return;
    const blob = new Blob([JSON.stringify(state.payload.report, null, 2) + "\n"], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "lockscope-report.json";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  function bindControls() {
    document.getElementById("btn-reload").addEventListener("click", () => loadAll(true));
    document.getElementById("btn-export").addEventListener("click", exportReportJson);

    document.getElementById("filter-proc").addEventListener("change", (e) => {
      state.filters.proc = e.target.value;
      renderAllDynamic();
    });
    document.getElementById("filter-conn").addEventListener("change", (e) => {
      state.filters.conn = e.target.value;
      renderAllDynamic();
    });
    document.getElementById("filter-resource").addEventListener("change", (e) => {
      state.filters.resource = e.target.value;
      renderAllDynamic();
    });
    document.getElementById("filter-severity").addEventListener("change", (e) => {
      state.filters.severity = e.target.value;
      renderFindings();
    });
    document.getElementById("filter-t-from").addEventListener("input", (e) => {
      state.filters.tFromMs = e.target.value === "" ? null : Number(e.target.value);
      renderAllDynamic();
    });
    document.getElementById("filter-t-to").addEventListener("input", (e) => {
      state.filters.tToMs = e.target.value === "" ? null : Number(e.target.value);
      renderAllDynamic();
    });
    document.getElementById("btn-reset-filters").addEventListener("click", () => {
      state.selectedNode = "";
      state.filters = { proc: "", conn: "", resource: "", severity: "all", tFromMs: null, tToMs: null };
      document.getElementById("filter-proc").value = "";
      document.getElementById("filter-conn").value = "";
      document.getElementById("filter-resource").value = "";
      document.getElementById("filter-severity").value = "all";
      document.getElementById("filter-t-from").value = "";
      document.getElementById("filter-t-to").value = "";
      renderAllDynamic();
    });

    const zoomInput = document.getElementById("timeline-zoom");
    zoomInput.addEventListener("input", (e) => {
      state.zoom = Number(e.target.value) || 1;
      document.getElementById("timeline-zoom-val").textContent = state.zoom + "×";
      renderTimeline();
    });

    document.querySelectorAll(".tab").forEach((btn) => {
      btn.addEventListener("click", () => activateTab(btn.getAttribute("data-tab")));
    });

    document.getElementById("btn-events-search").addEventListener("click", () => {
      state.eventsPage.conn = document.getElementById("events-conn-input").value;
      state.eventsPage.type = document.getElementById("events-type-input").value;
      state.eventsPage.offset = 0;
      loadEvents();
    });
    document.getElementById("btn-events-prev").addEventListener("click", () => {
      state.eventsPage.offset = Math.max(0, state.eventsPage.offset - state.eventsPage.limit);
      loadEvents();
    });
    document.getElementById("btn-events-next").addEventListener("click", () => {
      if (state.eventsPage.offset + state.eventsPage.limit < state.eventsPage.total) {
        state.eventsPage.offset += state.eventsPage.limit;
        loadEvents();
      }
    });
  }

  document.addEventListener("DOMContentLoaded", () => {
    bindControls();
    loadAll(false).catch((err) => {
      const banner = document.getElementById("integrity-banner");
      clearNode(banner);
      banner.className = "integrity-banner crit";
      banner.appendChild(el("div", { text: "Failed to load LockScope report: " + String(err) }));
    });
  });
})();
