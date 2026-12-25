(() => {
  const POS = {
    dns: [220, 60], http: [540, 60],
    r1: [250, 170], r2: [510, 170],
    r3: [250, 295], r4: [510, 295],
    "client-a": [95, 330], "client-b": [665, 330],
  };
  const STATE = {
    autoPoll: true, timer: null, filter: "all", selectedId: null,
    selectedNode: null, feedTab: "probes", lastNodes: [], lastTelemetry: null,
  };
  const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => (
    { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]
  ));
  const fmtTime = (iso) => (iso ? iso.replace("T", " ").slice(11, 19) : "–");
  const statusColor = (s) => (s === "down" ? "#ef4444" : s === "degraded" ? "#f59e0b" : "#22c55e");

  async function api(url, opts = {}) {
    const res = await fetch(url, opts);
    if (!res.ok) {
      let detail = res.statusText;
      try { detail = (await res.json()).detail || detail; } catch {}
      throw new Error(detail);
    }
    return res.json();
  }

  function renderTopo(topo) {
    STATE.lastNodes = topo.nodes || [];
    const svg = document.getElementById("topo-svg");
    const pos = {};
    STATE.lastNodes.forEach((n, i) => {
      pos[n.name] = POS[n.name] || [120 + (i % 4) * 170, 80 + Math.floor(i / 4) * 140];
    });
    let out = "";
    for (const l of topo.links || []) {
      const a = pos[l.source], b = pos[l.target];
      if (!a || !b) continue;
      const stroke = l.status === "down" ? "#ef4444" : l.kind === "service" ? "#475569" : "#334155";
      const dash = l.kind === "service" ? 'stroke-dasharray="5 5"' : l.status === "down" ? 'stroke-dasharray="7 4"' : "";
      const w = l.status === "down" ? 3.5 : l.kind === "mesh" ? 2.6 : 1.8;
      out += `<line x1="${a[0]}" y1="${a[1]}" x2="${b[0]}" y2="${b[1]}" stroke="${stroke}" stroke-width="${w}" ${dash} />`;
    }
    for (const n of STATE.lastNodes) {
      const [x, y] = pos[n.name];
      const fill = n.role === "router" ? "#1e293b" : "#111827";
      const ring = statusColor(n.status);
      const isRca = n.rca_rank !== null && n.rca_rank <= 3;
      const r = n.role === "router" ? 27 : 22;
      if (isRca) {
        out += `<circle cx="${x}" cy="${y}" r="${r + 8}" fill="none" stroke="${n.rca_rank === 1 ? "#f43f5e" : "#fb923c"}" stroke-width="2.5" stroke-dasharray="${n.rca_rank === 1 ? "none" : "4 3"}" opacity="0.95" />`;
      }
      out += `<g class="topo-node" data-name="${esc(n.name)}" style="cursor:pointer;">`;
      out += `<circle cx="${x}" cy="${y}" r="${r}" fill="${fill}" stroke="${ring}" stroke-width="3" />`;
      out += `<text x="${x}" y="${y + 4}" text-anchor="middle" fill="#e6ecff" font-size="12" font-weight="700">${esc(n.name)}</text>`;
      out += `<text x="${x}" y="${y + r + 15}" text-anchor="middle" fill="#93a2c8" font-size="10">${esc(n.role === "router" ? `OSPF:${n.ospf_full}` : n.role)}</text>`;
      if (isRca) {
        out += `<rect x="${x + r - 6}" y="${y - r - 10}" rx="8" width="44" height="17" fill="${n.rca_rank === 1 ? "#e11d48" : "#c2410c"}" />`;
        out += `<text x="${x + r + 16}" y="${y - r + 2}" text-anchor="middle" fill="#fff" font-size="9.5" font-weight="700">#${n.rca_rank} ${Number(n.rca_score).toFixed(1)}</text>`;
      }
      out += `</g>`;
    }
    svg.innerHTML = out;
    svg.querySelectorAll(".topo-node").forEach((g) => {
      g.addEventListener("click", () => {
        STATE.selectedNode = g.dataset.name;
        renderInspector();
      });
    });
    const badge = document.getElementById("topo-badge");
    if (topo.active_incident_id) {
      badge.className = "pill crit";
      badge.textContent = `Incident #${topo.active_incident_id}: ${topo.active_incident_class || "active"}`;
    } else {
      badge.className = "pill ok";
      badge.textContent = "All nodes clear";
    }
    renderInspector();
  }

  function renderInspector() {
    const box = document.getElementById("node-inspector");
    if (!STATE.selectedNode) return;
    const n = STATE.lastNodes.find((x) => x.name === STATE.selectedNode);
    if (!n) return;
    const terms = Object.entries(n.rca_terms || {}).map(([k, v]) => `${k}=${v}`).join(", ");
    box.innerHTML = `<strong>${esc(n.name)}</strong> (${esc(n.role)}) &middot; status: <span class="pill ${n.status === "up" ? "ok" : n.status === "down" ? "crit" : "warning"}">${esc(n.status)}</span>` +
      (n.router_id ? ` &middot; RID <span class="mono">${esc(n.router_id)}</span> &middot; OSPF Full: ${n.ospf_full}` : "") +
      (n.interfaces_down?.length ? ` &middot; down ifs: <span class="err-text">${esc(n.interfaces_down.join(", "))}</span>` : "") +
      (n.rca_rank ? `<br/>RCA Rank <strong>#${n.rca_rank}</strong> score=${n.rca_score} (${esc(terms)})` : "");
  }

  function renderIncidents(list) {
    const box = document.getElementById("inc-list");
    if (!list.length) {
      box.innerHTML = `<div class="sub">No incidents match "${esc(STATE.filter)}".</div>`;
      return;
    }
    if (STATE.selectedId === null || !list.some((i) => i.id === STATE.selectedId)) {
      STATE.selectedId = list[0].id;
    }
    box.innerHTML = list.map((i) => `
      <div class="inc-row ${i.id === STATE.selectedId ? "selected" : ""}" data-id="${i.id}">
        <div>
          <strong>#${i.id} ${esc(i.predicted_class || "fault")}</strong>
          <div class="sub">${fmtTime(i.opened_at)} &middot; top: <strong>${esc(i.top_candidate || "–")}</strong> (${i.top_score ?? "–"}) &middot; ev:${i.evidence_count}</div>
        </div>
        <div style="display:flex;gap:4px;align-items:center;">
          <span class="pill ${esc(i.severity)}">${esc(i.severity)}</span>
          <span class="pill ${esc(i.status)}">${esc(i.status)}</span>
        </div>
      </div>
    `).join("");
    box.querySelectorAll(".inc-row").forEach((el) => {
      el.addEventListener("click", () => {
        STATE.selectedId = Number(el.dataset.id);
        renderIncidents(list);
        loadDetail(STATE.selectedId);
      });
    });
  }

  async function loadDetail(id) {
    if (!id) return;
    const d = await api(`/api/incidents/${id}`);
    document.getElementById("inc-detail-head").innerHTML =
      `<strong>#${d.id}</strong> &middot; <span class="pill ${esc(d.status)}">${esc(d.status)}</span> ` +
      `<span class="pill ${esc(d.severity)}">${esc(d.severity)}</span> &middot; conf ${d.confidence != null ? (d.confidence * 100).toFixed(0) + "%" : "–"}` +
      (d.closed_at ? ` &middot; closed ${fmtTime(d.closed_at)}` : "");
    const maxScore = Math.max(...(d.candidates || []).map((c) => c.score), 1);
    document.getElementById("inc-candidates").innerHTML = (d.candidates || []).slice(0, 5).map((c) => {
      const terms = Object.entries(c.term_breakdown || {}).map(([k, v]) => `${k}: ${v}`).join(" | ");
      return `<div class="bar-row"><span class="mono">#${c.rank} ${esc(c.device_name)}</span>` +
        `<div class="bar-track"><div class="bar-fill" style="width:${Math.round((c.score / maxScore) * 100)}%"></div></div>` +
        `<span class="mono">${Number(c.score).toFixed(1)}</span></div><div class="terms">${esc(terms)}</div>`;
    }).join("") || `<div class="sub">No RCA candidates recorded.</div>`;

    const allowed = new Set(d.allowed_transitions || []);
    document.querySelectorAll(".ops-btns button").forEach((btn) => {
      btn.disabled = !allowed.has(btn.dataset.tx);
    });

    const items = [];
    for (const t of d.transitions || []) {
      items.push(`<div class="tl-item"><span class="mono">${fmtTime(t.transitioned_at)}</span> <strong>[${esc(t.actor)}]</strong> ${esc(t.from_status || "new")} &rarr; <strong>${esc(t.to_status)}</strong> ${esc(t.note || "")}</div>`);
    }
    for (const p of (d.probes || []).slice(0, 10)) {
      items.push(`<div class="tl-item"><span class="mono">${fmtTime(p.observed_at)}</span> <span class="${p.success ? "ok-text" : "err-text"}">${esc(p.protocol.toUpperCase())} ${p.success ? "OK" : "FAIL"}</span> ${esc(p.source)} &rarr; ${esc(p.target)} ${esc(p.error_type || (p.rtt_ms != null ? p.rtt_ms.toFixed(1) + "ms" : ""))}</div>`);
    }
    for (const e of (d.events || []).slice(0, 10)) {
      items.push(`<div class="tl-item"><span class="mono">${fmtTime(e.observed_at)}</span> <strong>${esc(e.device)}/${esc(e.facility)}</strong> [${esc(e.severity)}] ${esc(e.message)}</div>`);
    }
    document.getElementById("inc-timeline").innerHTML = items.join("") || `<div class="sub">No evidence attached.</div>`;
  }

  function renderTelemetry() {
    const t = STATE.lastTelemetry;
    const box = document.getElementById("telemetry-body");
    if (!t) return;
    if (STATE.feedTab === "probes") {
      box.innerHTML = `<table><thead><tr><th>Time</th><th>Source</th><th>Proto</th><th>Target</th><th>Status</th><th>RTT / Err</th></tr></thead><tbody>` +
        t.probes.map((p) => `<tr><td class="mono">${fmtTime(p.observed_at)}</td><td>${esc(p.source)}</td><td class="mono">${esc(p.protocol)}</td><td class="mono">${esc(p.target)}</td>` +
          `<td class="${p.success ? "ok-text" : "err-text"}">${p.success ? "OK" : "FAIL"}</td><td class="mono">${esc(p.error_type || (p.rtt_ms != null ? p.rtt_ms.toFixed(1) + " ms" : "–"))}</td></tr>`).join("") +
        `</tbody></table>`;
    } else {
      box.innerHTML = `<table><thead><tr><th>Time</th><th>Device</th><th>Sev</th><th>Facility</th><th>Message</th></tr></thead><tbody>` +
        t.events.map((e) => `<tr><td class="mono">${fmtTime(e.observed_at)}</td><td>${esc(e.device)}</td><td>${esc(e.severity)}</td><td>${esc(e.facility)}</td><td>${esc(e.message)}</td></tr>`).join("") +
        `</tbody></table>`;
    }
  }

  function renderScorecard(data) {
    const box = document.getElementById("scorecard-body");
    const m = data.models?.[0];
    if (!m) { box.innerHTML = `<div class="sub">No trained model found.</div>`; return; }
    const best = m.metrics?.best_model || m.metrics?.algorithm;
    const res = m.metrics?.candidates?.[best];
    document.getElementById("scorecard-sub").textContent = `${m.version} (${best || "model"})`;
    if (!res) { box.innerHTML = `<div class="sub">No candidate metrics found for ${esc(m.version)}.</div>`; return; }
    const labels = res.labels || [];
    let html = `<table><thead><tr><th>Class</th><th>Prec</th><th>Rec</th><th>F1</th><th>Support</th></tr></thead><tbody>` +
      labels.map((lbl) => {
        const r = res.report?.[lbl] || {};
        return `<tr><td class="mono">${esc(lbl)}</td><td>${Number(r.precision ?? 0).toFixed(2)}</td><td>${Number(r.recall ?? 0).toFixed(2)}</td><td><strong>${Number(r["f1-score"] ?? 0).toFixed(2)}</strong></td><td>${r.support ?? 0}</td></tr>`;
      }).join("") + `</tbody></table>`;
    if (res.confusion_matrix) {
      html += `<div class="sub" style="margin:8px 0 4px;">Validation Confusion Matrix (rows=true, cols=pred)</div><table class="cm-table"><thead><tr><th></th>` +
        labels.map((l) => `<th>${esc(l.slice(0, 4))}</th>`).join("") + `</tr></thead><tbody>` +
        res.confusion_matrix.map((row, rIdx) => `<tr><th class="mono">${esc(labels[rIdx].slice(0, 6))}</th>` +
          row.map((val, cIdx) => `<td class="${val > 0 ? (rIdx === cIdx ? "cm-hit" : "cm-miss") : ""}">${val}</td>`).join("") + `</tr>`).join("") +
        `</tbody></table>`;
    }
    box.innerHTML = html;
  }

  async function refreshAll() {
    try {
      const [h, topo, incs, tel, mods] = await Promise.all([
        api("/api/health"), api("/api/topology"),
        api(`/api/incidents?status=${encodeURIComponent(STATE.filter)}`),
        api("/api/telemetry/recent?limit=25"), api("/api/models"),
      ]);
      document.getElementById("conn-pill").className = "pill ok";
      document.getElementById("conn-pill").textContent = "Live";
      document.getElementById("brand-dot").className = h.incidents_active > 0 ? "brand-dot alert" : "brand-dot";
      document.getElementById("kpi-active").textContent = h.incidents_active;
      document.getElementById("kpi-total").textContent = `${h.incidents_total} total`;
      document.getElementById("kpi-routers").textContent = `${h.reporting_routers}/${h.router_count}`;
      document.getElementById("kpi-ifdown").textContent = `${h.interfaces_down} ifaces down`;
      document.getElementById("kpi-ospf").textContent = h.ospf_full_total;
      if (h.latest_prediction) {
        const cls = h.latest_prediction.predicted_class;
        const p = h.latest_prediction.probabilities?.[cls];
        document.getElementById("kpi-pred").textContent = cls;
        document.getElementById("kpi-pred-conf").textContent = `${p != null ? (p * 100).toFixed(0) + "% conf" : ""} @ ${fmtTime(h.latest_prediction.window_start)}`;
      }
      if (h.model) {
        document.getElementById("kpi-f1").textContent = h.model.macro_f1 != null ? Number(h.model.macro_f1).toFixed(4) : "–";
        document.getElementById("kpi-model-ver").textContent = h.model.version;
        document.getElementById("model-pill").textContent = `Model: ${h.model.version}`;
      }
      const banner = document.getElementById("active-banner");
      if (h.active_incident_id) {
        banner.className = "banner active";
        document.getElementById("banner-text").innerHTML = `<strong>Active Incident #${h.active_incident_id}</strong> (${esc(h.active_incident_status)}) — Probe-verified recovery gating active.`;
      } else {
        banner.className = "banner";
        document.getElementById("banner-text").textContent = "All clear — no active incidents. Inject a fault to see live detection, RCA ranking, and recovery verification.";
      }
      renderTopo(topo);
      renderIncidents(incs.incidents || []);
      if (STATE.selectedId) await loadDetail(STATE.selectedId);
      STATE.lastTelemetry = tel;
      renderTelemetry();
      renderScorecard(mods);
    } catch (err) {
      document.getElementById("conn-pill").className = "pill crit";
      document.getElementById("conn-pill").textContent = `Err: ${err.message.slice(0, 28)}`;
    }
  }

  document.querySelectorAll(".filter-btn").forEach((b) => {
    b.addEventListener("click", () => {
      document.querySelectorAll(".filter-btn").forEach((x) => x.classList.remove("active"));
      b.classList.add("active");
      STATE.filter = b.dataset.filter;
      refreshAll();
    });
  });
  document.getElementById("tab-probes").addEventListener("click", (e) => {
    STATE.feedTab = "probes"; e.target.classList.add("active");
    document.getElementById("tab-events").classList.remove("active"); renderTelemetry();
  });
  document.getElementById("tab-events").addEventListener("click", (e) => {
    STATE.feedTab = "events"; e.target.classList.add("active");
    document.getElementById("tab-probes").classList.remove("active"); renderTelemetry();
  });
  document.querySelectorAll(".ops-btns button").forEach((btn) => {
    btn.addEventListener("click", async () => {
      if (!STATE.selectedId) return;
      const note = document.getElementById("op-note").value.trim();
      const msg = document.getElementById("op-msg");
      try {
        await api(`/api/incidents/${STATE.selectedId}/transition`, {
          method: "POST", headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ to_status: btn.dataset.tx, actor: "operator", note: note || null }),
        });
        document.getElementById("op-note").value = "";
        msg.textContent = `Transitioned #${STATE.selectedId} -> ${btn.dataset.tx}`;
        await refreshAll();
      } catch (err) { msg.textContent = `Error: ${err.message}`; }
    });
  });
  document.getElementById("btn-refresh").addEventListener("click", refreshAll);
  const pollBtn = document.getElementById("toggle-poll");
  pollBtn.addEventListener("click", () => {
    STATE.autoPoll = !STATE.autoPoll;
    pollBtn.textContent = `Auto 3s: ${STATE.autoPoll ? "ON" : "OFF"}`;
    pollBtn.classList.toggle("active", STATE.autoPoll);
    if (STATE.autoPoll) STATE.timer = setInterval(refreshAll, 3000);
    else clearInterval(STATE.timer);
  });

  refreshAll();
  STATE.timer = setInterval(refreshAll, 3000);
})();
