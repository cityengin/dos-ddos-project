(() => {
  "use strict";

  const $ = (id) => document.getElementById(id);

  // ---- bang mau khop voi token trong style.css (canvas khong doc duoc bien CSS truc tiep) ----
  const COL = {
    accent: "#5b9dff",
    red: "#e5565b",
    muted: "#6b7079",
    grid: "rgba(255,255,255,0.05)",
    faint: "rgba(255,255,255,0.03)",
  };

  const HISTORY_LEN = 60;
  // 11 dac trung: key, ten hien thi, don vi, so chu so thap phan
  const METRICS = [
    { key: "pps",           name: "Tổng gói",   unit: "pkts/s", dec: 0 },
    { key: "syn",           name: "SYN",        unit: "syn/s",  dec: 0 },
    { key: "ack",           name: "ACK",        unit: "ack/s",  dec: 0 },
    { key: "udp",           name: "UDP",        unit: "udp/s",  dec: 0 },
    { key: "dns",           name: "DNS (53)",   unit: "dns/s",  dec: 0 },
    { key: "h_src",         name: "H(src)",     unit: "bits",   dec: 2 },
    { key: "h_dport",       name: "H(dport)",   unit: "bits",   dec: 2 },
    { key: "n_src",         name: "Nguồn IP",   unit: "IP",     dec: 0 },
    { key: "syn_ratio",     name: "SYN / gói",  unit: "",       dec: 2 },
    { key: "ack_syn_ratio", name: "ACK / SYN",  unit: "",       dec: 2 },
    { key: "rate_per_src",  name: "pps / nguồn",unit: "",       dec: 1 },
  ];

  const history = {};
  METRICS.forEach((m) => { history[m.key] = new Array(HISTORY_LEN).fill(0); });

  let lastTriggered = false;

  // ---- dung bang dac trung mot lan ----
  (function buildFeatureTable() {
    const root = $("feat-table");
    if (!root) return;
    root.innerHTML = METRICS.map((m) => `
      <div class="feat-row" role="row">
        <span class="feat-name">${m.name}</span>
        <canvas class="feat-spark" id="fc-${m.key}"></canvas>
        <span class="feat-val mono" id="fv-${m.key}">0</span>
      </div>`).join("");
  })();

  // ---------- WebSocket ----------
  let ws = null;
  function connect() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${location.host}`);
    ws.onopen = () => setPill("pill-ws", true, "Connected");
    ws.onclose = () => {
      setPill("pill-ws", false, "Disconnected");
      setPill("pill-detector", false, "Offline");
      setTimeout(connect, 2000);
    };
    ws.onerror = () => setPill("pill-ws", false, "Error");
    ws.onmessage = (evt) => {
      try { handleMessage(JSON.parse(evt.data)); }
      catch (e) { console.error("parse", e); }
    };
  }

  function setPill(id, on, text) {
    const el = $(id);
    if (!el) return;
    el.classList.toggle("on", !!on);
    el.classList.toggle("off", !on);
    const t = el.querySelector(".status-text");
    if (t && text) t.textContent = text;
  }

  function handleMessage(msg) {
    switch (msg.type) {
      case "snapshot":
        setPill("pill-detector", !!msg.detectorOnline, msg.detectorOnline ? "Online" : "Standby");
        if (msg.defenseActive !== undefined) updateDefenseUI(msg.defenseActive);
        if (msg.health) onHealth(msg.health);
        if (Array.isArray(msg.events)) {
          $("log-list").innerHTML = "";
          msg.events.forEach((e) => appendEvent(e, false));
        }
        if (Array.isArray(msg.history)) msg.history.forEach(onMetric);
        break;
      case "defense_status": if (msg.active !== undefined) updateDefenseUI(msg.active); break;
      case "detector": setPill("pill-detector", !!msg.up, msg.up ? "Online" : "Offline"); break;
      case "metric": onMetric(msg.data); break;
      case "event": appendEvent(msg.data, true); break;
      case "health": onHealth(msg); break;
      case "sim_status": updateSimUI(msg); break;
      case "clear_logs": $("log-list").innerHTML = ""; break;
    }
  }

  // ---------- nhan 1 cua so do ----------
  function onMetric(d) {
    setPill("pill-detector", true, "Active");

    METRICS.forEach((m) => {
      let v = d[m.key];
      if (v === undefined || v === null) {
        if (m.key === "syn_ratio") v = (d.syn || 0) / Math.max(d.pps || 0, 1);
        else if (m.key === "ack_syn_ratio") v = (d.ack || 0) / Math.max(d.syn || 0, 1);
        else if (m.key === "rate_per_src") v = (d.pps || 0) / Math.max(d.n_src || 0, 1);
        else v = 0;
      }
      v = Number(v);
      const arr = history[m.key];
      arr.push(v);
      if (arr.length > HISTORY_LEN) arr.shift();

      const fv = $("fv-" + m.key);
      if (fv) fv.textContent = m.dec > 0 ? v.toFixed(m.dec) : Math.round(v).toLocaleString();
    });

    updateVerdict(d);
    updateSources(d);
    render();
  }

  // ---------- verdict + tiles ----------
  function updateVerdict(d) {
    const banner = $("main-verdict-banner");
    const triggered = !!d.triggered;
    const verdict = triggered ? (d.verdict || "DoS") : "BENIGN";
    const ddos = verdict === "DDoS";
    lastTriggered = triggered;

    let atk = d.attackType;
    if (!atk) {
      if (d.syn_flood) atk = "SYN Flood (L4)";
      else if (d.dns_amp) atk = "DNS Amplification";
      else if (d.udp_flood) atk = "UDP Flood (L4)";
      else if ((d.ack || 0) > 0 || (d.syn || 0) > 0) atk = "HTTP Flood (L7)";
      else if (triggered) atk = "Volumetric / ICMP (L3)";
    }

    if (!triggered) {
      banner.className = "verdict safe";
      $("verdict-primary-text").textContent = "BENIGN";
      $("verdict-attack-type").textContent = "An toàn · không phát hiện tấn công";
      $("verdict-desc-text").textContent = "Lưu lượng trong ngưỡng bình thường. Không có hành vi bất thường.";
      $("verdict-icon").innerHTML = ICON_SHIELD_OK;
      setTile("rule-val", "BENIGN", "");
      $("source-table-title").textContent = "Nguồn lưu lượng hoạt động";
    } else {
      banner.className = "verdict " + (ddos ? "crit" : "warn");
      $("verdict-primary-text").textContent = verdict;
      $("verdict-attack-type").textContent = atk || "Threat";
      $("verdict-desc-text").textContent = ddos
        ? `Tấn công phân tán (DDoS) từ ${(d.n_src || 0).toLocaleString()} nguồn khác nhau.`
        : "Tấn công tập trung (DoS) từ một nguồn.";
      $("verdict-icon").innerHTML = ICON_ALERT;
      setTile("rule-val", verdict + (atk ? ` · ${atk.split(" ")[0]}` : ""), ddos ? "crit" : "warn");
      $("source-table-title").textContent = "Địa chỉ IP tấn công";
    }

    // ML
    const mlVal = $("ml-val");
    if (d.ml_verdict) {
      setTile("ml-val", d.ml_verdict, d.ml_verdict === "DDoS" ? "crit" : d.ml_verdict === "DoS" ? "warn" : "");
      $("ml-conf").textContent = d.ml_conf != null ? `Confidence ${Math.round(d.ml_conf * 100)}%` : "Active";
    } else {
      mlVal.textContent = "Standby";
      mlVal.className = "tile-val muted";
      $("ml-conf").textContent = "chưa nạp model";
    }

    $("nsrc-val").textContent = (d.n_src || 0).toLocaleString();
    $("entropy-sub").textContent = `H(src) ${(d.h_src || 0).toFixed(2)} · H(dst) ${(d.h_dport || 0).toFixed(2)}`;

    if (d.thr_pps !== undefined) $("rule-sub").textContent = `pps ≥ ${d.thr_pps}  hoặc  syn ≥ ${d.thr_syn}`;

    if (d.block_active !== undefined) updateDefenseUI(d.block_active);
    const bPps = d.blocked_pps || 0, bSrc = d.blocked_src || 0;
    const bv = $("blocked-val");
    bv.innerHTML = `${Math.round(bPps).toLocaleString()} <span class="unit">drop/s</span>`;
    bv.className = "tile-val mono" + (bPps > 0 ? " crit" : "");
    const bs = $("blocked-sub");
    if (defenseActive) bs.textContent = (bPps > 0 || bSrc > 0) ? `đang drop ${Math.round(bPps).toLocaleString()} pps · ${bSrc} nguồn` : "Bật · XDP_DROP";
    else bs.textContent = "Tắt · chỉ phát hiện";
  }

  function setTile(id, text, level) {
    const el = $(id);
    if (!el) return;
    el.textContent = text;
    el.className = "tile-val" + (id === "nsrc-val" || id === "blocked-val" ? " mono" : "") + (level ? " " + level : "");
  }

  // ---------- danh sach nguon ----------
  function updateSources(d) {
    const list = $("attacker-table-body");
    const total = Math.max(d.pps || 0, 1);
    const top = d.top_sources || [];
    const n = d.n_src || 0;
    $("active-ip-count").textContent = `${n.toLocaleString()} IP`;

    const spoof = $("spoof-banner");
    if (n > 10) {
      spoof.style.display = "flex";
      $("spoof-banner-text").textContent = `Phân tán cao: ${n.toLocaleString()} IP nguồn ngẫu nhiên trong cửa sổ. Hiển thị top nguồn lớn nhất.`;
    } else spoof.style.display = "none";

    if (!top.length) {
      list.innerHTML = `<div class="src-empty">Chưa có nguồn nào đáng chú ý.</div>`;
      return;
    }

    list.innerHTML = "";
    top.forEach((s, i) => {
      const pps = s.pps || 0;
      const pct = Math.min(100, Math.round((pps / total) * 100));
      const suspect = d.triggered && pps >= 20;
      const row = document.createElement("div");
      row.className = "src-row" + (suspect ? " hot" : "");
      row.innerHTML = `
        <span class="src-rank mono">${i + 1}</span>
        <span class="src-ip mono"></span>
        <span class="src-rate mono">${pps.toLocaleString()}</span>
        <span class="src-share"><span class="share-track"><span class="share-fill" style="width:${pct}%"></span></span><span class="share-pct mono">${pct}%</span></span>`;
      row.querySelector(".src-ip").textContent = s.ip;
      list.appendChild(row);
    });
  }

  // ---------- nhat ky ----------
  function appendEvent(evt, prepend) {
    const list = $("log-list");
    if (!list) return;
    const item = document.createElement("div");
    item.className = `log-item ${evt.level || "info"}`;
    const time = document.createElement("span");
    time.className = "log-time mono";
    time.textContent = evt.time || new Date().toLocaleTimeString();
    const body = document.createElement("div");
    body.className = "log-body";
    const title = document.createElement("div");
    title.className = "log-title";
    title.textContent = evt.title || "Event";
    const detail = document.createElement("div");
    detail.className = "log-detail";
    detail.textContent = evt.detail || "";
    body.append(title, detail);
    item.append(time, body);
    if (prepend && list.firstChild) list.insertBefore(item, list.firstChild);
    else list.appendChild(item);
    while (list.children.length > 100) list.removeChild(list.lastChild);
  }

  $("btn-clear-logs").addEventListener("click", () => {
    $("log-list").innerHTML = "";
    if (ws && ws.readyState === 1) ws.send(JSON.stringify({ action: "clear_logs" }));
  });

  // ---------- health ----------
  function onHealth(msg) {
    const badge = $("health-status"), ms = $("health-ms");
    if (!badge) return;
    if (msg.ok) {
      badge.className = "health-badge up";
      badge.textContent = `UP ${msg.status}`;
      ms.textContent = msg.ms != null ? `${msg.ms} ms` : "OK";
    } else {
      badge.className = "health-badge down";
      badge.textContent = msg.status === "ERR" ? "DOWN" : `ERR ${msg.status}`;
      ms.textContent = msg.ms ? `${msg.ms} ms` : "—";
    }
  }

  // ---------- ve ----------
  function render() {
    renderMain(history.pps, history.syn, lastTriggered);
    METRICS.forEach((m) => renderMini("fc-" + m.key, history[m.key]));
  }

  function dpr(canvas) {
    const r = window.devicePixelRatio || 1;
    const rect = canvas.getBoundingClientRect();
    const w = Math.max(1, Math.round(rect.width));
    const h = Math.max(1, Math.round(rect.height));
    if (canvas.width !== w * r || canvas.height !== h * r) {
      canvas.width = w * r; canvas.height = h * r;
    }
    const ctx = canvas.getContext("2d");
    ctx.setTransform(r, 0, 0, r, 0, 0);
    ctx.clearRect(0, 0, w, h);
    return { ctx, w, h };
  }

  function line(ctx, data, x0, y0, plotW, plotH, maxVal, color, width) {
    const max = maxVal || Math.max(...data, 1);
    ctx.beginPath();
    data.forEach((v, i) => {
      const x = x0 + (i / (HISTORY_LEN - 1)) * plotW;
      const y = y0 + plotH - (v / max) * plotH;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.strokeStyle = color;
    ctx.lineWidth = width;
    ctx.lineJoin = "round";
    ctx.stroke();
  }

  function renderMain(pps, syn, triggered) {
    const c = $("chart-main");
    if (!c) return;
    const { ctx, w, h } = dpr(c);
    const padL = 10, padR = 10, padT = 12, padB = 12;
    const plotW = w - padL - padR, plotH = h - padT - padB;
    const max = Math.max(...pps, ...syn, 1);

    // grid
    ctx.strokeStyle = COL.grid; ctx.lineWidth = 1;
    for (let i = 0; i <= 4; i++) {
      const y = padT + (plotH / 4) * i;
      ctx.beginPath(); ctx.moveTo(padL, y); ctx.lineTo(w - padR, y); ctx.stroke();
    }

    const accent = triggered ? COL.red : COL.accent;

    // fill under pps
    ctx.beginPath();
    pps.forEach((v, i) => {
      const x = padL + (i / (HISTORY_LEN - 1)) * plotW;
      const y = padT + plotH - (v / max) * plotH;
      i ? ctx.lineTo(x, y) : ctx.moveTo(x, y);
    });
    ctx.lineTo(w - padR, padT + plotH); ctx.lineTo(padL, padT + plotH); ctx.closePath();
    const g = ctx.createLinearGradient(0, padT, 0, padT + plotH);
    g.addColorStop(0, hexA(accent, 0.18)); g.addColorStop(1, hexA(accent, 0));
    ctx.fillStyle = g; ctx.fill();

    // syn (muted) then pps (accent)
    line(ctx, syn, padL, padT, plotW, plotH, max, COL.muted, 1.2);
    line(ctx, pps, padL, padT, plotW, plotH, max, accent, 2);

    // last point
    const lx = padL + plotW, ly = padT + plotH - (pps[pps.length - 1] / max) * plotH;
    ctx.beginPath(); ctx.arc(lx, ly, 2.6, 0, 6.3); ctx.fillStyle = accent; ctx.fill();

    const arr = pps;
    $("val-pps").textContent = Math.round(arr[arr.length - 1]).toLocaleString();
    const mx = Math.max(...arr), av = arr.reduce((a, b) => a + b, 0) / arr.length;
    $("stats-pps").textContent = `max ${Math.round(mx).toLocaleString()} · avg ${Math.round(av).toLocaleString()}`;
  }

  function renderMini(id, data) {
    const c = $(id);
    if (!c) return;
    const { ctx, w, h } = dpr(c);
    const max = Math.max(...data, 1);
    const padT = 4, padB = 4, plotH = h - padT - padB;
    line(ctx, data, 0, padT, w, plotH, max, COL.muted, 1.1);
  }

  function hexA(hex, a) {
    hex = hex.replace("#", "");
    const r = parseInt(hex.slice(0, 2), 16), g = parseInt(hex.slice(2, 4), 16), b = parseInt(hex.slice(4, 6), 16);
    return `rgba(${r},${g},${b},${a})`;
  }

  window.addEventListener("resize", render);

  // ---------- sim ----------
  function updateSimUI(data) {
    if (!data) return;
    const btn = $("btn-sim-toggle"), txt = $("sim-text");
    if (!btn) return;
    if (data.running) {
      btn.classList.add("on");
      const u = data.activeUsers || data.targetUsers || 20;
      txt.textContent = `Users ~${u}`;
    } else {
      btn.classList.remove("on");
      txt.textContent = "Users off";
    }
  }
  $("btn-sim-toggle").addEventListener("click", () => {
    fetch("/api/sim/toggle", { method: "POST" }).then((r) => r.json())
      .then((res) => { if (res && res.running !== undefined) updateSimUI({ running: res.running }); })
      .catch(() => {});
  });
  fetch("/api/sim/status").then((r) => r.json()).then(updateSimUI).catch(() => {});

  // ---------- defense ----------
  let defenseActive = false;
  function updateDefenseUI(active) {
    defenseActive = !!active;
    const input = $("defense-toggle-input"), pill = $("defense-toggle-pill"), badge = $("defense-badge"), box = $("mitigation-box");
    if (input) input.checked = defenseActive;
    if (pill) pill.classList.toggle("active", defenseActive);
    if (box) box.classList.toggle("active", defenseActive);
    if (badge) { badge.textContent = defenseActive ? "Bật" : "Tắt"; badge.className = "defense-badge " + (defenseActive ? "on" : "off"); }
    if (!defenseActive) { const bs = $("blocked-sub"); if (bs) bs.textContent = "Tắt · chỉ phát hiện"; }
  }
  function toggleDefense(force) {
    const next = typeof force === "boolean" ? force : !defenseActive;
    updateDefenseUI(next);
    if (ws && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ action: "toggle_defense", enabled: next }));
    fetch("/api/defense/toggle", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ active: next }) })
      .then((r) => r.json()).then((res) => { if (res && res.active !== undefined) updateDefenseUI(res.active); }).catch(() => {});
  }
  $("defense-toggle-input").addEventListener("change", (e) => { e.stopPropagation(); toggleDefense(e.target.checked); });
  $("mitigation-box").addEventListener("click", () => toggleDefense());
  fetch("/api/defense/status").then((r) => r.json()).then((res) => { if (res && res.active !== undefined) updateDefenseUI(res.active); }).catch(() => {});

  // ---------- icons ----------
  const ICON_SHIELD_OK = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M22 11.08V12a10 10 0 1 1-5.93-9.14"/><polyline points="22 4 12 14.01 9 11.01"/></svg>`;
  const ICON_ALERT = `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round"><path d="M10.29 3.86 1.82 18a2 2 0 0 0 1.71 3h16.94a2 2 0 0 0 1.71-3L13.71 3.86a2 2 0 0 0-3.42 0z"/><line x1="12" y1="9" x2="12" y2="13"/><line x1="12" y1="17" x2="12.01" y2="17"/></svg>`;

  connect();
})();
