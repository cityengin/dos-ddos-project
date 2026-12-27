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
        if (Array.isArray(msg.timeseries)) seedTimeseries(msg.timeseries);
        if (Array.isArray(msg.attackHistory)) seedHistory(msg.attackHistory);
        break;
      case "defense_status": if (msg.active !== undefined) updateDefenseUI(msg.active); break;
      case "detector": setPill("pill-detector", !!msg.up, msg.up ? "Online" : "Offline"); break;
      case "metric": onMetric(msg.data); break;
      case "event": appendEvent(msg.data, true); break;
      case "health": onHealth(msg); break;
      case "sim_status": updateSimUI(msg); break;
      case "clear_logs": $("log-list").innerHTML = ""; break;
      case "sysmetric": onSysMetric(msg.data); break;
      case "history_add": addHistoryRow(msg.data, true); break;
      case "series": onSeries(msg); break;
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
      // L7/HTTP la ACK-nang (ACK chiem phan dang ke tong goi); ICMP flood co pps cao nhung
      // ACK chi o muc nen -> roi xuong nhanh Volumetric/ICMP (L3). Truoc day "ACK>0" bat nham ICMP.
      else if ((d.ack || 0) >= Math.max(5, (d.pps || 0) * 0.2)) atk = "HTTP Flood (L7)";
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

  // ====== 6 do thi chuoi thoi gian (uPlot) ======
  const TS_MAX = 3600;
  const TS_KEYS = ["rxMbps", "txMbps", "pktIn", "pktOut", "blocked", "cpu", "latency"];
  const TS = { t: [] };
  TS_KEYS.forEach((k) => { TS[k] = []; });

  const CHART_DEFS = [
    { id: "uw-rx",   series: [{ key: "rxMbps",  label: "Mb/s",   color: "#eab308", dec: 1, fill: true }] },
    { id: "uw-tx",   series: [{ key: "txMbps",  label: "Mb/s",   color: "#39b776", dec: 1, fill: true }] },
    { id: "uw-pin",  series: [{ key: "pktIn",   label: "pkts/s", color: "#5b9dff", dec: 0, fill: true },
                             { key: "blocked",  label: "đã chặn", color: "#e5565b", dec: 0, fill: false }] },
    { id: "uw-pout", series: [{ key: "pktOut",  label: "pkts/s", color: "#39b776", dec: 0, fill: true }] },
    { id: "uw-cpu",  series: [{ key: "cpu",     label: "%",      color: "#5b9dff", dec: 1, fill: true }] },
    { id: "uw-lat",  series: [{ key: "latency", label: "ms",     color: "#a78bfa", dec: 0, fill: true }] },
  ];
  const charts = [];
  let rangeMode = "live";  // 'live' | 'frozen'
  let rangeWidth = 120;    // so giay hien thi khi Live
  let frozen = null;       // {series, episode} khi xem lai 1 dot

  function fmtNum(v, dec) { return v == null ? "--" : (dec > 0 ? v.toFixed(dec) : Math.round(v).toLocaleString()); }

  function uAxis(isX) {
    return {
      stroke: "#70757e",
      grid: { stroke: "rgba(255,255,255,0.05)", width: 1 },
      ticks: { stroke: "rgba(255,255,255,0.06)", width: 1 },
      font: "11px JetBrains Mono, monospace",
      size: isX ? 32 : 46,
    };
  }

  function buildCharts() {
    if (typeof uPlot === "undefined") { console.warn("uPlot chua nap"); return; }
    CHART_DEFS.forEach((def) => {
      const el = $(def.id);
      if (!el) return;
      const series = [{}];
      def.series.forEach((s) => series.push({
        label: s.label, stroke: s.color, width: 1.7, points: { show: false },
        fill: s.fill ? hexA(s.color, 0.13) : undefined,
        value: (u, v) => fmtNum(v, s.dec),
      }));
      const opts = {
        width: el.clientWidth || 320,
        height: 150,
        cursor: { sync: { key: "soc" }, points: { size: 4 } },
        legend: { show: def.series.length > 1 },
        scales: { x: { time: true } },
        axes: [uAxis(true), uAxis(false)],
        series,
      };
      const u = new uPlot(opts, [[], ...def.series.map(() => [])], el);
      charts.push({ u, def, el });
    });
    window.addEventListener("resize", resizeCharts);
  }

  let resizeTO = null;
  function resizeCharts() {
    clearTimeout(resizeTO);
    resizeTO = setTimeout(() => {
      charts.forEach((c) => c.u.setSize({ width: c.el.clientWidth || 320, height: 150 }));
    }, 120);
  }

  function liveData(def) { return [TS.t, ...def.series.map((s) => TS[s.key])]; }
  function frozenData(def, s) {
    return [s.map((p) => p.t), ...def.series.map((sr) => s.map((p) => (p[sr.key] == null ? null : p[sr.key])))];
  }

  function refreshCharts() {
    if (!charts.length) return;
    if (rangeMode === "frozen" && frozen) {
      const s = frozen.series;
      const xmin = s.length ? s[0].t : 0, xmax = s.length ? s[s.length - 1].t : xmin + 1;
      charts.forEach((c) => { c.u.setData(frozenData(c.def, s)); c.u.setScale("x", { min: xmin, max: xmax }); });
    } else {
      const last = TS.t.length ? TS.t[TS.t.length - 1] : Math.floor(Date.now() / 1000);
      charts.forEach((c) => { c.u.setData(liveData(c.def)); c.u.setScale("x", { min: last - rangeWidth, max: last }); });
    }
  }

  function pushPoint(p) {
    TS.t.push(p.t);
    TS_KEYS.forEach((k) => TS[k].push(p[k] == null ? null : p[k]));
    if (TS.t.length > TS_MAX) { TS.t.shift(); TS_KEYS.forEach((k) => TS[k].shift()); }
  }
  function seedTimeseries(arr) { arr.forEach(pushPoint); if (rangeMode === "live") refreshCharts(); }
  function onSysMetric(p) { if (!p) return; pushPoint(p); if (rangeMode === "live") refreshCharts(); }

  (function initRangeBar() {
    const bar = $("range-bar");
    if (!bar) return;
    bar.querySelectorAll(".range-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        rangeMode = "live"; frozen = null;
        rangeWidth = btn.dataset.range === "live" ? 120 : parseInt(btn.dataset.range, 10);
        bar.querySelectorAll(".range-btn").forEach((b) => b.classList.toggle("active", b === btn));
        document.querySelectorAll(".hist-row.sel").forEach((r) => r.classList.remove("sel"));
        $("range-frozen").style.display = "none";
        const sub = $("charts-sub");
        if (sub) sub.textContent = `Live · cửa sổ ${rangeWidth >= 3600 ? "1 giờ" : rangeWidth >= 60 ? rangeWidth / 60 + " phút" : rangeWidth + "s"} · lấy mẫu 1s`;
        refreshCharts();
      });
    });
    const back = $("btn-back-live");
    if (back) back.addEventListener("click", () => {
      rangeMode = "live"; frozen = null;
      document.querySelectorAll(".hist-row.sel").forEach((r) => r.classList.remove("sel"));
      $("range-frozen").style.display = "none";
      const live = bar.querySelector('.range-btn[data-range="live"]');
      bar.querySelectorAll(".range-btn").forEach((b) => b.classList.toggle("active", b === live));
      refreshCharts();
    });
  })();

  // ====== Lich su tan cong ======
  function fmtDur(s) { s = Math.round(s || 0); return s >= 60 ? `${Math.floor(s / 60)}m${s % 60 ? (s % 60) + "s" : ""}` : `${s}s`; }

  function histRow(e) {
    const row = document.createElement("div");
    row.className = "hist-row " + (e.verdict === "DDoS" ? "ddos" : "dos");
    row.dataset.id = e.id;
    const chip = e.verdict === "DDoS" ? "crit" : "warn";
    row.innerHTML = `
      <span class="mono">${e.startTime || "--"}</span>
      <span class="mono">${fmtDur(e.durationS)}</span>
      <span><span class="verdict-chip ${chip}">${e.verdict || "?"}</span><span class="htype"></span></span>
      <span class="mono">${(e.peakPps || 0).toLocaleString()}</span>
      <span class="mono">${(e.peakMbps || 0).toFixed(1)}</span>
      <span class="mono">${(e.maxNsrc || 0).toLocaleString()}</span>
      <span class="mono htopip"></span>
      <span class="mono">${(e.blockedTotal || 0).toLocaleString()}</span>`;
    row.querySelector(".htype").textContent = e.type || "—";
    row.querySelector(".htopip").textContent = e.topSrc ? e.topSrc.ip : "—";
    row.addEventListener("click", () => {
      document.querySelectorAll(".hist-row.sel").forEach((r) => r.classList.remove("sel"));
      row.classList.add("sel");
      if (ws && ws.readyState === 1) ws.send(JSON.stringify({ action: "get_series", id: e.id }));
    });
    return row;
  }
  function addHistoryRow(e, prepend) {
    const list = $("history-list");
    if (!list) return;
    const empty = $("history-empty");
    if (empty) empty.style.display = "none";
    const row = histRow(e);
    if (prepend && list.firstChild) list.insertBefore(row, list.firstChild);
    else list.appendChild(row);
    const c = $("history-count");
    if (c) c.textContent = `${list.querySelectorAll(".hist-row").length} đợt`;
  }
  function seedHistory(arr) {
    const list = $("history-list");
    if (!list) return;
    list.querySelectorAll(".hist-row").forEach((r) => r.remove());
    const empty = $("history-empty");
    if (empty) empty.style.display = arr.length ? "none" : "";
    arr.forEach((e) => addHistoryRow(e, false));
  }
  function onSeries(msg) {
    if (!msg || !Array.isArray(msg.series)) return;
    frozen = { series: msg.series, episode: msg.episode };
    rangeMode = "frozen";
    const bar = $("range-bar");
    if (bar) bar.querySelectorAll(".range-btn").forEach((b) => b.classList.remove("active"));
    const fz = $("range-frozen");
    if (fz) {
      fz.style.display = "inline-flex";
      const lbl = $("range-frozen-label");
      if (lbl && msg.episode) lbl.textContent = `Sự kiện ${msg.episode.verdict} lúc ${msg.episode.startTime} (${fmtDur(msg.episode.durationS)})`;
    }
    refreshCharts();
  }

  buildCharts();
  connect();
})();
