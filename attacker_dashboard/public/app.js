(function () {
  "use strict";
  const $ = (id) => document.getElementById(id);

  const ICON_PLAY = `<svg class="btn-ico" viewBox="0 0 24 24" fill="currentColor"><path d="M8 5v14l11-7z"/></svg>`;
  const ICON_STOP = `<svg class="btn-ico" viewBox="0 0 24 24" fill="currentColor"><rect x="6" y="6" width="12" height="12" rx="2"/></svg>`;

  // Ten hien thi ngan cho tung ma kich ban
  const NAMES = {
    SYN_DOS: "SYN · DoS 1 nguồn",
    SYN_DDOS: "SYN spoof · DDoS 6 nguồn",
    UDP_DOS: "UDP · DoS 1 nguồn",
    UDP_DDOS: "UDP spoof · DDoS 6 nguồn",
    ICMP_DDOS: "ICMP · DDoS 6 nguồn",
    HTTP_DDOS: "HTTP L7 · DDoS 6 nguồn",
    DNS: "DNS amplification",
  };

  let activeScenario = null;
  let intensity = localStorage.getItem("pbl3_intensity") === "paced" ? "paced" : "max";
  let timerInterval = null;
  let startTime = null;

  const inputTarget = $("input-target");
  const inputPort = $("input-port");
  const inputReflector = $("input-reflector");
  const inputPps = $("input-pps");

  if (localStorage.getItem("pbl3_target_ip")) inputTarget.value = localStorage.getItem("pbl3_target_ip");
  if (localStorage.getItem("pbl3_target_port")) inputPort.value = localStorage.getItem("pbl3_target_port");
  if (localStorage.getItem("pbl3_reflector_ip")) inputReflector.value = localStorage.getItem("pbl3_reflector_ip");

  function saveInputs() {
    localStorage.setItem("pbl3_target_ip", inputTarget.value.trim());
    localStorage.setItem("pbl3_target_port", inputPort.value.trim());
    localStorage.setItem("pbl3_reflector_ip", inputReflector.value.trim());
  }

  // dat nhan mac dinh cho cac nut kich ban
  function idleLabel() { return `${ICON_PLAY}<span>Phát tải</span>`; }
  document.querySelectorAll(".btn-scenario").forEach((b) => { b.innerHTML = idleLabel(); });

  // Cong tac cuong do Paced / Max
  function applyIntensity() {
    document.querySelectorAll("#intensity-seg .seg-btn").forEach((b) => {
      b.classList.toggle("active", b.getAttribute("data-intensity") === intensity);
    });
    // pps chi dung o che do Paced -> lam mo khi Max
    const ppsField = inputPps.closest(".field");
    if (ppsField) ppsField.classList.toggle("dim", intensity === "max");
  }
  document.querySelectorAll("#intensity-seg .seg-btn").forEach((b) => {
    b.addEventListener("click", () => {
      intensity = b.getAttribute("data-intensity") === "paced" ? "paced" : "max";
      localStorage.setItem("pbl3_intensity", intensity);
      applyIntensity();
    });
  });
  applyIntensity();

  // 1. WebSocket
  let ws = null;
  function connectWs() {
    const proto = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${proto}//${location.host}`);
    ws.onmessage = (evt) => { try { handleWs(JSON.parse(evt.data)); } catch (e) {} };
    ws.onclose = () => setTimeout(connectWs, 2000);
  }
  function handleWs(msg) {
    if (msg.type === "init") {
      if (msg.data.logs) { $("console-box").innerHTML = ""; msg.data.logs.forEach(appendLog); }
      applyStatus(msg.data.scenario);
    } else if (msg.type === "status") {
      applyStatus(msg.data.scenario);
    } else if (msg.type === "log") {
      appendLog(msg.data);
    }
  }

  // 2. Pre-flight check
  $("btn-check-target").addEventListener("click", async () => {
    saveInputs();
    const target = inputTarget.value.trim();
    const port = inputPort.value.trim() || 80;
    if (!target) { alert("Vui lòng nhập IP máy nạn nhân."); return; }

    const btn = $("btn-check-target");
    btn.disabled = true;
    btn.querySelector("span").textContent = "Đang kiểm tra...";

    const banner = $("check-result-banner");
    const bPing = $("badge-ping"), bHttp = $("badge-http"), msg = $("check-result-msg");
    const pill = $("target-pill"), pillText = $("target-pill-text");
    banner.style.display = "flex";
    bPing.className = "res-badge"; bPing.textContent = "Ping ...";
    bHttp.className = "res-badge"; bHttp.textContent = "HTTP ...";
    msg.textContent = "Đang gửi gói thăm dò...";

    try {
      const res = await fetch("/api/check", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ target, port }) });
      const data = await res.json();
      btn.disabled = false; btn.querySelector("span").textContent = "Kiểm tra kết nối";
      if (!data.ok && data.error) { msg.textContent = `Lỗi: ${data.error}`; return; }

      if (data.ping && data.ping.ok) { bPing.className = "res-badge ok"; bPing.textContent = `Ping ${data.ping.ms} ms`; }
      else { bPing.className = "res-badge bad"; bPing.textContent = "Ping lỗi"; }

      if (data.http && data.http.ok) { bHttp.className = "res-badge ok"; bHttp.textContent = `HTTP ${data.http.code} · ${data.http.ms} ms`; }
      else { bHttp.className = "res-badge bad"; bHttp.textContent = data.http.error ? `HTTP: ${data.http.error}` : "HTTP lỗi"; }

      if (data.ping.ok && data.http.ok) {
        msg.textContent = `Sẵn sàng: ${target}:${port} phản hồi tốt. Có thể bắt đầu các kịch bản bên dưới.`;
        setChip(pill, "on"); pillText.textContent = `Target: ${target} · UP 200`;
      } else if (data.ping.ok && !data.http.ok) {
        msg.textContent = `Cảnh báo: mạng thông (ping OK) nhưng web server cổng ${port} không phản hồi. Kiểm tra Nginx trên Victim.`;
        setChip(pill, "warn"); pillText.textContent = `Target: ${target} · web down`;
      } else {
        msg.textContent = `Không tới được ${target}. Kiểm tra kết nối mạng hoặc địa chỉ IP.`;
        setChip(pill, "off"); pillText.textContent = `Target: ${target} · unreachable`;
      }
    } catch (e) {
      btn.disabled = false; btn.querySelector("span").textContent = "Kiểm tra kết nối";
      msg.textContent = `Lỗi kết nối máy chủ: ${e.message}`;
    }
  });

  function setChip(el, state) { el.className = "chip " + state; }

  // 3. Scenario buttons
  document.querySelectorAll(".btn-scenario").forEach((btn) => {
    btn.addEventListener("click", () => {
      const scen = btn.getAttribute("data-scenario");
      if (activeScenario && activeScenario.name === scen) { stopAttack(); return; }
      startAttack(scen);
    });
  });

  async function startAttack(scenario) {
    saveInputs();
    const target = inputTarget.value.trim();
    const port = parseInt(inputPort.value.trim() || 80, 10);
    const reflector = inputReflector.value.trim() || "172.30.0.30";
    const pps = parseInt(inputPps.value.trim() || 200, 10);
    if (!target) { alert("Vui lòng nhập IP máy nạn nhân trước khi kích hoạt."); inputTarget.focus(); return; }
    try {
      const res = await fetch("/api/attack/start", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ scenario, intensity, target, port, reflector, pps }),
      });
      const data = await res.json();
      if (!data.ok) alert("Lỗi: " + (data.error || "Không thể khởi chạy kịch bản"));
    } catch (e) { alert("Lỗi kết nối máy chủ điều khiển: " + e.message); }
  }

  $("btn-stop-all").addEventListener("click", stopAttack);
  async function stopAttack() { try { await fetch("/api/attack/stop", { method: "POST" }); } catch (e) {} }

  // 5. Apply status
  function applyStatus(scen) {
    activeScenario = scen;
    const attackPill = $("attack-pill"), attackText = $("attack-pill-text"), timer = $("running-timer");

    document.querySelectorAll(".scen").forEach((card) => {
      card.classList.remove("active");
      const b = card.querySelector(".btn-scenario");
      if (b) b.innerHTML = idleLabel();
    });

    if (scen) {
      setChip(attackPill, "live");
      const lv = scen.intensity === "paced" ? `paced ${scen.pps} pps` : "max";
      attackText.textContent = `${NAMES[scen.name] || scen.name} · ${lv}`;
      const card = $(`card-scen-${scen.name}`);
      if (card) {
        card.classList.add("active");
        const b = card.querySelector(".btn-scenario");
        if (b) b.innerHTML = `${ICON_STOP}<span>Đang phát · nhấn để dừng</span>`;
      }
      timer.style.display = "inline-flex";
      startTime = scen.startTime || Date.now();
      if (!timerInterval) timerInterval = setInterval(updateTimer, 1000);
      updateTimer();
    } else {
      setChip(attackPill, "off");
      attackText.textContent = "IDLE";
      timer.style.display = "none";
      if (timerInterval) { clearInterval(timerInterval); timerInterval = null; }
    }
  }

  function updateTimer() {
    if (!startTime) return;
    const e = Math.floor((Date.now() - startTime) / 1000);
    $("timer-text").textContent = `${String(Math.floor(e / 60)).padStart(2, "0")}:${String(e % 60).padStart(2, "0")}`;
  }

  // 6. Logging
  function appendLog(item) {
    const box = $("console-box");
    const div = document.createElement("div");
    div.className = `log-line ${item.level || "info"}`;
    const t = document.createElement("span");
    t.className = "log-time mono";
    t.textContent = `[${item.time}]`;
    div.appendChild(t);
    div.appendChild(document.createTextNode(" " + (item.msg || "")));
    box.appendChild(div);
    box.scrollTop = box.scrollHeight;
  }
  $("btn-clear-log").addEventListener("click", () => { $("console-box").innerHTML = ""; });

  connectWs();
})();
