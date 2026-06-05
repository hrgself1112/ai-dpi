const charts = {};

async function getJSON(url) {
  const response = await fetch(url);
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.json();
}

async function postJSON(url) {
  const response = await fetch(url, { method: "POST" });
  if (!response.ok) throw new Error(`${url}: ${response.status}`);
  return response.json();
}

function setActionStatus(message, kind = "ok") {
  const element = document.getElementById("action-status");
  if (!element) return;
  element.textContent = message;
  element.classList.remove("d-none", "status-ok", "status-error");
  element.classList.add(kind === "error" ? "status-error" : "status-ok");
}

function setBusy(ids, busy) {
  ids.forEach(id => {
    const element = document.getElementById(id);
    if (element) element.disabled = busy;
  });
}

function number(value) {
  return new Intl.NumberFormat().format(value || 0);
}

function pct(value) {
  return `${Number(value || 0).toFixed(1)}%`;
}

function severityBadge(value) {
  const key = String(value || "low").toLowerCase();
  return `<span class="badge badge-severity-${key}">${value}</span>`;
}

function chart(id, type, labels, datasets, options = {}) {
  const element = document.getElementById(id);
  if (!element) return;
  if (charts[id]) charts[id].destroy();
  charts[id] = new Chart(element, {
    type,
    data: { labels, datasets },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      plugins: { legend: { display: type !== "line" } },
      scales: type === "doughnut" ? {} : { y: { beginAtZero: true } },
      ...options,
    },
  });
}

async function refreshDashboard() {
  const stats = await getJSON("/api/dashboard/stats");
  document.getElementById("metric-packets").textContent = number(stats.packets_captured);
  document.getElementById("metric-flows").textContent = number(stats.active_flows);
  document.getElementById("metric-threats").textContent = number(stats.threat_count);
  document.getElementById("metric-anomalies").textContent = number(stats.anomaly_count);
  document.getElementById("metric-accuracy").textContent = pct(stats.model_accuracy);
  document.getElementById("metric-model").textContent = stats.active_model;

  const protocols = await getJSON("/api/dashboard/protocol-distribution");
  chart("protocolChart", "doughnut", protocols.map(x => x.label), [{
    data: protocols.map(x => x.value),
    backgroundColor: ["#1769aa", "#027a48", "#b54708", "#7c3aed", "#b42318"],
  }]);

  const traffic = await getJSON("/api/dashboard/traffic-timeline");
  chart("trafficChart", "line", traffic.map(x => x.bucket), [{
    label: "Packets",
    data: traffic.map(x => x.packets),
    borderColor: "#1769aa",
    backgroundColor: "rgba(23,105,170,0.12)",
    fill: true,
    tension: 0.25,
  }]);

  const threats = await getJSON("/api/dashboard/threat-timeline");
  chart("threatChart", "bar", threats.map(x => x.bucket), [{
    label: "Threats",
    data: threats.map(x => x.threats),
    backgroundColor: "#b42318",
  }]);

  const anomalies = await getJSON("/api/dashboard/anomaly-trend");
  chart("anomalyChart", "line", anomalies.map(x => x.bucket), [{
    label: "Anomalies",
    data: anomalies.map(x => x.anomalies),
    borderColor: "#b54708",
    backgroundColor: "rgba(181,71,8,0.12)",
    fill: true,
    tension: 0.25,
  }]);
}

async function loadDemoData() {
  setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], true);
  setActionStatus("Loading demo traffic...");
  try {
    const result = await postJSON("/api/demo/load");
    await refreshDashboard();
    setActionStatus(
      `Loaded ${number(result.packets_loaded)} packets, rebuilt ${number(result.flows_rebuilt)} flows, created ${number(result.threats_created)} threats and ${number(result.anomalies_created)} anomalies.`
    );
  } catch (error) {
    setActionStatus(error.message, "error");
  } finally {
    setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], false);
  }
}

async function runPipeline() {
  setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], true);
  setActionStatus("Running detection pipeline...");
  try {
    const result = await postJSON("/api/demo/run-pipeline");
    await refreshDashboard();
    setActionStatus(
      `Rebuilt ${number(result.flows_rebuilt)} flows, classified ${number(result.flows_classified)} flows, created ${number(result.threats_created)} threats and ${number(result.anomalies_created)} anomalies.`
    );
  } catch (error) {
    setActionStatus(error.message, "error");
  } finally {
    setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], false);
  }
}

async function uploadPcap(event) {
  event.preventDefault();
  const input = document.getElementById("pcap-file");
  if (!input || !input.files || !input.files.length) {
    setActionStatus("Choose a PCAP file first.", "error");
    return;
  }

  setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], true);
  setActionStatus("Uploading PCAP...");
  try {
    const formData = new FormData();
    formData.append("file", input.files[0]);
    const response = await fetch("/capture/upload-pcap", {
      method: "POST",
      body: formData,
    });
    if (!response.ok) throw new Error(`/capture/upload-pcap: ${response.status}`);
    const result = await response.json();
    input.value = "";
    await refreshDashboard();
    setActionStatus(
      `Stored ${number(result.stored_packets)} packets from ${result.filename || "PCAP"} and rebuilt ${number(result.flows_rebuilt)} flows.`
    );
  } catch (error) {
    setActionStatus(error.message, "error");
  } finally {
    setBusy(["load-demo-btn", "run-pipeline-btn", "upload-pcap-btn"], false);
  }
}

async function loadTraffic() {
  const flows = await getJSON("/flows?limit=250");
  document.getElementById("flows-table").innerHTML = flows.map(flow => `
    <tr>
      <td>${flow.source_ip}:${flow.source_port || ""}</td>
      <td>${flow.destination_ip}:${flow.destination_port || ""}</td>
      <td>${flow.protocol}</td>
      <td>${number(flow.total_packets)}</td>
      <td>${number(flow.total_bytes)}</td>
      <td>${flow.predicted_label || "Pending"}</td>
      <td>${pct((flow.classification_confidence || 0) * 100)}</td>
    </tr>`).join("");

  const talkers = await getJSON("/api/dashboard/top-talkers");
  document.getElementById("talkers-table").innerHTML = talkers.map(row => `
    <tr><td>${row.source_ip}</td><td>${number(row.bytes)}</td><td>${number(row.packets)}</td></tr>`).join("");
}

async function loadAnomalies() {
  const rows = await getJSON("/anomalies?limit=250");
  document.getElementById("anomalies-table").innerHTML = rows.map(row => `
    <tr>
      <td>${row.anomaly_type}</td>
      <td>${row.anomaly_score}</td>
      <td>${severityBadge(row.risk_level)}</td>
      <td>${row.description}<div class="text-secondary small">${row.explanation || ""}</div></td>
      <td>${row.suggested_action || ""}</td>
    </tr>`).join("");
}

async function loadThreats() {
  const threats = await getJSON("/threats?limit=250");
  document.getElementById("threats-table").innerHTML = threats.map(row => `
    <tr>
      <td>${severityBadge(row.severity)}</td>
      <td>${row.threat_type}</td>
      <td>${row.mitre_technique || ""}<div class="text-secondary small">${row.mitre_name || ""}</div></td>
      <td>${row.evidence}<div class="text-secondary small">${row.explanation || ""}</div></td>
    </tr>`).join("");

  const rules = await getJSON("/threats/rules");
  document.getElementById("rules-list").innerHTML = rules.map(rule => `
    <div class="border rounded p-2">
      <div class="fw-semibold">${rule.threat_type}</div>
      <div class="small text-secondary">${rule.mitre_technique} ${rule.mitre_name}</div>
    </div>`).join("");
}

async function loadModels() {
  const models = await getJSON("/models");
  document.getElementById("models-table").innerHTML = models.map(row => `
    <tr>
      <td>${row.name}</td>
      <td>${row.algorithm}</td>
      <td>${pct((row.accuracy || 0) * 100)}</td>
      <td>${pct((row.f1_score || 0) * 100)}</td>
      <td>${row.is_active ? "Yes" : "No"}</td>
    </tr>`).join("");

  const datasets = await getJSON("/models/datasets");
  document.getElementById("datasets-table").innerHTML = datasets.map(row => `
    <tr><td>${row.name}</td><td>${row.status}</td><td>${row.csv_files}</td></tr>`).join("");

  const importance = await getJSON("/models/feature-importance");
  const label = document.getElementById("feature-importance-model");
  if (label) label.textContent = importance.algorithm === "none" ? "No active model" : importance.algorithm;
  const maxImportance = Math.max(...importance.features.map(row => row.importance), 0.001);
  document.getElementById("feature-importance-list").innerHTML = importance.features.length
    ? importance.features.map(row => `
      <div class="feature-row">
        <div class="feature-name">${row.feature}</div>
        <div class="feature-track"><div class="feature-fill" style="width: ${(row.importance / maxImportance) * 100}%"></div></div>
        <div class="feature-score">${(row.importance * 100).toFixed(2)}%</div>
      </div>`).join("")
    : `<div class="text-secondary small">Train the traffic classifier to show feature importance.</div>`;
}

async function loadStatus() {
  const status = await getJSON("/api/dashboard/system-status");
  document.getElementById("status-list").innerHTML = Object.entries(status).map(([key, value]) => `
    <dt class="col-sm-3">${key.replaceAll("_", " ")}</dt>
    <dd class="col-sm-9">${value}</dd>`).join("");
}
