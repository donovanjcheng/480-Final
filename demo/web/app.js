const $ = id => document.getElementById(id);
let active = null;
let packetFilter = "";
let generation = 0;
const node = (tag, text, cls) => {
  const element = document.createElement(tag);
  if (text !== undefined) element.textContent = text;
  if (cls) element.className = cls;
  return element;
};
async function api(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body)
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error || response.statusText);
  return data;
}
function status(text, error = false) {
  $("status").textContent = text; $("status").className = error ? "error" : "";
}
async function busy(action) {
  document.querySelectorAll("aside button, aside select").forEach(e => e.disabled = true);
  try { await action(); } catch (error) { status(error.message, true); }
  finally { document.querySelectorAll("aside button, aside select").forEach(e => e.disabled = false); }
}
async function refresh() {
  const [sources, runs] = await Promise.all([api("/api/sources"), api("/api/runs")]);
  const selected = $("source").value || "archive:partial-3";
  $("source").replaceChildren(...sources.map(s => new Option(`${s.name} · ${s.kind}`, s.id)));
  $("source").value = sources.some(s => s.id === selected) ? selected : sources[0]?.id;
  $("history").replaceChildren(new Option("Select a completed run", ""),
    ...runs.map(r => new Option(`${r.source} · ${r.id}`, r.id)));
  if (active) $("history").value = active.id;
}
function clearReport() {
  generation++; active = null; packetFilter = "";
  $("history").value = "";
  ["provenance", "packet-section", "artifacts"].forEach(id => $(id).hidden = true);
  $("packet").textContent = "";
  $("findings").replaceChildren(node("p", "Inputs loaded. Analyze the capture to publish findings.", "empty"));
  $("count").textContent = "No analysis published";
}
function showOrder(rows) {
  $("order").replaceChildren(...rows.map(r => {
    const tr = node("tr");
    [r.asset_id, r.setting, r.expected_before, r.target].forEach(v => tr.append(node("td", v)));
    return tr;
  }));
  $("window").textContent = rows.length ? `${rows[0].order_id} · ${rows[0].start_utc} → ${rows[0].end_utc}` : "";
}
async function preview() {
  clearReport();
  showOrder([]);
  status("Loading input bundle…");
  const data = await api("/api/preview", {source: $("source").value});
  showOrder(data.order);
  status("Inputs ready · Recorded traffic / offline analysis. No findings yet.");
}
async function inspect(report, frame) {
  const token = generation;
  $("packet-section").hidden = false;
  $("packet").textContent = "Decoding original capture…";
  $("packet-label").textContent = `${report.id} · frame ${frame}`;
  try {
    const data = await api(`/api/runs/${report.id}/frames/${frame}`);
    if (token !== generation) return;
    packetFilter = data.filter;
    $("packet").textContent = data.detail;
    $("packet-label").textContent = `${report.id} · ${data.filter} · original TShark decode`;
    $("packet-section").scrollIntoView({behavior: "smooth", block: "start"});
  } catch (error) {
    if (token === generation) $("packet").textContent = error.message;
  }
}
function frameButton(report, frame, label) {
  if (!frame) return node("span", "Not observed", "missing");
  const button = node("button", `${label} ${frame}`, "frame");
  button.onclick = () => inspect(report, frame);
  return button;
}
function showReport(report) {
  clearReport(); active = report;
  showOrder(report.order);
  $("history").value = report.id;
  $("provenance").hidden = false;
  $("provenance").replaceChildren(node("h2", "Recorded session / offline analysis"),
    node("div", `${report.source} · Run ${report.id}`, "run-meta"),
    node("div", `Analysis time: ${report.analyzed_at}`, "run-meta"),
    node("div", `✓ Capture SHA-256 verified: ${report.sha256}`, "run-meta"));
  $("count").textContent = `${report.assets.length} assets · ${report.writes.length} write attempts`;
  $("findings").replaceChildren(...report.assets.map(asset => {
    const good = asset.finding === "change corroborated";
    const details = node("details", undefined, `asset ${good ? "good" : "review"}`);
    const summary = node("summary");
    summary.append(node("h3", asset.asset), node("span", asset.scope, `pill ${asset.scope}`),
      node("span", asset.finding, "finding"));
    const body = node("div", undefined, "asset-body");
    const suggestion = asset.scope === "unlisted" ? "Reconcile this write with the supplied work order."
      : good ? "Close this item on the captured evidence." : "Keep open and review the evidence or obtain another observation.";
    body.append(node("p", `Suggested action: ${suggestion}`, "action"));
    const attempts = report.writes.filter(w => w.asset === asset.asset);
    if (!attempts.length) body.append(node("p", "No write observed in this order window. This does not establish that no write occurred.", "empty"));
    attempts.forEach((w, index) => {
      const attempt = node("div", undefined, "attempt");
      attempt.append(node("h4", `Attempt ${index + 1} · ${w.server_ip}:${w.server_port} / unit ${w.unit} / offset ${w.offset} · ${w.finding}`));
      const timeline = node("div", undefined, "timeline");
      const stages = [
        ["Prior read", w.before, w.before_frame, w.before_request, w.before_epoch],
        ["Write request", w.requested, w.write_frame, "", w.write_epoch],
        ["Write response", w.response === "acknowledged" ? w.requested : "", w.response_frame, "", w.response_epoch],
        ["Later read", w.after, w.after_frame, w.after_request, w.after_epoch]
      ];
      stages.forEach(([label, value, frame, request, epoch]) => {
        const step = node("div", undefined, "step");
        step.append(node("small", label), node("b", value === "" ? "—" : value));
        if (label === "Write response") step.append(node("p", w.response));
        step.append(frameButton(report, frame, "Frame"));
        if (request) step.append(frameButton(report, request, "Request"));
        if (epoch) step.append(node("p", `Epoch ${epoch}`));
        timeline.append(step);
      });
      attempt.append(timeline); body.append(attempt);
    });
    details.append(summary, body); return details;
  }));
  $("artifacts").hidden = false;
  $("downloads").replaceChildren(...Object.entries({
    capture:"Capture PCAP", order:"Input order", map:"Asset map", checksum:"SHA-256",
    assets:"Asset findings CSV", writes:"Write evidence CSV"
  }).map(([key, label]) => {
    const a = node("a", label); a.href = `/api/runs/${report.id}/downloads/${key}`; return a;
  }));
  $("diagnostics").textContent = report.diagnostics || "No decoder diagnostics.";
  status("Analysis complete · Findings are copied from the verifier's original reports.");
}
$("preview").onclick = () => busy(preview);
$("source").onchange = () => busy(preview);
$("refresh").onclick = () => busy(async () => { await refresh(); status("Sources and completed runs refreshed. Select a run to display it."); });
$("analyze").onclick = () => busy(async () => {
  clearReport(); status("Analyzing capture with the verifier…");
  const report = await api("/api/runs", {source: $("source").value});
  await refresh(); showReport(report);
});
$("history").onchange = () => busy(async () => {
  if ($("history").value) showReport(await api(`/api/runs/${$("history").value}`));
});
$("copy-filter").onclick = async () => {
  if (!packetFilter) return;
  try { await navigator.clipboard.writeText(packetFilter); status(`Copied: ${packetFilter}`); }
  catch { status(`Copy this filter: ${packetFilter}`); }
};
busy(async () => { await refresh(); await preview(); });
