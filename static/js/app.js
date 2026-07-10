// HARMATTAN Cortex v2 frontend
const TOKEN = window.CORTEX_TOKEN || "";
const $ = (s) => document.querySelector(s);
let lastPipeline = null;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) =>
    ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c])
  );
}

async function api(path, opts = {}) {
  const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
  if (TOKEN) headers["X-Cortex-Token"] = TOKEN;
  const res = await fetch(path, { ...opts, headers });
  const ct = res.headers.get("content-type") || "";
  if (ct.includes("application/json")) return res.json();
  return res;
}

function badge(label) {
  const l = String(label || "—").toLowerCase();
  return `<span class="badge ${esc(l)}">${esc(label)}</span>`;
}

function scoreBar(score) {
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  return `<div class="score-bar"><i style="width:${s}%"></i></div>`;
}

function renderExplain(ex) {
  if (!ex || !ex.top_features?.length) return "";
  return `<div style="margin-top:10px"><b>Explication</b> <span class="muted">(${esc(ex.method || "")})</span>
    ${scoreBar(0)}
    ${ex.top_features
      .map(
        (f) =>
          `<div class="hist-line"><span class="t">${esc(f.feature)}</span><span class="k">${esc(
            String(f.value)
          )}</span><span>imp ${esc(String(f.importance?.toFixed?.(3) ?? f.importance))}</span></div>`
      )
      .join("")}
    ${ex.summary ? `<div class="muted" style="margin-top:6px">${esc(ex.summary)}</div>` : ""}
  </div>`;
}

function activateTab(name) {
  document.querySelectorAll(".tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel-view").forEach((v) => v.classList.remove("active"));
  document.getElementById("tab-" + name)?.classList.add("active");
  if (name === "history") refreshHistory();
  if (location.hash !== "#" + name) {
    try {
      history.replaceState(null, "", "#" + name);
    } catch (_) {
      /* ignore */
    }
  }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => activateTab(btn.dataset.tab));
});

// Deep link /#pipeline /#history
(function initHashTab() {
  const h = (location.hash || "#pipeline").replace("#", "") || "pipeline";
  const ok = document.querySelector(`.tab[data-tab="${h}"]`);
  activateTab(ok ? h : "pipeline");
})();

async function refreshHealth() {
  const h = await api("/api/health");
  $("#health-json").textContent = JSON.stringify(h, null, 2);
  if (h.stats?.analyses != null) $("#dash-analyses").textContent = h.stats.analyses;
}
$("#btn-refresh-health")?.addEventListener("click", refreshHealth);
refreshHealth();

$("#btn-retrain")?.addEventListener("click", async () => {
  $("#health-json").textContent = "Retrain en cours…";
  const r = await api("/api/retrain", { method: "POST", body: "{}" });
  $("#health-json").textContent = JSON.stringify(r, null, 2);
  setTimeout(refreshHealth, 3000);
});

$("#btn-push-test-sahel")?.addEventListener("click", async () => {
  const r = await api("/api/sahel/push", {
    method: "POST",
    body: JSON.stringify({
      title: "Test Cortex push",
      severity: "info",
      src: "cortex-ui",
      detail: "ping integration",
    }),
  });
  $("#health-json").textContent = JSON.stringify(r, null, 2);
});

// Phishing
$("#btn-phish")?.addEventListener("click", async () => {
  const r = await api("/api/phishing", {
    method: "POST",
    body: JSON.stringify({
      url: $("#phish-url").value.trim(),
      subject: $("#phish-subject").value.trim(),
      push_sahel: $("#phish-push")?.checked,
    }),
  });
  $("#phish-result").innerHTML = `${badge(r.label)} score <b>${esc(r.score)}</b> · id #${esc(r.analysis_id)}
    ${scoreBar(r.score)}
    <div>${(r.reasons || []).map(esc).join(" · ")}</div>
    ${renderExplain(r.explanation)}
    <pre style="margin-top:8px">${esc(JSON.stringify({ method: r.method, ml_proba: r.ml_proba, sahel: r.sahel }, null, 2))}</pre>`;
});

$("#btn-phish-batch-run")?.addEventListener("click", async () => {
  const urls = $("#phish-batch").value;
  const r = await api("/api/phishing/batch", {
    method: "POST",
    body: JSON.stringify({ urls }),
  });
  $("#phish-result").innerHTML = `Batch: ${r.count} · phishing ${r.phishing} · suspect ${r.suspect} · legit ${r.legit}
    <pre>${esc(JSON.stringify((r.results || []).slice(0, 30), null, 2))}</pre>`;
});

// Email
$("#btn-email")?.addEventListener("click", async () => {
  const r = await api("/api/email", {
    method: "POST",
    body: JSON.stringify({ raw: $("#email-raw").value }),
  });
  $("#email-result").innerHTML = `${badge(r.label)} score <b>${esc(r.score)}</b>
    ${scoreBar(r.score)}
    <div>${(r.reasons || []).map(esc).join(" · ")}</div>
    ${renderExplain(r.explanation)}
    <pre>${esc(JSON.stringify(r.parsed, null, 2))}</pre>`;
});

// NIDS
$("#btn-nids-demo")?.addEventListener("click", async () => {
  const r = await api("/api/nids/demo");
  $("#nids-result").innerHTML = (r.demos || [])
    .map(
      (d) => `<div style="margin-bottom:10px"><b>${esc(d.name)}</b> ${badge(d.label)} ${esc(d.score)} ${scoreBar(d.score)}</div>`
    )
    .join("");
});
$("#btn-nids-custom-run")?.addEventListener("click", async () => {
  let record;
  try {
    record = JSON.parse($("#nids-json").value);
  } catch (e) {
    $("#nids-result").textContent = e.message;
    return;
  }
  const r = await api("/api/nids", { method: "POST", body: JSON.stringify(record) });
  $("#nids-result").innerHTML = `${badge(r.label)} ${esc(r.family)} ${scoreBar(r.score)}<pre>${esc(
    JSON.stringify(r, null, 2)
  )}</pre>`;
});
$("#btn-pcap-flows")?.addEventListener("click", async () => {
  let packets;
  try {
    packets = JSON.parse($("#pcap-packets").value || "[]");
  } catch (e) {
    $("#nids-result").textContent = e.message;
    return;
  }
  const r = await api("/api/nids/pcap-flows", {
    method: "POST",
    body: JSON.stringify({ packets }),
  });
  $("#nids-result").innerHTML = `Flows ${r.flow_count} · attacks ${r.attacks}
    <pre>${esc(JSON.stringify(r.results?.slice(0, 20), null, 2))}</pre>`;
});

// Logs
$("#btn-log-sample")?.addEventListener("click", async () => {
  const r = await api("/api/logs/sample");
  $("#log-text").value = r.text || "";
});
$("#btn-log-analyze")?.addEventListener("click", async () => {
  const r = await api("/api/logs", {
    method: "POST",
    body: JSON.stringify({ text: $("#log-text").value, push_sahel: $("#log-push")?.checked }),
  });
  let html = `${badge(r.method)} lignes ${r.lines} · alertes <b>${r.alert_count}</b>`;
  html += (r.ips || [])
    .map(
      (ip) =>
        `<div class="hist-line"><span class="t">${esc(ip.anomaly_score)}</span><span class="k">${esc(
          ip.label
        )}</span><span><b>${esc(ip.ip)}</b> fails=${ip.failed}</span></div>`
    )
    .join("");
  $("#log-result").innerHTML = html;
});

// Malware
$("#btn-mw")?.addEventListener("click", async () => {
  const r = await api("/api/malware", {
    method: "POST",
    body: JSON.stringify({ content: $("#mw-content").value, filename: $("#mw-name").value }),
  });
  $("#mw-result").innerHTML = `${badge(r.label)} ${esc(r.score)} ${scoreBar(r.score)}
    ${renderExplain(r.explanation)}
    <pre>${esc(JSON.stringify({ reasons: r.reasons, patterns: r.matched_patterns }, null, 2))}</pre>`;
});
$("#mw-file")?.addEventListener("change", async (e) => {
  const f = e.target.files?.[0];
  if (!f) return;
  const fd = new FormData();
  fd.append("file", f);
  const headers = {};
  if (TOKEN) headers["X-Cortex-Token"] = TOKEN;
  const res = await fetch("/api/malware", { method: "POST", headers, body: fd });
  const r = await res.json();
  $("#mw-result").innerHTML = `${badge(r.label)} ${esc(r.score)}<pre>${esc(JSON.stringify(r, null, 2))}</pre>`;
});

// Beacon
$("#btn-beacon-demo")?.addEventListener("click", async () => {
  const r = await api("/api/beaconing", { method: "POST", body: JSON.stringify({ demo: true }) });
  $("#beacon-result").innerHTML = `beacons ${r.beacon_count}<pre>${esc(
    JSON.stringify(r.beacons, null, 2)
  )}</pre>`;
});
$("#btn-beacon-json")?.addEventListener("click", async () => {
  let events;
  try {
    events = JSON.parse($("#beacon-json").value || "[]");
  } catch (e) {
    $("#beacon-result").textContent = e.message;
    return;
  }
  const r = await api("/api/beaconing", { method: "POST", body: JSON.stringify({ events }) });
  $("#beacon-result").innerHTML = `<pre>${esc(JSON.stringify(r, null, 2))}</pre>`;
});

// SOC
$("#btn-soc")?.addEventListener("click", async () => {
  const r = await api("/api/soc", {
    method: "POST",
    body: JSON.stringify({ query: $("#soc-query").value, llm: $("#soc-llm")?.checked }),
  });
  $("#soc-result").innerHTML = `<h3>${esc(r.title)} ${badge(r.severity)}</h3>
    MITRE: ${(r.mitre || []).map((m) => `<code>${esc(m)}</code>`).join(" ")}
    <ol>${(r.playbook || []).map((s) => `<li>${esc(s)}</li>`).join("")}</ol>
    <pre>${esc(JSON.stringify({ iocs: r.iocs, llm: r.llm }, null, 2))}</pre>`;
});

// Pipeline (home)
async function sendFeedback(correct) {
  if (!lastPipeline) {
    $("#feedback-msg").textContent = "Lance un pipeline d'abord";
    return;
  }
  const kind = lastPipeline.phishing
    ? "phishing"
    : lastPipeline.malware
      ? "malware"
      : lastPipeline.logs
        ? "logs"
        : "pipeline";
  const r = await api("/api/feedback", {
    method: "POST",
    body: JSON.stringify({
      kind,
      correct: !!correct,
      label: lastPipeline.phishing?.label || lastPipeline.malware?.label || lastPipeline.soc?.severity,
      url: $("#pipe-url")?.value,
      analysis_id: lastPipeline.analysis_id,
      features: lastPipeline.phishing?.features,
      note: correct ? "thumbs up from UI" : "thumbs down / incorrect from UI",
    }),
  });
  const msg = document.getElementById("feedback-msg");
  if (msg) msg.textContent = r.ok !== false ? (correct ? "✓ merci 👍" : "✓ noté 👎") : "erreur feedback";
  const fb = document.getElementById("dash-feedback");
  if (fb && r.ok !== false) {
    const n = parseInt(fb.textContent, 10) || 0;
    fb.textContent = String(n + 1);
  }
}

$("#btn-pipe")?.addEventListener("click", async () => {
  const btn = $("#btn-pipe");
  if (btn) {
    btn.disabled = true;
    btn.textContent = "Analyse…";
  }
  const body = {
    url: $("#pipe-url").value,
    logs: $("#pipe-logs").value,
    content: $("#pipe-content").value,
    filename: "suspect.ps1",
    beacon_demo: $("#pipe-beacon")?.checked,
    push_sahel: $("#pipe-push")?.checked,
    llm: $("#pipe-llm")?.checked,
  };
  try {
    const r = await api("/api/pipeline", { method: "POST", body: JSON.stringify(body) });
    lastPipeline = r;
    const soc = r.soc || {};
    $("#pipe-result").innerHTML = `
    <div>Phishing ${r.phishing ? badge(r.phishing.label) : "—"}
    Logs ${r.logs ? badge(String(r.logs.alert_count) + " alerts") : "—"}
    Malware ${r.malware ? badge(r.malware.label) : "—"}
    Beacon ${r.beaconing ? badge(String(r.beaconing.beacon_count)) : "—"}</div>
    <h3>${esc(soc.title)} ${badge(soc.severity)}</h3>
    <pre>${esc(JSON.stringify({ case: r.case, sahel: r.sahel, llm: r.llm?.text?.slice?.(0, 400), analysis_id: r.analysis_id }, null, 2))}</pre>`;
    const fb = document.getElementById("pipe-feedback");
    if (fb) {
      fb.hidden = false;
      const m = document.getElementById("feedback-msg");
      if (m) m.textContent = "";
    }
  } catch (e) {
    $("#pipe-result").textContent = String(e);
  } finally {
    if (btn) {
      btn.disabled = false;
      btn.textContent = "⚡ Triage complet";
    }
  }
});

async function exportCase(fmt) {
  if (!lastPipeline) {
    $("#pipe-result").textContent = "Lance d'abord un pipeline";
    return;
  }
  const res = await fetch("/api/export/case", {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(TOKEN ? { "X-Cortex-Token": TOKEN } : {}),
    },
    body: JSON.stringify({ pipeline: lastPipeline, format: fmt }),
  });
  const blob = await res.blob();
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download =
    fmt === "stix" ? "cortex_stix.json" : fmt === "pdf" ? "cortex_case.pdf" : "cortex_case.json";
  a.click();
}
$("#btn-export-case")?.addEventListener("click", () => exportCase("json"));
$("#btn-export-stix")?.addEventListener("click", () => exportCase("stix"));
document.getElementById("btn-export-pdf-case")?.addEventListener("click", () => exportCase("pdf"));
document.getElementById("btn-thumb-up")?.addEventListener("click", () => sendFeedback(true));
document.getElementById("btn-thumb-down")?.addEventListener("click", () => sendFeedback(false));

// History
async function refreshHistory() {
  const kind = $("#hist-kind")?.value || "";
  const r = await api("/api/history" + (kind ? "?kind=" + encodeURIComponent(kind) : ""));
  $("#hist-list").innerHTML = (r.items || [])
    .map(
      (i) =>
        `<div class="hist-line"><span class="t">${new Date((i.ts || 0) * 1000).toLocaleString()}</span>
        <span class="k">${esc(i.kind)}</span>
        <span>#${i.id} ${badge(i.label)} ${esc(i.score ?? "")} — ${esc(i.input_summary)}</span></div>`
    )
    .join("") || "Vide";
  const a = await api("/api/audit");
  $("#audit-list").innerHTML = (a.items || [])
    .map(
      (i) =>
        `<div class="hist-line"><span class="t">${new Date((i.ts || 0) * 1000).toLocaleTimeString()}</span>
        <span class="k">${esc(i.action)}</span><span>${esc(i.detail)}</span></div>`
    )
    .join("") || "—";
}
$("#btn-hist-refresh")?.addEventListener("click", refreshHistory);
$("#hist-kind")?.addEventListener("change", refreshHistory);
