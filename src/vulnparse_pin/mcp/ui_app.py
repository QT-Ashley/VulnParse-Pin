# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""SEP-1865 MCP App HTML workbench renderer for VulnParse-Pin."""

from __future__ import annotations

import html

from vulnparse_pin import __version__

WORKBENCH_RESOURCE_URI = "ui://vpp/workbench.html"
WORKBENCH_MIME_TYPE = "text/html;profile=mcp-app"
WORKBENCH_RESOURCE_META = {
    "ui": {
        "prefersBorder": False,
        "csp": {
            "connectDomains": [],
            "resourceDomains": [],
        },
    }
}

_WORKBENCH_CSS = """
:root {
  color-scheme: light dark;
  --vpp-bg: var(--color-background-primary, #0f172a);
  --vpp-bg-card: var(--color-background-secondary, #1e293b);
  --vpp-bg-muted: var(--color-background-tertiary, #334155);
  --vpp-fg: var(--color-text-primary, #f8fafc);
  --vpp-fg-muted: var(--color-text-secondary, #cbd5e1);
  --vpp-border: var(--color-border-primary, #334155);
  --vpp-accent: #38bdf8;
  --vpp-danger: var(--color-text-danger, #f87171);
  --vpp-warn: var(--color-text-warning, #fbbf24);
  --vpp-ok: var(--color-text-success, #4ade80);
  --vpp-font: var(--font-sans, system-ui, -apple-system, sans-serif);
}
html[data-theme="light"] {
  --vpp-bg: var(--color-background-primary, #ffffff);
  --vpp-bg-card: var(--color-background-secondary, #f8fafc);
  --vpp-bg-muted: var(--color-background-tertiary, #e2e8f0);
  --vpp-fg: var(--color-text-primary, #0f172a);
  --vpp-fg-muted: var(--color-text-secondary, #475569);
  --vpp-border: var(--color-border-primary, #cbd5e1);
  --vpp-accent: #0284c7;
  --vpp-danger: var(--color-text-danger, #dc2626);
  --vpp-warn: var(--color-text-warning, #d97706);
  --vpp-ok: var(--color-text-success, #16a34a);
}
body {
  margin: 0;
  padding: 14px;
  background: var(--vpp-bg);
  color: var(--vpp-fg);
  font-family: var(--vpp-font);
  font-size: 13px;
  line-height: 1.45;
}
.vpp-shell {
  max-width: 1120px;
  margin: 0 auto;
  display: flex;
  flex-direction: column;
  gap: 12px;
}
.vpp-header {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  padding: 10px 14px;
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 8px;
}
.vpp-title {
  font-size: 15px;
  font-weight: 700;
}
.vpp-sub {
  font-size: 12px;
  color: var(--vpp-fg-muted);
}
.vpp-kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(135px, 1fr));
  gap: 8px;
}
.vpp-kpi {
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 8px;
  padding: 10px 12px;
}
.vpp-kpi-label {
  font-size: 11px;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--vpp-fg-muted);
}
.vpp-kpi-val {
  font-size: 19px;
  font-weight: 700;
  margin-top: 2px;
}
.vpp-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(340px, 1fr));
  gap: 12px;
}
.vpp-card {
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 8px;
  padding: 12px;
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.vpp-card-head {
  display: flex;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  font-weight: 700;
  font-size: 13px;
}
.vpp-btn {
  background: var(--vpp-bg-muted);
  color: var(--vpp-fg);
  border: 1px solid var(--vpp-border);
  border-radius: 6px;
  padding: 4px 9px;
  font-size: 12px;
  cursor: pointer;
}
.vpp-btn:hover {
  border-color: var(--vpp-accent);
}
.vpp-list {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.vpp-row {
  border: 1px solid var(--vpp-border);
  border-radius: 6px;
  padding: 8px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.vpp-row-top {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
}
.vpp-row-label {
  display: flex;
  align-items: center;
  gap: 8px;
  font-weight: 600;
  cursor: pointer;
}
.vpp-badge {
  display: inline-block;
  padding: 1px 6px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 600;
  background: var(--vpp-bg-muted);
  color: var(--vpp-fg);
}
.vpp-badge-danger {
  color: var(--vpp-danger);
}
.vpp-badge-warn {
  color: var(--vpp-warn);
}
.vpp-badge-ok {
  color: var(--vpp-ok);
}
.vpp-sim-box {
  border: 1px dashed var(--vpp-accent);
  border-radius: 6px;
  padding: 8px 10px;
  background: rgba(56, 189, 248, 0.08);
  font-size: 12px;
}
.vpp-bar-wrap {
  display: flex;
  align-items: center;
  gap: 8px;
  font-size: 12px;
}
.vpp-bar-track {
  flex: 1;
  height: 7px;
  background: var(--vpp-bg-muted);
  border-radius: 4px;
  overflow: hidden;
}
.vpp-bar-fill {
  height: 100%;
  background: var(--vpp-accent);
}
.vpp-mono {
  font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
  font-size: 11.5px;
}
.vpp-empty {
  color: var(--vpp-fg-muted);
  font-size: 12px;
}
"""

_WORKBENCH_JS = """
(function () {
  var FALLBACK_TARGET_ORIGIN = String.fromCharCode(42);
  var hostOrigin = null;
  var nextRpcId = 1;
  var pendingCalls = {};
  var state = {
    runId: null,
    overview: null,
    actions: [],
    selectedActionIds: {},
    simResult: null,
    preKevFindings: [],
    preKevOnly: false,
    findingDetail: null,
    statusText: "Initializing MCP App bridge..."
  };

  function el(tag, className, textValue) {
    var node = document.createElement(tag);
    if (className) {
      node.className = className;
    }
    if (textValue !== undefined && textValue !== null) {
      node.textContent = String(textValue);
    }
    return node;
  }

  function clearNode(node) {
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function getPostTargetOrigin() {
    return hostOrigin && hostOrigin !== "null" ? hostOrigin : FALLBACK_TARGET_ORIGIN;
  }

  function postRpcNotification(method, params) {
    if (!window.parent || window.parent === window) {
      return;
    }
    window.parent.postMessage({
      jsonrpc: "2.0",
      method: method,
      params: params || {}
    }, getPostTargetOrigin());
  }

  function sendRpcRequest(method, params) {
    return new Promise(function (resolve, reject) {
      if (!window.parent || window.parent === window) {
        reject(new Error("No MCP App host parent window"));
        return;
      }
      var id = nextRpcId;
      nextRpcId += 1;
      pendingCalls[id] = { resolve: resolve, reject: reject };
      window.parent.postMessage({
        jsonrpc: "2.0",
        id: id,
        method: method,
        params: params || {}
      }, getPostTargetOrigin());
    });
  }

  function applyHostContext(ctx) {
    if (!ctx || typeof ctx !== "object") {
      return;
    }
    if (ctx.theme === "light" || ctx.theme === "dark") {
      document.documentElement.setAttribute("data-theme", ctx.theme);
    }
    if (ctx.styles && ctx.styles.variables && typeof ctx.styles.variables === "object") {
      var vars = ctx.styles.variables;
      Object.keys(vars).forEach(function (k) {
        if (k.indexOf("--") === 0 && typeof vars[k] === "string") {
          document.documentElement.style.setProperty(k, vars[k]);
        }
      });
    }
  }

  function callServerTool(name, args) {
    state.statusText = "Running " + name + "...";
    renderStatus();
    return sendRpcRequest("tools/call", {
      name: name,
      arguments: args || {}
    }).then(function (res) {
      if (res && res.structuredContent) {
        applyToolStructuredData(res.structuredContent, name);
      }
      state.statusText = "Ready";
      renderAll();
      return res;
    }).catch(function (err) {
      state.statusText = "Error calling " + name + ": " + (err && err.message ? err.message : String(err));
      renderStatus();
      return null;
    });
  }

  function applyToolStructuredData(data, hintName) {
    if (!data || typeof data !== "object") {
      return;
    }
    if (data.run_id) {
      state.runId = data.run_id;
    }
    if (data.summary && typeof data.summary === "object") {
      state.overview = data;
      if (Array.isArray(data.top_remediation_actions)) {
        state.actions = data.top_remediation_actions;
      }
      if (Array.isArray(data.pre_kev_findings)) {
        state.preKevFindings = data.pre_kev_findings;
      }
    }
    if (Array.isArray(data.actions)) {
      state.actions = data.actions;
    }
    if (Array.isArray(data.findings) && hintName === "vpp_query_findings") {
      var pre = [];
      for (var i = 0; i < data.findings.length; i += 1) {
        if (data.findings[i] && data.findings[i].pre_kev_flag) {
          pre.push(data.findings[i]);
        }
      }
      if (pre.length > 0) {
        state.preKevFindings = pre;
      }
    }
    if (data.finding && data.score_trace) {
      state.findingDetail = data;
    }
    if (Object.prototype.hasOwnProperty.call(data, "risk_reduced") || Object.prototype.hasOwnProperty.call(data, "simulated_risk_after") || (data.delta && data.before && data.after)) {
      state.simResult = data;
    }
  }

  function handleMessage(event) {
    if (!event || !window.parent || event.source !== window.parent) {
      return;
    }
    if (hostOrigin !== null && event.origin !== hostOrigin) {
      return;
    }
    var msg = event.data;
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      return;
    }
    if (hostOrigin === null && event.origin && event.origin !== "null") {
      hostOrigin = event.origin;
    }
    if (Object.prototype.hasOwnProperty.call(msg, "id") && pendingCalls[msg.id]) {
      var cb = pendingCalls[msg.id];
      delete pendingCalls[msg.id];
      if (msg.error) {
        cb.reject(new Error(msg.error.message || "RPC error"));
      } else {
        cb.resolve(msg.result);
      }
      return;
    }
    if (msg.method === "ui/notifications/host-context-changed") {
      applyHostContext(msg.params);
      return;
    }
    if (msg.method === "ui/notifications/tool-input") {
      state.statusText = "Receiving tool input...";
      renderStatus();
      return;
    }
    if (msg.method === "ui/notifications/tool-result") {
      var payload = msg.params || {};
      if (payload.structuredContent) {
        applyToolStructuredData(payload.structuredContent, "");
      } else if (payload.result && payload.result.structuredContent) {
        applyToolStructuredData(payload.result.structuredContent, "");
      }
      state.statusText = "Updated from tool result";
      renderAll();
      return;
    }
    if (msg.method === "ui/notifications/tool-cancelled") {
      state.statusText = "Tool execution cancelled";
      renderStatus();
    }
  }

  function renderStatus() {
    var node = document.getElementById("vpp-status");
    if (node) {
      node.textContent = state.statusText;
    }
  }

  function renderHeaderAndKpis() {
    var metaNode = document.getElementById("vpp-run-meta");
    var kpiGrid = document.getElementById("vpp-kpis");
    clearNode(kpiGrid);
    var ov = state.overview;
    if (!ov || !ov.summary) {
      metaNode.textContent = state.runId ? ("Run: " + state.runId) : "Waiting for vpp_run_overview or finding result...";
      return;
    }
    var s = ov.summary;
    var tiers = s.by_priority_tier || {};
    var profile = (ov.run_meta && ov.run_meta.profile) ? ov.run_meta.profile : "default";
    metaNode.textContent = "Run: " + (ov.run_id || s.run_id || "n/a") + " | Profile: " + profile + " | P1=" + (tiers.P1 || 0) + " P1B=" + (tiers.P1B || 0) + " P2=" + (tiers.P2 || 0) + " P3=" + (tiers.P3 || 0) + " P4=" + (tiers.P4 || 0);

    var cards = [
      ["Findings", s.total_findings || 0],
      ["Assets (Shadow)", String(s.total_assets || 0) + " (" + String(s.shadow_assets || 0) + ")"],
      ["KEV Hits", s.kev_findings || 0],
      ["Pre-KEV Signals", s.pre_kev_findings || state.preKevFindings.length || 0],
      ["Remediation Actions", s.remediation_action_count || state.actions.length || 0]
    ];
    for (var i = 0; i < cards.length; i += 1) {
      var card = el("div", "vpp-kpi");
      card.appendChild(el("div", "vpp-kpi-label", cards[i][0]));
      card.appendChild(el("div", "vpp-kpi-val", cards[i][1]));
      kpiGrid.appendChild(card);
    }
  }

  function triggerRemediationSimulation() {
    var chosen = [];
    Object.keys(state.selectedActionIds).forEach(function (aid) {
      if (state.selectedActionIds[aid]) {
        chosen.push(aid);
      }
    });
    if (chosen.length === 0) {
      state.simResult = null;
      renderRemediation();
      return;
    }
    callServerTool("vpp_simulate_remediation", {
      action_ids: chosen,
      run_id: state.runId || undefined
    });
  }

  function renderRemediation() {
    var listNode = document.getElementById("vpp-remediation-list");
    var simNode = document.getElementById("vpp-sim-summary");
    clearNode(listNode);
    clearNode(simNode);

    if (state.simResult) {
      simNode.style.display = "block";
      var sr = state.simResult;
      var beforeObj = sr.before || {};
      var afterObj = sr.after || {};
      var deltaObj = sr.delta || {};
      var actList = sr.matched_action_ids || sr.action_ids || [];
      var rBefore = sr.total_risk_before !== undefined ? sr.total_risk_before : (beforeObj.total_operational_risk || 0);
      var rAfter = sr.simulated_risk_after !== undefined ? sr.simulated_risk_after : (afterObj.total_operational_risk || 0);
      var rReduced = sr.risk_reduced !== undefined ? sr.risk_reduced : (deltaObj.total_operational_risk || 0);
      var fRes = sr.findings_resolved !== undefined ? sr.findings_resolved : (deltaObj.finding_count || 0);
      var kRes = sr.kev_resolved !== undefined ? sr.kev_resolved : (deltaObj.kev_count || 0);
      var pRes = sr.pre_kev_resolved !== undefined ? sr.pre_kev_resolved : (deltaObj.pre_kev_count || 0);
      var line1 = "Counterfactual Simulation (" + String(actList.length) + " action(s)): ";
      var line2 = "Risk " + Number(rBefore).toFixed(2) + " -> " + Number(rAfter).toFixed(2) +
        " (-" + Number(rReduced).toFixed(2) + ", " + Number(sr.risk_reduction_pct || 0).toFixed(1) + "%) | " +
        "Findings resolved: " + String(fRes) + " | KEV resolved: " + String(kRes) +
        " | Pre-KEV resolved: " + String(pRes);
      simNode.appendChild(el("strong", null, line1));
      simNode.appendChild(el("span", null, line2));
    } else {
      simNode.style.display = "none";
    }

    if (!state.actions || state.actions.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No Remediation@1.0 actions recorded for this run."));
      return;
    }

    for (var i = 0; i < state.actions.length; i += 1) {
      (function (act) {
        var row = el("div", "vpp-row");
        var top = el("div", "vpp-row-top");
        var lbl = el("label", "vpp-row-label");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = Boolean(state.selectedActionIds[act.action_id]);
        cb.addEventListener("change", function () {
          state.selectedActionIds[act.action_id] = cb.checked;
          triggerRemediationSimulation();
        });
        lbl.appendChild(cb);
        lbl.appendChild(el("span", null, "#" + String(act.rank || (i + 1)) + " " + String(act.title || act.target_key || act.action_id)));
        top.appendChild(lbl);
        top.appendChild(el("span", "vpp-badge vpp-badge-ok", "-" + Number(act.operational_risk_reduced || 0).toFixed(2) + " risk"));
        row.appendChild(top);
        var metaText = "Type: " + String(act.action_type || "patch") +
          " | Findings: " + String(act.finding_count || 0) +
          " | Assets: " + String(act.asset_count || 0) +
          " | KEV: " + String(act.kev_count || 0) +
          " | Pre-KEV: " + String(act.pre_kev_count || 0);
        row.appendChild(el("div", "vpp-sub", metaText));
        listNode.appendChild(row);
      })(state.actions[i]);
    }
  }

  function renderPreKev() {
    var listNode = document.getElementById("vpp-prekev-list");
    clearNode(listNode);
    var items = state.preKevFindings || [];
    if (items.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No Pre-KEV emerging threat signals detected."));
      return;
    }
    for (var i = 0; i < items.length; i += 1) {
      (function (item) {
        var row = el("div", "vpp-row");
        var top = el("div", "vpp-row-top");
        var title = String(item.primary_cve || item.finding_id) + " — " + String(item.title || "");
        top.appendChild(el("span", "vpp-mono", title));
        var pkScore = item.pre_kev_score !== undefined && item.pre_kev_score !== null ? Number(item.pre_kev_score).toFixed(3) : "n/a";
        top.appendChild(el("span", "vpp-badge vpp-badge-warn", "Pre-KEV " + pkScore));
        row.appendChild(top);
        var slopeVal = item.epss_slope !== undefined && item.epss_slope !== null ? Number(item.epss_slope).toFixed(4) : "n/a";
        var reasons = Array.isArray(item.pre_kev_reasons) && item.pre_kev_reasons.length > 0 ? item.pre_kev_reasons.join(", ") : "velocity/exploitation signal";
        row.appendChild(el("div", "vpp-sub", "Asset: " + String(item.hostname || item.ip_address || item.asset_id || "n/a") + " | EPSS slope: " + slopeVal + " | " + reasons));
        var inspectBtn = el("button", "vpp-btn", "Explain Finding");
        inspectBtn.type = "button";
        inspectBtn.addEventListener("click", function () {
          callServerTool("vpp_explain_finding", {
            finding_id: item.finding_id,
            run_id: state.runId || undefined
          });
        });
        row.appendChild(inspectBtn);
        listNode.appendChild(row);
      })(items[i]);
    }
  }

  function renderFindingDetail() {
    var box = document.getElementById("vpp-finding-detail");
    clearNode(box);
    var d = state.findingDetail;
    if (!d || !d.finding) {
      box.appendChild(el("div", "vpp-empty", "Select 'Explain Finding' or call vpp_explain_finding to inspect ACI@3.0 ML attributions, Pre-KEV signals, and SSVC trace."));
      return;
    }
    var f = d.finding;
    box.appendChild(el("div", "vpp-row-label", String(f.primary_cve || f.finding_id) + " — " + String(f.title || "")));
    var ssvc = d.ssvc || {};
    box.appendChild(el("div", "vpp-sub", "Priority: " + String(ssvc.priority_tier || "n/a") + " (" + String(ssvc.oal_compat || "n/a") + ") | SSVC: " + String(ssvc.ssvc_action || "n/a") + " | SLA: " + String(ssvc.sla_bucket || "n/a")));

    var ml = d.ml_aci || {};
    var attrs = Array.isArray(ml.attributions) ? ml.attributions : [];
    box.appendChild(el("div", "vpp-card-head", "ACI@3.0 ML Attributions (model=" + String(ml.model_id || "heuristic/off") + ", conf=" + (ml.confidence !== null && ml.confidence !== undefined ? Number(ml.confidence).toFixed(3) : "n/a") + ")"));
    if (attrs.length === 0) {
      box.appendChild(el("div", "vpp-empty", "No ML feature attributions attached to this finding."));
    } else {
      for (var i = 0; i < attrs.length; i += 1) {
        var a = attrs[i] || {};
        var barRow = el("div", "vpp-bar-wrap");
        barRow.appendChild(el("span", "vpp-mono", String(a.feature || a.token || ("feature_" + i))));
        var track = el("div", "vpp-bar-track");
        var fill = el("div", "vpp-bar-fill");
        var contrib = Math.abs(Number(a.contribution !== undefined ? a.contribution : (a.weight || 0)));
        var pct = Math.max(4, Math.min(100, contrib * 100));
        fill.style.width = String(pct) + "%";
        track.appendChild(fill);
        barRow.appendChild(track);
        barRow.appendChild(el("span", "vpp-mono", Number(a.contribution !== undefined ? a.contribution : (a.weight || 0)).toFixed(4)));
        box.appendChild(barRow);
      }
    }

    var pk = d.pre_kev || {};
    box.appendChild(el("div", "vpp-card-head", "Pre-KEV Breakout"));
    box.appendChild(el("div", "vpp-sub", "Flag: " + String(Boolean(pk.flag)) + " | Score: " + (pk.score !== null && pk.score !== undefined ? Number(pk.score).toFixed(3) : "n/a") + " | EPSS slope: " + (pk.epss_slope !== null && pk.epss_slope !== undefined ? Number(pk.epss_slope).toFixed(4) : "n/a")));

    var rems = Array.isArray(d.remediation_actions) ? d.remediation_actions : [];
    box.appendChild(el("div", "vpp-card-head", "Linked Remediation Actions (" + String(rems.length) + ")"));
    for (var j = 0; j < rems.length; j += 1) {
      var ra = rems[j];
      box.appendChild(el("div", "vpp-sub", "#" + String(ra.rank || (j + 1)) + " " + String(ra.title || ra.target_key || ra.action_id) + " (risk reduced=" + Number(ra.operational_risk_reduced || 0).toFixed(2) + ")"));
    }
  }

  function renderAll() {
    renderStatus();
    renderHeaderAndKpis();
    renderRemediation();
    renderPreKev();
    renderFindingDetail();
    postRpcNotification("ui/notifications/size-changed", {
      height: document.documentElement.scrollHeight || 600
    });
  }

  document.addEventListener("DOMContentLoaded", function () {
    var refreshBtn = document.getElementById("vpp-refresh-btn");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        callServerTool("vpp_run_overview", state.runId ? { run_id: state.runId } : {});
      });
    }
    var planBtn = document.getElementById("vpp-plan-btn");
    if (planBtn) {
      planBtn.addEventListener("click", function () {
        callServerTool("vpp_remediation_plan", state.runId ? { run_id: state.runId, limit: 20 } : { limit: 20 });
      });
    }
    window.addEventListener("message", handleMessage);
    sendRpcRequest("ui/initialize", {
      protocolVersion: "2026-01-26",
      appInfo: { name: "VulnParse-Pin", version: "__VPP_VERSION__" },
      appCapabilities: {}
    }).then(function (initResult) {
      if (initResult && initResult.hostContext) {
        applyHostContext(initResult.hostContext);
      }
      postRpcNotification("ui/notifications/initialized", {});
      state.statusText = "Connected to MCP App host";
      renderAll();
    }).catch(function () {
      state.statusText = "Standalone preview (no MCP host bridge)";
      renderAll();
    });
  });
})();
"""


def render_workbench_html() -> str:
    """Return self-contained SEP-1865 MCP App HTML document under 200 KB."""
    safe_ver = html.escape(__version__, quote=True)
    script_body = _WORKBENCH_JS.replace("__VPP_VERSION__", safe_ver)
    return (
        "<!DOCTYPE html>\n"
        "<html lang=\"en\">\n"
        "<head>\n"
        "<meta charset=\"utf-8\">\n"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
        f"<title>VulnParse-Pin v{safe_ver} Workbench</title>\n"
        f"<style>{_WORKBENCH_CSS}</style>\n"
        "</head>\n"
        "<body>\n"
        "<main class=\"vpp-shell\">\n"
        "  <header class=\"vpp-header\">\n"
        "    <div>\n"
        f"      <div class=\"vpp-title\">VulnParse-Pin v{safe_ver} Triage &amp; Remediation Workbench</div>\n"
        "      <div id=\"vpp-run-meta\" class=\"vpp-sub\">Loading run context...</div>\n"
        "    </div>\n"
        "    <div>\n"
        "      <span id=\"vpp-status\" class=\"vpp-sub\">Booting...</span>\n"
        "      <button id=\"vpp-refresh-btn\" class=\"vpp-btn\" type=\"button\">Refresh Overview</button>\n"
        "      <button id=\"vpp-plan-btn\" class=\"vpp-btn\" type=\"button\">Load Remediation Plan</button>\n"
        "    </div>\n"
        "  </header>\n"
        "  <section id=\"vpp-kpis\" class=\"vpp-kpis\"></section>\n"
        "  <section class=\"vpp-grid\">\n"
        "    <div class=\"vpp-card\">\n"
        "      <div class=\"vpp-card-head\"><span>Top Remediation Actions (Counterfactual Simulation)</span></div>\n"
        "      <div id=\"vpp-sim-summary\" class=\"vpp-sim-box\" style=\"display:none\"></div>\n"
        "      <div id=\"vpp-remediation-list\" class=\"vpp-list\"></div>\n"
        "    </div>\n"
        "    <div class=\"vpp-card\">\n"
        "      <div class=\"vpp-card-head\"><span>Pre-KEV Emerging Threat Breakouts</span></div>\n"
        "      <div id=\"vpp-prekev-list\" class=\"vpp-list\"></div>\n"
        "    </div>\n"
        "  </section>\n"
        "  <section class=\"vpp-card\">\n"
        "    <div class=\"vpp-card-head\"><span>Finding Inspector &amp; ACI@3.0 ML Feature Attributions</span></div>\n"
        "    <div id=\"vpp-finding-detail\" class=\"vpp-list\"></div>\n"
        "  </section>\n"
        "</main>\n"
        f"<script>{script_body}</script>\n"
        "</body>\n"
        "</html>\n"
    )
