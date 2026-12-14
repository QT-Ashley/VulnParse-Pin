# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Unified 3-mode zero-CDN 8-tab HTML workbench renderer for VulnParse-Pin.

Supports:
  - ``mode="mcp"``: SEP-1865 MCP App iframe workbench (``connect-src 'none'``).
  - ``mode="loopback"``: ``vpp gui`` localhost workbench (``connect-src 'self'`` + CSRF).
  - ``mode="static-simulator"``: Offline self-contained What-If simulator HTML export
    (``connect-src 'none'`` + embedded JSON snapshot).
"""

from __future__ import annotations

import html
import re
from typing import Optional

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

_ALLOWED_MODES = frozenset({"mcp", "loopback", "static-simulator"})
_CSP_STRICT_OFFLINE = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'none'; base-uri 'none'; form-action 'none'; object-src 'none'"
)
_CSP_LOOPBACK = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; object-src 'none'"
)

WORKBENCH_BRAND_SVG = (
    '<svg class="vpp-emblem" viewBox="0 0 128 128" width="34" height="34" fill="none" aria-hidden="true">'
    "<defs>"
    '<clipPath id="vpp-wb-cl"><path d="M64 23.5 L25 36.5 C27 72 40 94 64 108.5 Z"/></clipPath>'
    '<clipPath id="vpp-wb-cr"><path d="M64 23.5 L103 36.5 C101 72 88 94 64 108.5 Z"/></clipPath>'
    '<mask id="vpp-wb-mk"><rect width="128" height="128" fill="#FFFFFF"/>'
    '<path d="M49 2.5 H79 L75.5 11.5 L74 24.5 L82.5 33 V37.5 H70.5 L69 81 L66.5 125 H61.5 L59 81 L57.5 37.5 H45.5 V33 L54 24.5 L52.5 11.5 Z" fill="#000000"/>'
    '<circle cx="64" cy="74" r="13.5" fill="#000000"/></mask>'
    "</defs>"
    '<g mask="url(#vpp-wb-mk)">'
    '<path class="vpp-emb-l-rim" d="M64 17 L18 32 C20 74 35 100 64 116 Z"/>'
    '<path class="vpp-emb-l-in" d="M64 23.5 L25 36.5 C27 72 40 94 64 108.5 Z"/>'
    '<g class="vpp-emb-l-tr" clip-path="url(#vpp-wb-cl)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M40 28 V43 L47 50 V56"/><path d="M23 55 H35 L42 62 V74"/><path d="M27 69 L36 78 L46 88 V102"/>'
    '<circle class="vpp-emb-l-nd" cx="47" cy="56" r="2.6" stroke="none"/><circle class="vpp-emb-l-nd" cx="42" cy="74" r="2.6" stroke="none"/>'
    "</g>"
    '<path class="vpp-emb-r-rim" d="M64 17 L110 32 C108 74 93 100 64 116 Z"/>'
    '<path class="vpp-emb-r-in" d="M64 23.5 L103 36.5 C101 72 88 94 64 108.5 Z"/>'
    '<g class="vpp-emb-r-tr" clip-path="url(#vpp-wb-cr)" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round">'
    '<path d="M88 28 V43 L81 50 V56"/><path d="M105 55 H93 L86 62 V74"/><path d="M101 69 L92 78 L82 88 V102"/>'
    '<circle class="vpp-emb-r-nd" cx="81" cy="56" r="2.6" stroke="none"/><circle class="vpp-emb-r-nd" cx="86" cy="74" r="2.6" stroke="none"/>'
    "</g>"
    "</g>"
    "<g>"
    '<path class="vpp-emb-pin" d="M53 6 H75 L72 11 L70 26 L78 34 H67.5 L66.2 80 L64 123 L61.8 80 L60.5 34 H50 L58 26 L56 11 Z"/>'
    '<circle class="vpp-emb-pin" cx="64" cy="74" r="9"/>'
    '<path class="vpp-emb-sh" d="M64 6 H75 L72 11 L70 26 L78 34 H67.5 L66.2 80 L64 123 Z"/>'
    '<path class="vpp-emb-sh" d="M64 65 A9 9 0 0 1 64 83 Z"/>'
    "</g>"
    "</svg>"
)

_WORKBENCH_CSS = """
:root {
  color-scheme: light dark;
  --vpp-bg: var(--color-background-primary, #0d0e12);
  --vpp-bg-card: var(--color-background-secondary, #181a1f);
  --vpp-bg-elevated: #20232b;
  --vpp-bg-muted: var(--color-background-tertiary, #262a34);
  --vpp-chip-bg: #20232b;
  --vpp-fg: var(--color-text-primary, #f1f5f9);
  --vpp-fg-secondary: #cbd5e1;
  --vpp-fg-muted: var(--color-text-secondary, #949ba6);
  --vpp-border: var(--color-border-primary, #2a2f3a);
  --vpp-accent: #d91e2a;
  --vpp-accent-soft: rgba(217, 30, 42, 0.16);
  --vpp-danger: var(--color-text-danger, #f87171);
  --vpp-danger-soft: rgba(248, 113, 113, 0.16);
  --vpp-warn: var(--color-text-warning, #f59e0b);
  --vpp-warn-soft: rgba(245, 158, 11, 0.16);
  --vpp-ok: var(--color-text-success, #10b981);
  --vpp-ok-soft: rgba(16, 185, 129, 0.16);
  --vpp-font: var(--font-sans, "Inter", "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, sans-serif);
}
html[data-theme="light"] {
  --vpp-bg: var(--color-background-primary, #f8fafc);
  --vpp-bg-card: var(--color-background-secondary, #ffffff);
  --vpp-bg-elevated: #f1f5f9;
  --vpp-bg-muted: var(--color-background-tertiary, #e2e8f0);
  --vpp-chip-bg: #eef2f7;
  --vpp-fg: var(--color-text-primary, #111318);
  --vpp-fg-secondary: #1e2128;
  --vpp-fg-muted: var(--color-text-secondary, #4b5563);
  --vpp-border: var(--color-border-primary, #d8dee8);
  --vpp-accent: #b91622;
  --vpp-accent-soft: rgba(185, 22, 34, 0.10);
  --vpp-danger: var(--color-text-danger, #b91622);
  --vpp-danger-soft: rgba(185, 22, 34, 0.11);
  --vpp-warn: var(--color-text-warning, #b45309);
  --vpp-warn-soft: rgba(180, 83, 9, 0.11);
  --vpp-ok: var(--color-text-success, #047857);
  --vpp-ok-soft: rgba(4, 120, 87, 0.10);
}
* { box-sizing: border-box; }
body {
  margin: 0;
  padding: 14px;
  background: var(--vpp-bg);
  color: var(--vpp-fg);
  font-family: var(--vpp-font);
  font-size: 13.5px;
  line-height: 1.5;
}
.vpp-shell {
  max-width: 1280px;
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
  gap: 10px;
  padding: 12px 16px;
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-top: 3px solid var(--vpp-accent);
  border-radius: 10px;
}
.vpp-brand { display: flex; align-items: center; gap: 10px; }
.vpp-emblem { flex-shrink: 0; display: block; }
.vpp-emb-l-rim { fill: #cbd5e1; }
.vpp-emb-l-in  { fill: #181a1f; }
.vpp-emb-l-tr  { stroke: #949ba6; }
.vpp-emb-l-nd  { fill: #949ba6; }
.vpp-emb-r-rim { fill: #d91e2a; }
.vpp-emb-r-in  { fill: #111215; }
.vpp-emb-r-tr  { stroke: #d91e2a; }
.vpp-emb-r-nd  { fill: #d91e2a; }
.vpp-emb-pin   { fill: #d91e2a; }
.vpp-emb-sh    { fill: #b21620; }
html[data-theme="light"] .vpp-emb-l-rim { fill: #111318; }
html[data-theme="light"] .vpp-emb-l-in  { fill: #1e2128; }
html[data-theme="light"] .vpp-emb-l-tr  { stroke: #8b93a1; }
html[data-theme="light"] .vpp-emb-l-nd  { fill: #8b93a1; }
html[data-theme="light"] .vpp-emb-r-rim { fill: #b91622; }
html[data-theme="light"] .vpp-emb-r-in  { fill: #ffffff; }
html[data-theme="light"] .vpp-emb-r-tr  { stroke: #b91622; }
html[data-theme="light"] .vpp-emb-r-nd  { fill: #b91622; }
html[data-theme="light"] .vpp-emb-pin   { fill: #b91622; }
html[data-theme="light"] .vpp-emb-sh    { fill: #8f101a; }
.vpp-title { font-size: 16px; font-weight: 700; letter-spacing: -0.01em; color: var(--vpp-fg); }
.vpp-sub { font-size: 12px; color: var(--vpp-fg-muted); }
.vpp-toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; }
.vpp-tabs {
  display: flex;
  flex-wrap: wrap;
  gap: 6px;
  padding: 6px;
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 10px;
}
.vpp-tab {
  background: transparent;
  color: var(--vpp-fg-muted);
  border: 1px solid transparent;
  border-radius: 7px;
  padding: 6px 12px;
  font-size: 12.5px;
  font-weight: 600;
  cursor: pointer;
}
.vpp-tab:hover { color: var(--vpp-fg); background: var(--vpp-bg-muted); }
.vpp-tab[aria-selected="true"] {
  color: var(--vpp-fg);
  background: var(--vpp-accent-soft);
  border-color: var(--vpp-accent);
}
.vpp-panel { display: none; flex-direction: column; gap: 12px; }
.vpp-panel.is-active { display: flex; }
.vpp-kpis {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  gap: 8px;
}
.vpp-kpi {
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 8px;
  padding: 10px 12px;
}
.vpp-kpi-label {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.05em;
  color: var(--vpp-fg-muted);
}
.vpp-kpi-val { font-size: 20px; font-weight: 700; margin-top: 2px; color: var(--vpp-fg); }
.vpp-kpi-sub { font-size: 11.5px; color: var(--vpp-fg-muted); margin-top: 2px; }
.vpp-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(360px, 1fr));
  gap: 12px;
}
.vpp-split {
  display: grid;
  grid-template-columns: minmax(340px, 1.15fr) minmax(340px, 1fr);
  gap: 12px;
}
@media (max-width: 900px) { .vpp-split { grid-template-columns: 1fr; } }
.vpp-card {
  background: var(--vpp-bg-card);
  border: 1px solid var(--vpp-border);
  border-radius: 9px;
  padding: 12px 14px;
  display: flex;
  flex-direction: column;
  gap: 10px;
}
.vpp-card-head {
  display: flex;
  flex-wrap: wrap;
  justify-content: space-between;
  align-items: center;
  gap: 8px;
  font-weight: 700;
  font-size: 13.5px;
  color: var(--vpp-fg);
}
.vpp-btn {
  background: var(--vpp-bg-muted);
  color: var(--vpp-fg);
  border: 1px solid var(--vpp-border);
  border-radius: 6px;
  padding: 5px 10px;
  font-size: 12px;
  font-weight: 500;
  cursor: pointer;
}
.vpp-btn:hover { border-color: var(--vpp-accent); }
.vpp-btn-primary {
  background: var(--vpp-accent-soft);
  border-color: var(--vpp-accent);
  color: var(--vpp-fg);
  font-weight: 600;
}
.vpp-btn-active {
  background: var(--vpp-accent-soft);
  border-color: var(--vpp-accent);
  font-weight: 600;
}
.vpp-input, .vpp-select, .vpp-textarea {
  background: var(--vpp-bg);
  color: var(--vpp-fg);
  border: 1px solid var(--vpp-border);
  border-radius: 6px;
  padding: 6px 8px;
  font-size: 12.5px;
  font-family: var(--vpp-font);
}
.vpp-input:focus, .vpp-select:focus, .vpp-textarea:focus { outline: none; border-color: var(--vpp-accent); }
.vpp-textarea { width: 100%; min-height: 54px; resize: vertical; }
.vpp-list { display: flex; flex-direction: column; gap: 8px; }
.vpp-scroll { max-height: 600px; overflow-y: auto; padding-right: 2px; }
.vpp-row {
  background: var(--vpp-bg-elevated);
  border: 1px solid var(--vpp-border);
  border-radius: 8px;
  padding: 10px 12px;
  display: flex;
  flex-direction: column;
  gap: 7px;
}
.vpp-row-click { cursor: pointer; }
.vpp-row-click:hover { border-color: var(--vpp-accent); background: var(--vpp-bg-muted); }
.vpp-row-selected {
  border-color: var(--vpp-accent);
  background: var(--vpp-accent-soft);
  box-shadow: inset 0 0 0 1px var(--vpp-accent);
}
.vpp-row-waived { border-left: 3px solid var(--vpp-ok); }
.vpp-row-invalidated { border-left: 3px solid var(--vpp-danger); }
.vpp-kpi-click { cursor: pointer; }
.vpp-kpi-click:hover { border-color: var(--vpp-accent); }
.vpp-row-top {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.vpp-row-label {
  display: flex;
  align-items: center;
  gap: 7px;
  font-weight: 600;
  color: var(--vpp-fg);
  cursor: pointer;
}
.vpp-badge {
  display: inline-block;
  padding: 2px 8px;
  border-radius: 999px;
  font-size: 11px;
  font-weight: 700;
  background: var(--vpp-bg-muted);
  color: var(--vpp-fg);
}
.vpp-badge-danger { background: var(--vpp-danger-soft); color: var(--vpp-danger); }
.vpp-badge-warn { background: var(--vpp-warn-soft); color: var(--vpp-warn); }
.vpp-badge-ok { background: var(--vpp-ok-soft); color: var(--vpp-ok); }
.vpp-badge-accent { background: var(--vpp-accent-soft); color: var(--vpp-accent); }
.vpp-meta-strip {
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  gap: 6px 10px;
}
.vpp-kv-inline {
  display: inline-flex;
  align-items: center;
  gap: 5px;
  font-size: 12px;
}
.vpp-kv-key {
  font-weight: 700;
  color: var(--vpp-fg-secondary);
}
.vpp-kv-val {
  display: inline-block;
  font-weight: 600;
  color: var(--vpp-fg);
  background: var(--vpp-chip-bg);
  border: 1px solid var(--vpp-border);
  border-radius: 5px;
  padding: 1px 7px;
  font-size: 12px;
  word-break: break-word;
}
.vpp-kv-val-accent { background: var(--vpp-accent-soft); border-color: var(--vpp-accent); color: var(--vpp-accent); }
.vpp-kv-val-danger { background: var(--vpp-danger-soft); border-color: var(--vpp-danger); color: var(--vpp-danger); }
.vpp-kv-val-warn { background: var(--vpp-warn-soft); border-color: var(--vpp-warn); color: var(--vpp-warn); }
.vpp-kv-val-ok { background: var(--vpp-ok-soft); border-color: var(--vpp-ok); color: var(--vpp-ok); }
.vpp-cve-pill {
  font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
  font-size: 12px;
  font-weight: 700;
  padding: 2px 7px;
  border-radius: 5px;
  background: var(--vpp-accent-soft);
  color: var(--vpp-accent);
  border: 1px solid var(--vpp-accent);
}
.vpp-finding-title { font-weight: 600; font-size: 13px; color: var(--vpp-fg); }
.vpp-inspector-title { font-weight: 700; font-size: 14px; color: var(--vpp-fg); line-height: 1.4; }
.vpp-kv-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
  gap: 7px;
}
.vpp-kv-cell {
  background: var(--vpp-bg-elevated);
  border: 1px solid var(--vpp-border);
  border-radius: 7px;
  padding: 7px 10px;
  display: flex;
  flex-direction: column;
  gap: 4px;
}
.vpp-kv-cell-label {
  font-size: 10.5px;
  font-weight: 700;
  text-transform: uppercase;
  letter-spacing: 0.04em;
  color: var(--vpp-fg-muted);
}
.vpp-kv-cell-val {
  font-size: 12.5px;
  font-weight: 600;
  color: var(--vpp-fg);
  word-break: break-word;
}
.vpp-detail-block {
  background: var(--vpp-bg-elevated);
  border: 1px solid var(--vpp-border);
  border-left: 3px solid var(--vpp-accent);
  border-radius: 7px;
  padding: 8px 11px;
  color: var(--vpp-fg-secondary);
  font-size: 12.5px;
  line-height: 1.5;
}
.vpp-detail-item {
  background: var(--vpp-bg-elevated);
  border: 1px solid var(--vpp-border);
  border-radius: 7px;
  padding: 8px 10px;
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
  color: var(--vpp-fg-secondary);
  font-size: 12px;
}
.vpp-section-head {
  font-size: 12.5px;
  font-weight: 700;
  color: var(--vpp-fg);
  padding-top: 6px;
  border-top: 1px solid var(--vpp-border);
  display: flex;
  flex-wrap: wrap;
  align-items: center;
  justify-content: space-between;
  gap: 6px;
}
.vpp-summary-toggle {
  cursor: pointer;
  font-weight: 700;
  font-size: 12px;
  color: var(--vpp-fg-secondary);
  padding: 4px 0;
}
.vpp-sim-box {
  border: 1px dashed var(--vpp-accent);
  border-radius: 7px;
  padding: 10px 12px;
  background: var(--vpp-accent-soft);
  display: flex;
  flex-direction: column;
  gap: 8px;
}
.vpp-callout {
  border-radius: 7px;
  padding: 9px 12px;
  font-size: 12.5px;
  font-weight: 600;
  border: 1px solid var(--vpp-border);
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.vpp-callout-warn { background: var(--vpp-danger-soft); border-color: var(--vpp-danger); color: var(--vpp-danger); }
.vpp-callout-ok { background: var(--vpp-ok-soft); border-color: var(--vpp-ok); color: var(--vpp-ok); }
.vpp-bar-wrap { display: flex; align-items: center; gap: 8px; font-size: 12px; color: var(--vpp-fg); }
.vpp-bar-label { min-width: 145px; max-width: 220px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; font-weight: 600; color: var(--vpp-fg); }
.vpp-bar-track {
  flex: 1;
  height: 8px;
  background: var(--vpp-bg-muted);
  border-radius: 4px;
  overflow: hidden;
}
.vpp-bar-fill { height: 100%; background: var(--vpp-accent); border-radius: 4px; }
.vpp-bar-danger { background: var(--vpp-danger); }
.vpp-bar-warn { background: var(--vpp-warn); }
.vpp-bar-ok { background: var(--vpp-ok); }
.vpp-mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }
.vpp-pre {
  background: var(--vpp-bg);
  color: var(--vpp-fg);
  border: 1px solid var(--vpp-border);
  border-radius: 6px;
  padding: 8px;
  overflow-x: auto;
  max-height: 220px;
  font-size: 11.5px;
  white-space: pre-wrap;
  word-break: break-word;
}
.vpp-table-wrap { overflow-x: auto; flex-shrink: 0; }
.vpp-table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
.vpp-table th, .vpp-table td {
  text-align: left;
  padding: 7px 8px;
  border-bottom: 1px solid var(--vpp-border);
  vertical-align: top;
}
.vpp-table th { font-size: 11px; font-weight: 700; text-transform: uppercase; letter-spacing: 0.04em; color: var(--vpp-fg-muted); }
.vpp-form-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
  gap: 8px;
}
.vpp-field { display: flex; flex-direction: column; gap: 4px; font-size: 12px; font-weight: 600; color: var(--vpp-fg-secondary); }
.vpp-quick-tag { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; }
.vpp-input-sm, .vpp-select-sm { padding: 3px 6px; font-size: 11.5px; max-width: 118px; }
.vpp-handoff-box { border: 1px solid var(--vpp-border); border-radius: 7px; padding: 10px 12px; background: var(--vpp-bg-elevated); display: flex; flex-direction: column; gap: 8px; }
.vpp-empty { color: var(--vpp-fg-muted); font-size: 12.5px; padding: 6px 0; }
.vpp-md { display: block; font-size: 12.5px; line-height: 1.55; max-height: 760px; overflow-y: auto; padding: 10px 12px; background: var(--vpp-bg); border: 1px solid var(--vpp-border); border-radius: 6px; }
.vpp-md > * + * { margin-top: 8px; }
.vpp-md h2, .vpp-md h3, .vpp-md h4 { margin: 6px 0 2px; color: var(--vpp-fg); }
.vpp-md h2 { font-size: 14.5px; border-bottom: 1px solid var(--vpp-border); padding-bottom: 3px; }
.vpp-md h3 { font-size: 13.5px; }
.vpp-md h4 { font-size: 12.5px; color: var(--vpp-fg-secondary); }
.vpp-md p { margin: 2px 0; color: var(--vpp-fg-secondary); }
.vpp-md ul { margin: 2px 0 4px 18px; padding: 0; }
.vpp-md li { margin: 2px 0; color: var(--vpp-fg-secondary); }
.vpp-md blockquote { margin: 2px 0; padding: 4px 8px; border-left: 3px solid var(--vpp-accent); background: var(--vpp-bg-elevated); color: var(--vpp-fg-secondary); }
.vpp-md code { background: var(--vpp-chip-bg); padding: 1px 4px; border-radius: 4px; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.5px; }
.vpp-md hr { border: 0; border-top: 1px solid var(--vpp-border); margin: 4px 0; }
.vpp-viewer-pre { max-height: 760px; margin: 0; }
.vpp-hidden { display: none !important; }
"""

_WORKBENCH_JS = """
(function () {
  var FALLBACK_TARGET_ORIGIN = String.fromCharCode(42);
  var RPC_TIMEOUT_MS = 30000;
  var hostOrigin = null;
  var initRpcId = null;
  var nextRpcId = 1;
  var pendingCalls = Object.create(null);

  function readMeta(name, fallbackVal) {
    var tag = document.querySelector('meta[name="' + name + '"]');
    return tag && tag.getAttribute("content") !== null ? String(tag.getAttribute("content")) : fallbackVal;
  }

  var GUI_MODE = readMeta("vpp-gui-mode", "mcp");
  var CSRF_TOKEN = readMeta("vpp-csrf", "");
  var ALLOW_WRITE = readMeta("vpp-allow-write", "false") === "true";
  var INITIAL_RUN_ID = readMeta("vpp-initial-run", "") || null;

  var state = {
    mode: GUI_MODE,
    allowWrite: ALLOW_WRITE,
    activeTab: GUI_MODE === "static-simulator" ? "simulator" : "overview",
    runId: INITIAL_RUN_ID,
    runs: [],
    hasAssetsPath: false,
    hasDecisionsPath: false,
    overview: null,
    actions: [],
    actionsRunId: null,
    preKevRunId: null,
    loadSeq: 0,
    actionTypeFilter: "all",
    selectedActionIds: Object.create(null),
    activeSimGoal: null,
    activeSimTargetRiskPct: null,
    simResult: null,
    handoffPreview: null,
    handoffPreviewKey: null,
    handoffMsg: "",
    snapshot: null,
    preKevFindings: [],
    findings: [],
    findingsTotal: 0,
    findingsOffset: 0,
    findingsPageSize: 100,
    findingsFilter: "all",
    findingsSearch: "",
    selectedFindingId: null,
    lastPrefilledFindingId: null,
    findingDetail: null,
    assetsOverview: null,
    assetsSha256: null,
    assetsFilter: "all",
    assetFragment: null,
    fragmentMsg: "",
    deferralsOverview: null,
    decisionsSha256: null,
    deferralsFilter: "all",
    decisionFragment: null,
    decisionFragmentMsg: "",
    diffReport: null,
    triageRuns: null,
    triageFiles: [],
    triageActiveFile: null,
    triageInspectRef: null,
    triageRawMode: false,
    triageBanner: null,
    triageCliMode: "plan",
    triageHandoffs: [],
    triageWaiverEvidence: null,
    manifestVerify: null,
    exportMsg: "",
    formMsg: "",
    promoteMsg: "",
    statusText: "Initializing..."
  };

  function hasOwn(obj, key) {
    return Object.prototype.hasOwnProperty.call(obj, key);
  }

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
    if (!node) { return; }
    while (node.firstChild) {
      node.removeChild(node.firstChild);
    }
  }

  function safeNum(v, dflt) {
    var n = Number(v);
    return Number.isFinite(n) ? n : (dflt !== undefined ? dflt : 0);
  }

  function isThreeDaySla(bucket) {
    return String(bucket || "").trim().toLowerCase().indexOf("3-day") === 0;
  }

  function isP1Tier(tier) {
    var t = String(tier || "").trim().toUpperCase();
    return t === "P1" || t === "P1B" || t === "OAL-1" || t === "ACT";
  }

  function isP2Tier(tier) {
    var t = String(tier || "").trim().toUpperCase();
    return t === "P2" || t === "OAL-2" || t === "ATTEND";
  }

  function slaToneCls(bucket) {
    var b = String(bucket || "").trim().toLowerCase();
    if (b.indexOf("3-day") === 0) { return "vpp-kv-val-danger"; }
    if (b.indexOf("14-day") === 0) { return "vpp-kv-val-warn"; }
    return "";
  }

  function tierToneCls(tier) {
    if (isP1Tier(tier)) { return "vpp-kv-val-danger"; }
    if (isP2Tier(tier)) { return "vpp-kv-val-warn"; }
    return "vpp-kv-val-accent";
  }

  function scoreToneCls(score, band) {
    var b = String(band || "").trim().toLowerCase();
    var s = safeNum(score, 0);
    if (b === "critical" || s >= 8.0) { return "vpp-kv-val-danger"; }
    if (b === "high" || s >= 5.0) { return "vpp-kv-val-warn"; }
    return "vpp-kv-val-accent";
  }

  function kvInline(label, value, toneCls, isMono) {
    var wrap = el("span", "vpp-kv-inline");
    wrap.appendChild(el("strong", "vpp-kv-key", String(label) + ":"));
    var valCls = "vpp-kv-val" + (toneCls ? (" " + toneCls) : "") + (isMono ? " vpp-mono" : "");
    var valText = value !== undefined && value !== null && String(value) !== "" ? String(value) : "n/a";
    wrap.appendChild(el("span", valCls, valText));
    return wrap;
  }

  function kvCell(label, value, toneCls, isMono) {
    var cell = el("div", "vpp-kv-cell");
    cell.appendChild(el("div", "vpp-kv-cell-label", String(label)));
    var valText = value !== undefined && value !== null && String(value) !== "" ? String(value) : "n/a";
    if (toneCls) {
      var valWrap = el("div", "vpp-kv-cell-val");
      valWrap.appendChild(el("span", "vpp-kv-val " + toneCls + (isMono ? " vpp-mono" : ""), valText));
      cell.appendChild(valWrap);
    } else {
      cell.appendChild(el("div", "vpp-kv-cell-val" + (isMono ? " vpp-mono" : ""), valText));
    }
    return cell;
  }

  function normDecisionStatus(status) {
    return String(status || "active").trim().toLowerCase() || "active";
  }

  function isWaivedStatus(status) {
    var st = normDecisionStatus(status);
    return st === "deferred_valid" || st === "accepted_valid" || st === "mitigated" || st === "deferred" || st === "accepted";
  }

  function isInvalidatedStatus(status) {
    var st = normDecisionStatus(status);
    return st === "deferred_invalidated" || st === "accepted_invalidated" || st === "mitigated_invalidated";
  }

  function decisionBadgeSpec(status) {
    var st = normDecisionStatus(status);
    if (st === "deferred_valid" || st === "deferred") {
      return { label: "DEFERRED", cls: "vpp-badge vpp-badge-ok", kind: "deferred" };
    }
    if (st === "accepted_valid" || st === "accepted") {
      return { label: "ACCEPTED", cls: "vpp-badge vpp-badge-ok", kind: "accepted" };
    }
    if (st === "mitigated") {
      return { label: "MITIGATED", cls: "vpp-badge vpp-badge-ok", kind: "mitigated" };
    }
    if (st === "deferred_invalidated" || st === "accepted_invalidated" || st === "mitigated_invalidated") {
      return { label: "INVALIDATED WAIVER", cls: "vpp-badge vpp-badge-danger", kind: "invalidated" };
    }
    return null;
  }

  function formatAssumptionsText(assumptions) {
    if (!assumptions || typeof assumptions !== "object") { return "—"; }
    var parts = [];
    Object.keys(assumptions).forEach(function (k) {
      var v = assumptions[k];
      if (v !== undefined && v !== null && v !== "") {
        parts.push(String(k) + "=" + String(v));
      }
    });
    return parts.length ? parts.join(", ") : "none";
  }

  function getPostTargetOrigin() {
    return hostOrigin && hostOrigin !== "null" ? hostOrigin : FALLBACK_TARGET_ORIGIN;
  }

  function hasVerifiedHostOrigin() {
    return Boolean(hostOrigin && hostOrigin !== "null");
  }

  function postRpcNotification(method, params) {
    if (state.mode !== "mcp") { return; }
    if (!window.parent || window.parent === window) { return; }
    if (!hasVerifiedHostOrigin()) { return; }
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
      if (method !== "ui/initialize" && !hasVerifiedHostOrigin()) {
        reject(new Error("Unverified MCP host origin"));
        return;
      }
      var id = nextRpcId;
      nextRpcId += 1;
      if (method === "ui/initialize") {
        initRpcId = id;
      }
      var timer = window.setTimeout(function () {
        if (hasOwn(pendingCalls, id)) {
          delete pendingCalls[id];
          reject(new Error("MCP RPC timeout after " + String(RPC_TIMEOUT_MS) + "ms"));
        }
      }, RPC_TIMEOUT_MS);
      pendingCalls[id] = {
        resolve: function (val) {
          window.clearTimeout(timer);
          resolve(val);
        },
        reject: function (err) {
          window.clearTimeout(timer);
          reject(err);
        }
      };
      var targetOrigin = method === "ui/initialize" ? getPostTargetOrigin() : hostOrigin;
      window.parent.postMessage({
        jsonrpc: "2.0",
        id: id,
        method: method,
        params: params || {}
      }, targetOrigin);
    });
  }

  function applyHostContext(ctx) {
    if (!ctx || typeof ctx !== "object") { return; }
    if (ctx.theme === "light" || ctx.theme === "dark") {
      document.documentElement.setAttribute("data-theme", ctx.theme);
    }
    if (ctx.styles && ctx.styles.variables && typeof ctx.styles.variables === "object") {
      var vars = ctx.styles.variables;
      Object.keys(vars).forEach(function (k) {
        if (k.indexOf("--") === 0 && typeof vars[k] === "string") {
          var vLow = vars[k].toLowerCase();
          if (vLow.indexOf("url(") !== -1 || vLow.indexOf("expression(") !== -1 || vLow.indexOf("@import") !== -1) {
            return;
          }
          document.documentElement.style.setProperty(k, vars[k]);
        }
      });
    }
  }

  function extractToolErrorText(res) {
    if (res && res.structuredContent && res.structuredContent.error) {
      return String(res.structuredContent.error);
    }
    if (res && Array.isArray(res.content) && res.content[0] && res.content[0].text) {
      return String(res.content[0].text);
    }
    if (res && res.error) {
      return String(res.error);
    }
    return "Tool returned an error.";
  }

  function cleanParams(args) {
    var out = {};
    if (!args || typeof args !== "object") { return out; }
    Object.keys(args).forEach(function (k) {
      if (args[k] !== undefined && args[k] !== null) {
        out[k] = args[k];
      }
    });
    return out;
  }

  function callLoopbackRpc(method, params, extraHeaders) {
    var reqHeaders = {
      "Content-Type": "application/json",
      "X-VPP-CSRF": CSRF_TOKEN
    };
    if (extraHeaders && typeof extraHeaders === "object") {
      Object.keys(extraHeaders).forEach(function (hk) {
        if (extraHeaders[hk] !== undefined && extraHeaders[hk] !== null && String(extraHeaders[hk]) !== "") {
          reqHeaders[hk] = String(extraHeaders[hk]);
        }
      });
    }
    return window.fetch("./api/rpc", {
      method: "POST",
      headers: reqHeaders,
      body: JSON.stringify({
        method: method,
        params: cleanParams(params)
      })
    }).then(function (resp) {
      return resp.json().catch(function () {
        return { ok: false, error: "HTTP " + String(resp.status) };
      }).then(function (body) {
        if (!resp.ok || !body || body.ok === false) {
          var errMsg = (body && body.error) ? String(body.error) : ("HTTP " + String(resp.status));
          var err = new Error(errMsg);
          err.status = resp.status;
          if (body && hasOwn(body, "current_sha256")) {
            err.currentSha256 = body.current_sha256;
          }
          throw err;
        }
        return body.result;
      });
    });
  }

  function callServerTool(name, args, expectedLoadSeq) {
    if (state.mode === "static-simulator") {
      if (name === "vpp_simulate_remediation") {
        state.simResult = computeStaticSimulation(args && args.action_ids ? args.action_ids : []);
        state.statusText = "Offline simulation updated";
        renderAll();
      } else {
        state.statusText = "Offline static snapshot: live server actions are unavailable.";
        renderStatus();
      }
      return Promise.resolve(null);
    }
    state.statusText = "Running " + name + "...";
    renderStatus();
    if (state.mode === "loopback") {
      var reqSeq = expectedLoadSeq !== undefined ? expectedLoadSeq : state.loadSeq;
      return callLoopbackRpc(name, args).then(function (result) {
        if (reqSeq !== state.loadSeq) { return null; }
        applyToolStructuredData(result, name);
        state.statusText = "Ready";
        renderAll();
        return result;
      }).catch(function (err) {
        if (reqSeq !== state.loadSeq) { return null; }
        state.statusText = "Error (" + name + "): " + (err && err.message ? err.message : String(err));
        renderStatus();
        return null;
      });
    }
    return sendRpcRequest("tools/call", {
      name: name,
      arguments: cleanParams(args)
    }).then(function (res) {
      if (res && res.isError === true) {
        state.statusText = "Error (" + name + "): " + extractToolErrorText(res);
        renderStatus();
        return res;
      }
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
    if (!data || typeof data !== "object") { return; }
    if (hintName === "gui_list_runs") {
      if (Array.isArray(data.runs)) { state.runs = data.runs; }
      if (typeof data.allow_write === "boolean") { state.allowWrite = data.allow_write; }
      state.hasAssetsPath = Boolean(data.has_assets_path);
      state.hasDecisionsPath = Boolean(data.has_decisions_path);
      if (!state.runId && data.default_run_id) { state.runId = data.default_run_id; }
      return;
    }
    if (hintName === "gui_assets_overview") {
      state.assetsOverview = data;
      state.assetsSha256 = data.assets_sha256 ? String(data.assets_sha256) : null;
      return;
    }
    if (hintName === "gui_deferrals_overview") {
      state.deferralsOverview = data;
      state.decisionsSha256 = data.decisions_sha256 ? String(data.decisions_sha256) : null;
      return;
    }
    if (hintName === "vpp_query_findings_deferrals") {
      var dList = Array.isArray(data.findings) ? data.findings : [];
      var dValid = 0, aValid = 0, mCnt = 0, invCnt = 0;
      for (var di = 0; di < dList.length; di += 1) {
        var ds = normDecisionStatus(dList[di] && dList[di].decision_status);
        if (ds === "deferred_valid" || ds === "deferred") { dValid += 1; }
        else if (ds === "accepted_valid" || ds === "accepted") { aValid += 1; }
        else if (ds === "mitigated") { mCnt += 1; }
        else if (isInvalidatedStatus(ds)) { invCnt += 1; }
      }
      state.deferralsOverview = {
        run_id: data.run_id || state.runId,
        summary: {
          deferred_valid_count: dValid,
          accepted_valid_count: aValid,
          mitigated_count: mCnt,
          waived_total: dValid + aValid + mCnt,
          invalidated_count: invCnt,
          total_tagged_findings: dList.length,
          registry_rule_count: 0,
          unmatched_rule_count: 0
        },
        findings: dList,
        rules: []
      };
      return;
    }
    if (hintName === "vpp_verify_manifest") {
      state.manifestVerify = data;
      return;
    }
    if (hintName === "vpp_list_triage_runs") {
      state.triageRuns = data;
      return;
    }
    if (hintName === "gui_list_handoffs" && Array.isArray(data.handoffs)) {
      state.triageHandoffs = data.handoffs;
      return;
    }
    if (hintName === "vpp_create_triage_plan") {
      state.triageBanner = {
        kind: "ok",
        title: "MCP Triage Plan " + String(data.triage_id || ""),
        detail: "Status: " + String(data.status || "PLANNED") + " | Targets: " + String((data.summary && data.summary.target_count) || 0)
      };
      return;
    }
    var incomingRunId = data.run_id ? String(data.run_id) : null;
    if (incomingRunId && hintName !== "vpp_diff_and_drift") {
      if (state.runId && state.runId !== incomingRunId) {
        state.selectedActionIds = Object.create(null);
        state.activeSimGoal = null;
        state.activeSimTargetRiskPct = null;
        state.simResult = null;
        state.handoffPreview = null;
        state.handoffPreviewKey = null;
        state.handoffMsg = "";
        state.findingDetail = null;
        state.selectedFindingId = null;
        state.lastPrefilledFindingId = null;
        state.manifestVerify = null;
        state.assetsOverview = null;
        state.assetsSha256 = null;
        state.assetFragment = null;
        state.fragmentMsg = "";
        state.deferralsOverview = null;
        state.decisionsSha256 = null;
        state.decisionFragment = null;
        state.decisionFragmentMsg = "";
        state.preKevFindings = [];
        state.preKevRunId = null;
        state.triageRuns = null;
        state.triageFiles = [];
        state.triageActiveFile = null;
        state.triageInspectRef = null;
        state.triageBanner = null;
        state.triageHandoffs = [];
        state.triageWaiverEvidence = null;
      }
      state.runId = incomingRunId;
    }
    var effectiveRunId = incomingRunId || state.runId || null;
    if (data.summary && typeof data.summary === "object" && !data.base_run_id) {
      state.overview = data;
      if (Array.isArray(data.available_runs) && state.runs.length === 0) {
        state.runs = data.available_runs;
      }
      if (Array.isArray(data.top_remediation_actions) && (state.actions.length === 0 || state.actionsRunId !== effectiveRunId)) {
        state.actions = data.top_remediation_actions;
        state.actionsRunId = effectiveRunId;
      }
      var ovPreKev = Array.isArray(data.pre_kev_findings)
        ? data.pre_kev_findings
        : (Array.isArray(data.pre_kev_watch) ? data.pre_kev_watch : null);
      if (ovPreKev !== null && (state.preKevRunId !== effectiveRunId || state.preKevFindings.length === 0 || Array.isArray(data.pre_kev_findings))) {
        state.preKevFindings = ovPreKev;
        state.preKevRunId = effectiveRunId;
      }
    }
    if (Array.isArray(data.actions)) {
      state.actions = data.actions;
      state.actionsRunId = effectiveRunId;
    }
    if (Array.isArray(data.findings)) {
      state.findings = data.findings;
      state.findingsTotal = safeNum(data.total, data.findings.length);
      if (hasOwn(data, "offset")) {
        state.findingsOffset = Math.max(0, safeNum(data.offset, 0));
      }
      if (hintName === "vpp_query_findings") {
        var pre = [];
        for (var i = 0; i < data.findings.length; i += 1) {
          if (data.findings[i] && data.findings[i].pre_kev_flag) {
            pre.push(data.findings[i]);
          }
        }
        if (state.preKevRunId !== effectiveRunId || (pre.length > 0 && state.preKevFindings.length === 0)) {
          state.preKevFindings = pre;
          state.preKevRunId = effectiveRunId;
        }
      }
    }
    if (data.finding && data.score_trace) {
      state.findingDetail = data;
      state.selectedFindingId = data.finding.finding_id || state.selectedFindingId;
    }
    if (hasOwn(data, "risk_reduced") || hasOwn(data, "simulated_risk_after") || (data.delta && data.before && data.after)) {
      state.simResult = data;
      if (hintName === "vpp_simulate_remediation" && Array.isArray(data.matched_action_ids)) {
        state.selectedActionIds = Object.create(null);
        for (var sIdx = 0; sIdx < data.matched_action_ids.length; sIdx += 1) {
          state.selectedActionIds[data.matched_action_ids[sIdx]] = true;
        }
      }
    }
    if (data.base_run_id && data.target_run_id && data.summary) {
      state.diffReport = data;
    }
  }

  function handleMessage(event) {
    if (!event || !window.parent || event.source !== window.parent) { return; }
    if (hostOrigin !== null && event.origin !== hostOrigin) { return; }
    var msg = event.data;
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") { return; }
    var validId = hasOwn(msg, "id") && (typeof msg.id === "number" || typeof msg.id === "string");
    if (hostOrigin === null && validId && msg.id === initRpcId && event.origin && event.origin !== "null") {
      hostOrigin = event.origin;
    }
    if (validId && hasOwn(pendingCalls, msg.id)) {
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
      var innerRes = payload.result || payload;
      if (innerRes && innerRes.isError === true) {
        state.statusText = "Tool error: " + extractToolErrorText(innerRes);
        renderStatus();
        return;
      }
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

  function isShadowAsset(a) {
    if (!a || typeof a !== "object") { return false; }
    if (a.inventory_status === "unmatched_shadow") { return true; }
    if (a.inventory_status === "matched") { return false; }
    return !a.matched_rule_id;
  }

  /* ---- Offline Static-Simulator Set-Cover Engine ---- */
  function normalizeSnapshot(raw) {
    if (!raw || typeof raw !== "object") { return null; }
    var rawFindings = Array.isArray(raw.findings) ? raw.findings : [];
    var normFindings = [];
    var fidToIdx = Object.create(null);
    for (var i = 0; i < rawFindings.length; i += 1) {
      var f = rawFindings[i] || {};
      var fid = String(f.finding_id || f.id || ("f_" + i));
      var sc = safeNum(f.operational_score !== undefined ? f.operational_score : (f.score !== undefined ? f.score : f.op_score), 0);
      if (sc < 0) { sc = 0; }
      var nf = {
        idx: i,
        finding_id: fid,
        primary_cve: f.primary_cve || f.cve || "",
        title: f.title || fid,
        hostname: f.hostname || f.asset || "",
        ip_address: f.ip_address || "",
        operational_score: sc,
        in_kev: Boolean(f.in_kev !== undefined ? f.in_kev : f.kev),
        pre_kev_flag: Boolean(f.pre_kev_flag !== undefined ? f.pre_kev_flag : f.pre_kev),
        priority_tier: String(f.priority_tier || f.tier || "").toUpperCase(),
        sla_bucket: String(f.sla_bucket || f.sla || "Unclassified"),
        scoring_track: String(f.scoring_track || f.track || "cve_threat"),
        inventory_status: String(f.inventory_status || (f.shadow ? "unmatched_shadow" : "matched")),
        decision_status: normDecisionStatus(f.decision_status),
        decision_id: f.decision_id || null
      };
      fidToIdx[fid] = i;
      normFindings.push(nf);
    }
    var rawActions = Array.isArray(raw.actions) ? raw.actions : [];
    var normActions = [];
    for (var j = 0; j < rawActions.length; j += 1) {
      var a = rawActions[j] || {};
      var idxList = [];
      var seenIdx = Object.create(null);
      var rawIdx = Array.isArray(a.finding_indices) ? a.finding_indices : (Array.isArray(a.f_idx) ? a.f_idx : (Array.isArray(a.indices) ? a.indices : null));
      if (rawIdx) {
        for (var k = 0; k < rawIdx.length; k += 1) {
          var ii = Number(rawIdx[k]);
          if (Number.isInteger(ii) && ii >= 0 && ii < normFindings.length && !hasOwn(seenIdx, ii)) {
            seenIdx[ii] = true;
            idxList.push(ii);
          }
        }
      } else {
        var rawFids = Array.isArray(a.finding_ids) ? a.finding_ids : (Array.isArray(a.fids) ? a.fids : []);
        for (var m = 0; m < rawFids.length; m += 1) {
          var fk = String(rawFids[m]);
          if (hasOwn(fidToIdx, fk)) {
            var mi = fidToIdx[fk];
            if (!hasOwn(seenIdx, mi)) {
              seenIdx[mi] = true;
              idxList.push(mi);
            }
          }
        }
      }
      var sla3Count = 0;
      for (var sIdx = 0; sIdx < idxList.length; sIdx += 1) {
        if (isThreeDaySla(normFindings[idxList[sIdx]].sla_bucket)) { sla3Count += 1; }
      }
      var na = Object.assign({}, a);
      na.action_id = String(a.action_id || a.id || ("act_" + j));
      na.rank = safeNum(a.rank, j + 1);
      na.action_type = String(a.action_type || a.type || "remediate_service");
      na.title = String(a.title || a.target_key || na.action_id);
      na.operational_risk_reduced = safeNum(a.operational_risk_reduced !== undefined ? a.operational_risk_reduced : a.risk_reduced, 0);
      na.cumulative_risk_share = safeNum(a.cumulative_risk_share !== undefined ? a.cumulative_risk_share : a.cum_share, 0);
      na._finding_indices = idxList;
      na.sla_3d_count = a.sla_3d_count !== undefined ? safeNum(a.sla_3d_count, sla3Count) : sla3Count;
      normActions.push(na);
    }
    var rawAssets = Array.isArray(raw.assets) ? raw.assets : [];
    var derivedShadows = rawAssets.filter(isShadowAsset);
    var rawShadows = (Array.isArray(raw.shadow_assets) && raw.shadow_assets.length > 0)
      ? raw.shadow_assets
      : derivedShadows;
    return {
      run_id: raw.run_id || INITIAL_RUN_ID || "offline-snapshot",
      profile: raw.profile || (raw.run_meta && raw.run_meta.profile) || "default",
      run_meta: raw.run_meta || { run_id: raw.run_id || "offline-snapshot", profile: raw.profile || "default" },
      summary: raw.summary || null,
      findings: normFindings,
      actions: normActions,
      assets: rawAssets,
      shadow_assets: rawShadows,
      deferred_findings: Array.isArray(raw.deferred_findings) ? raw.deferred_findings : normFindings.filter(function (x) { return normDecisionStatus(x.decision_status) !== "active"; }),
      pre_kev_findings: Array.isArray(raw.pre_kev_findings) ? raw.pre_kev_findings : normFindings.filter(function (x) { return x.pre_kev_flag; }),
      diff: raw.diff || null
    };
  }

  function metricsForFindingSubset(findings, excludeSet) {
    var findingCount = 0;
    var kevCount = 0;
    var p1Count = 0;
    var p2Count = 0;
    var preKevCount = 0;
    var sla3Count = 0;
    var riskSum = 0;
    var bySla = Object.create(null);
    for (var i = 0; i < findings.length; i += 1) {
      if (excludeSet && hasOwn(excludeSet, i)) { continue; }
      var f = findings[i];
      findingCount += 1;
      if (f.in_kev) { kevCount += 1; }
      if (isP1Tier(f.priority_tier)) { p1Count += 1; }
      if (isP2Tier(f.priority_tier)) { p2Count += 1; }
      if (f.pre_kev_flag) { preKevCount += 1; }
      if (isThreeDaySla(f.sla_bucket)) { sla3Count += 1; }
      bySla[f.sla_bucket] = (bySla[f.sla_bucket] || 0) + 1;
      riskSum += safeNum(f.operational_score, 0);
    }
    return {
      finding_count: findingCount,
      kev_count: kevCount,
      p1_count: p1Count,
      p2_count: p2Count,
      pre_kev_count: preKevCount,
      sla_3d_count: sla3Count,
      by_sla_bucket: bySla,
      total_operational_risk: Math.round(riskSum * 10000) / 10000
    };
  }

  function computeStaticSimulation(actionIds) {
    if (!state.snapshot) { return null; }
    var findings = state.snapshot.findings;
    var actionsById = Object.create(null);
    for (var i = 0; i < state.actions.length; i += 1) {
      actionsById[state.actions[i].action_id] = state.actions[i];
    }
    var covered = Object.create(null);
    var matched = [];
    for (var j = 0; j < actionIds.length; j += 1) {
      var aid = String(actionIds[j]);
      if (!hasOwn(actionsById, aid)) { continue; }
      matched.push(aid);
      var idxs = actionsById[aid]._finding_indices || [];
      for (var k = 0; k < idxs.length; k += 1) {
        covered[idxs[k]] = true;
      }
    }
    var before = metricsForFindingSubset(findings, null);
    var after = metricsForFindingSubset(findings, covered);
    var riskRed = Math.max(0, Math.round((before.total_operational_risk - after.total_operational_risk) * 10000) / 10000);
    var pct = before.total_operational_risk > 0 ? Math.round((riskRed / before.total_operational_risk) * 10000) / 100 : 0;
    var bySla = Object.create(null);
    Object.keys(before.by_sla_bucket).forEach(function (bk) {
      var bv = safeNum(before.by_sla_bucket[bk], 0);
      var av = safeNum(after.by_sla_bucket[bk], 0);
      bySla[bk] = { before: bv, after: av, resolved: Math.max(0, bv - av) };
    });
    var unresolvedKevs = [];
    for (var u = 0; u < findings.length; u += 1) {
      if (!hasOwn(covered, u) && findings[u].in_kev) {
        unresolvedKevs.push(String(findings[u].primary_cve || findings[u].finding_id));
      }
    }
    return {
      run_id: state.runId,
      before: before,
      after: after,
      by_sla: bySla,
      unresolved_kevs: unresolvedKevs,
      delta: {
        finding_count: before.finding_count - after.finding_count,
        kev_count: before.kev_count - after.kev_count,
        p1_count: before.p1_count - after.p1_count,
        p2_count: before.p2_count - after.p2_count,
        pre_kev_count: before.pre_kev_count - after.pre_kev_count,
        sla_3d_count: before.sla_3d_count - after.sla_3d_count,
        total_operational_risk: riskRed
      },
      matched_action_ids: matched,
      action_ids: matched,
      total_risk_before: before.total_operational_risk,
      simulated_risk_after: after.total_operational_risk,
      risk_reduced: riskRed,
      risk_reduction_pct: pct,
      findings_resolved: before.finding_count - after.finding_count,
      kev_resolved: before.kev_count - after.kev_count,
      pre_kev_resolved: before.pre_kev_count - after.pre_kev_count,
      p1_resolved: before.p1_count - after.p1_count
    };
  }

  function loadStaticSnapshot() {
    var tag = document.getElementById("vpp-sim-snapshot");
    if (!tag || !tag.textContent) {
      state.statusText = "No embedded simulator snapshot found";
      renderAll();
      return;
    }
    try {
      var parsed = JSON.parse(tag.textContent);
      var snap = normalizeSnapshot(parsed);
      state.snapshot = snap;
      state.runId = snap.run_id;
      state.actions = snap.actions;
      state.actionsRunId = snap.run_id || null;
      state.findings = snap.findings;
      state.findingsTotal = snap.findings.length;
      state.findingsOffset = 0;
      state.preKevFindings = snap.pre_kev_findings;
      state.preKevRunId = snap.run_id || null;
      state.diffReport = snap.diff;
      var snapDefList = Array.isArray(snap.deferred_findings) ? snap.deferred_findings : [];
      var sdDef = 0, sdAcc = 0, sdMit = 0, sdInv = 0;
      for (var sdi = 0; sdi < snapDefList.length; sdi += 1) {
        var sdSt = normDecisionStatus(snapDefList[sdi] && snapDefList[sdi].decision_status);
        if (sdSt === "deferred_valid" || sdSt === "deferred") { sdDef += 1; }
        else if (sdSt === "accepted_valid" || sdSt === "accepted") { sdAcc += 1; }
        else if (sdSt === "mitigated") { sdMit += 1; }
        else if (isInvalidatedStatus(sdSt)) { sdInv += 1; }
      }
      state.deferralsOverview = {
        run_id: snap.run_id,
        summary: {
          deferred_valid_count: sdDef,
          accepted_valid_count: sdAcc,
          mitigated_count: sdMit,
          waived_total: sdDef + sdAcc + sdMit,
          invalidated_count: sdInv,
          total_tagged_findings: snapDefList.length,
          registry_rule_count: 0,
          unmatched_rule_count: 0
        },
        findings: snapDefList,
        rules: []
      };
      if (snap.assets && snap.assets.length > 0) {
        var totalAssetsCnt = Math.max(
          snap.assets.length,
          snap.summary ? safeNum(snap.summary.total_assets, 0) : 0
        );
        var assetShadowCnt = snap.assets.filter(isShadowAsset).length;
        var summaryShadowCnt = snap.summary ? safeNum(snap.summary.shadow_assets, 0) : 0;
        var shadowCnt = snap.shadow_assets.length > 0
          ? Math.max(snap.shadow_assets.length, assetShadowCnt, summaryShadowCnt)
          : Math.max(assetShadowCnt, summaryShadowCnt);
        shadowCnt = Math.min(totalAssetsCnt, Math.max(0, shadowCnt));
        var matchedCnt = Math.max(0, totalAssetsCnt - shadowCnt);
        state.assetsOverview = {
          run_id: snap.run_id,
          total_assets: totalAssetsCnt,
          matched_assets: matchedCnt,
          shadow_assets_count: shadowCnt,
          coverage_pct: totalAssetsCnt > 0 ? Math.round((matchedCnt / totalAssetsCnt) * 1000) / 10 : 100,
          assets: snap.assets,
          shadow_assets: snap.shadow_assets,
          stale_rules: []
        };
      }
      var byTier = Object.create(null);
      var bySla = Object.create(null);
      var kevCnt = 0;
      var pkCnt = 0;
      for (var i = 0; i < snap.findings.length; i += 1) {
        var f = snap.findings[i];
        if (f.priority_tier) { byTier[f.priority_tier] = (byTier[f.priority_tier] || 0) + 1; }
        bySla[f.sla_bucket] = (bySla[f.sla_bucket] || 0) + 1;
        if (f.in_kev) { kevCnt += 1; }
        if (f.pre_kev_flag) { pkCnt += 1; }
      }
      state.overview = {
        run_id: snap.run_id,
        run_meta: snap.run_meta,
        summary: snap.summary || {
          run_id: snap.run_id,
          total_findings: snap.findings.length,
          total_assets: 0,
          shadow_assets: snap.shadow_assets.length,
          kev_findings: kevCnt,
          pre_kev_findings: pkCnt,
          remediation_action_count: snap.actions.length,
          by_priority_tier: byTier,
          by_sla_bucket: bySla,
          by_decision_status: {}
        },
        top_remediation_actions: snap.actions,
        pre_kev_findings: snap.pre_kev_findings,
        shadow_assets: snap.shadow_assets
      };
      state.simResult = computeStaticSimulation([]);
      state.statusText = "Offline What-If Simulator ready (0 network calls)";
    } catch (err) {
      state.statusText = "Failed to parse embedded snapshot: " + String(err.message || err);
    }
    renderAll();
  }

  /* ---- UI Actions & Presets ---- */
  function switchTab(tabId) {
    state.activeTab = tabId;
    var tabs = document.querySelectorAll(".vpp-tab");
    for (var i = 0; i < tabs.length; i += 1) {
      var isSel = tabs[i].getAttribute("data-tab") === tabId;
      tabs[i].setAttribute("aria-selected", isSel ? "true" : "false");
    }
    var panels = document.querySelectorAll(".vpp-panel");
    for (var j = 0; j < panels.length; j += 1) {
      var pMatch = panels[j].getAttribute("data-panel") === tabId;
      if (pMatch) { panels[j].classList.add("is-active"); }
      else { panels[j].classList.remove("is-active"); }
    }
    if (state.mode === "loopback") {
      if (tabId === "findings" && state.findings.length === 0) { loadFindings(); }
      if (tabId === "assets" && !state.assetsOverview) {
        callServerTool("gui_assets_overview", { run_id: state.runId || undefined });
      }
      if (tabId === "deferrals" && !state.deferralsOverview) {
        callServerTool("gui_deferrals_overview", { run_id: state.runId || undefined });
      }
      if (tabId === "diff" && !state.diffReport && state.runs.length >= 2) {
        callServerTool("vpp_diff_and_drift", { target_run_id: state.runId || undefined });
      }
      if (tabId === "triage") {
        if (!state.triageRuns) {
          callServerTool("vpp_list_triage_runs", { run_id: state.runId || undefined, limit: 50 });
        }
        if (state.triageHandoffs.length === 0) {
          callServerTool("gui_list_handoffs", { run_id: state.runId || undefined, limit: 25 });
        }
      }
    } else if (state.mode === "mcp" && tabId === "triage" && !state.triageRuns) {
      callServerTool("vpp_list_triage_runs", { run_id: state.runId || undefined, limit: 50 });
    } else if (state.mode === "mcp" && tabId === "deferrals" && !state.deferralsOverview) {
      sendRpcRequest("tools/call", {
        name: "vpp_query_findings",
        arguments: cleanParams({ run_id: state.runId || undefined, decision_status: "non_active", limit: 200 })
      }).then(function (res) {
        if (res && res.structuredContent) {
          applyToolStructuredData(res.structuredContent, "vpp_query_findings_deferrals");
          renderAll();
        }
      }).catch(function () {});
    }
    postRpcNotification("ui/notifications/size-changed", {
      height: document.documentElement.scrollHeight || 640
    });
  }

  function triggerRemediationSimulation() {
    var chosen = [];
    Object.keys(state.selectedActionIds).forEach(function (aid) {
      if (state.selectedActionIds[aid]) { chosen.push(aid); }
    });
    if (state.mode === "static-simulator") {
      state.simResult = computeStaticSimulation(chosen);
      renderRemediation();
      return;
    }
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

  function applySimPreset(preset) {
    state.selectedActionIds = Object.create(null);
    state.activeSimGoal = null;
    state.activeSimTargetRiskPct = null;
    state.handoffPreview = null;
    state.handoffPreviewKey = null;
    var goalSel = document.getElementById("vpp-handoff-goal");
    var acts = state.actions || [];
    if (preset === "reset") {
      if (goalSel) { goalSel.value = ""; }
      triggerRemediationSimulation();
      return;
    }
    if (preset === "clear_kev") { state.activeSimGoal = "clear-kev"; }
    else if (preset === "clear_3d") { state.activeSimGoal = "clear-3day"; }
    else if (preset === "cut80") { state.activeSimGoal = "risk-pct"; state.activeSimTargetRiskPct = 80; }
    if (goalSel) { goalSel.value = state.activeSimGoal || ""; }
    if (state.mode !== "static-simulator") {
      var req = { run_id: state.runId || undefined };
      if (state.actionTypeFilter && state.actionTypeFilter !== "all") {
        req.action_types = [state.actionTypeFilter];
      }
      if (preset === "top3") { req.top_n = 3; }
      else if (preset === "clear_kev") { req.goal = "clear-kev"; }
      else if (preset === "clear_3d") { req.goal = "clear-3day"; }
      else if (preset === "cut80") { req.goal = "risk-pct"; req.target_risk_pct = 80; }
      callServerTool("vpp_simulate_remediation", req);
      return;
    }
    var filteredActs = acts;
    if (state.actionTypeFilter && state.actionTypeFilter !== "all") {
      filteredActs = [];
      for (var fa = 0; fa < acts.length; fa += 1) {
        if (String(acts[fa].action_type || "") === state.actionTypeFilter) {
          filteredActs.push(acts[fa]);
        }
      }
    }
    if (preset === "top3") {
      for (var i = 0; i < Math.min(3, filteredActs.length); i += 1) {
        state.selectedActionIds[filteredActs[i].action_id] = true;
      }
    } else if (preset === "clear_kev") {
      for (var j = 0; j < filteredActs.length; j += 1) {
        if (safeNum(filteredActs[j].kev_count, 0) > 0) {
          state.selectedActionIds[filteredActs[j].action_id] = true;
        }
      }
    } else if (preset === "clear_3d") {
      for (var k = 0; k < filteredActs.length; k += 1) {
        var a = filteredActs[k];
        var s3 = a.sla_3d_count !== undefined ? safeNum(a.sla_3d_count, 0) : (a.metadata && a.metadata.sla_3d_count !== undefined ? safeNum(a.metadata.sla_3d_count, 0) : -1);
        if (s3 > 0 || (s3 < 0 && (safeNum(a.kev_count, 0) > 0 || safeNum(a.p1_count, 0) > 0))) {
          state.selectedActionIds[a.action_id] = true;
        }
      }
    } else if (preset === "cut80") {
      var totalRisk = 0;
      for (var r = 0; r < filteredActs.length; r += 1) {
        totalRisk += safeNum(filteredActs[r].operational_risk_reduced, 0);
      }
      var accum = 0;
      for (var m = 0; m < filteredActs.length; m += 1) {
        state.selectedActionIds[filteredActs[m].action_id] = true;
        accum += safeNum(filteredActs[m].operational_risk_reduced, 0);
        var share = safeNum(filteredActs[m].cumulative_risk_share, 0);
        if ((state.actionTypeFilter === "all" && share >= 0.80) || (totalRisk > 0 && (accum / totalRisk) >= 0.80)) {
          break;
        }
      }
    }
    triggerRemediationSimulation();
  }

  function loadFindings(expectedLoadSeq) {
    if (state.mode === "static-simulator") {
      renderFindings();
      return Promise.resolve(null);
    }
    var params = {
      run_id: state.runId || undefined,
      limit: state.findingsPageSize,
      offset: state.findingsOffset
    };
    if (state.findingsFilter === "p1") { params.priority = "P1,P1B"; }
    else if (state.findingsFilter === "active") { params.decision_status = "active"; }
    else if (state.findingsFilter === "deferred") { params.decision_status = "waived"; }
    else if (state.findingsFilter === "invalidated") { params.decision_status = "invalidated"; }
    else if (state.findingsFilter === "kev") { params.in_kev = true; }
    else if (state.findingsFilter === "prekev") { params.pre_kev = true; }
    else if (state.findingsFilter === "shadow") { params.unmatched_shadow = true; }
    else if (state.findingsFilter === "track_a") { params.track = "cve_threat"; }
    else if (state.findingsFilter === "track_b") { params.track = "exposure_weakness"; }
    if (state.findingsSearch && state.findingsSearch.trim()) {
      params.search = state.findingsSearch.trim();
    }
    return callServerTool("vpp_query_findings", params, expectedLoadSeq);
  }

  function loadLoopbackRunData(runId) {
    state.loadSeq += 1;
    var seq = state.loadSeq;
    var targetRunId = runId || state.runId;
    var isRunSwitch = Boolean(state.runId && targetRunId && state.runId !== targetRunId);
    state.runId = targetRunId;
    state.actions = [];
    state.actionsRunId = null;
    state.findings = [];
    state.findingsTotal = 0;
    state.findingsOffset = 0;
    state.preKevFindings = [];
    state.preKevRunId = null;
    state.selectedActionIds = Object.create(null);
    state.activeSimGoal = null;
    state.activeSimTargetRiskPct = null;
    state.simResult = null;
    state.handoffPreview = null;
    state.handoffPreviewKey = null;
    state.handoffMsg = "";
    state.findingDetail = null;
    state.selectedFindingId = null;
    state.lastPrefilledFindingId = null;
    state.assetsOverview = null;
    state.assetsSha256 = null;
    state.assetFragment = null;
    state.fragmentMsg = "";
    state.deferralsOverview = null;
    state.decisionsSha256 = null;
    state.decisionFragment = null;
    state.decisionFragmentMsg = "";
    state.diffReport = null;
    state.triageRuns = null;
    state.triageHandoffs = [];
    if (isRunSwitch) {
      state.triageFiles = [];
      state.triageActiveFile = null;
      state.triageInspectRef = null;
      state.triageBanner = null;
      state.triageWaiverEvidence = null;
      state.manifestVerify = null;
    }
    var rArg = targetRunId ? { run_id: targetRunId } : {};
    return callServerTool("vpp_run_overview", rArg, seq).then(function () {
      if (seq !== state.loadSeq) { return null; }
      var rid = state.runId || targetRunId || undefined;
      return callServerTool("vpp_remediation_plan", { run_id: rid, limit: 100 }, seq);
    }).then(function () {
      if (seq !== state.loadSeq) { return null; }
      return loadFindings(seq);
    }).then(function () {
      if (seq !== state.loadSeq) { return null; }
      var rid = state.runId || targetRunId || undefined;
      return callServerTool("gui_assets_overview", { run_id: rid }, seq);
    }).then(function () {
      if (seq !== state.loadSeq) { return null; }
      var rid = state.runId || targetRunId || undefined;
      return callServerTool("gui_deferrals_overview", { run_id: rid }, seq);
    }).then(function () {
      if (seq !== state.loadSeq) { return null; }
      var rid = state.runId || targetRunId || undefined;
      return callServerTool("vpp_list_triage_runs", { run_id: rid, limit: 50 }, seq);
    });
  }

  /* ---- Renderers (100% DOM API, zero unsafe string HTML) ---- */
  function renderStatus() {
    var node = document.getElementById("vpp-status");
    if (node) { node.textContent = state.statusText; }
  }

  function renderRunSwitcher() {
    var sel = document.getElementById("vpp-run-select");
    var baseSel = document.getElementById("vpp-diff-base");
    var tgtSel = document.getElementById("vpp-diff-target");
    if (!sel) { return; }
    if (state.mode !== "loopback" || !state.runs.length) {
      sel.classList.add("vpp-hidden");
      return;
    }
    var prevBase = baseSel ? String(baseSel.value || "") : "";
    var prevTarget = tgtSel ? String(tgtSel.value || "") : "";
    var runIdSet = Object.create(null);
    for (var rIdx = 0; rIdx < state.runs.length; rIdx += 1) {
      runIdSet[String(state.runs[rIdx].run_id)] = true;
    }
    var keepBase = Boolean(prevBase && hasOwn(runIdSet, prevBase));
    var keepTarget = Boolean(prevTarget && hasOwn(runIdSet, prevTarget));
    sel.classList.remove("vpp-hidden");
    clearNode(sel);
    if (baseSel) { clearNode(baseSel); }
    if (tgtSel) { clearNode(tgtSel); }
    for (var i = 0; i < state.runs.length; i += 1) {
      var r = state.runs[i];
      var ridStr = String(r.run_id);
      var lbl = ridStr + " (" + String(r.profile || "default") + ", " + String(r.finding_count || 0) + " findings)";
      var opt = el("option", null, lbl);
      opt.value = ridStr;
      if (ridStr === state.runId) { opt.selected = true; }
      sel.appendChild(opt);
      if (baseSel) {
        var bOpt = el("option", null, ridStr);
        bOpt.value = ridStr;
        if (keepBase ? (ridStr === prevBase) : (i === 1)) { bOpt.selected = true; }
        baseSel.appendChild(bOpt);
      }
      if (tgtSel) {
        var tOpt = el("option", null, ridStr);
        tOpt.value = ridStr;
        if (keepTarget ? (ridStr === prevTarget) : (ridStr === state.runId || (i === 0 && !state.runId))) {
          tOpt.selected = true;
        }
        tgtSel.appendChild(tOpt);
      }
    }
    if (baseSel && keepBase) { baseSel.value = prevBase; }
    if (tgtSel && keepTarget) { tgtSel.value = prevTarget; }
  }

  function renderOverview() {
    var metaNode = document.getElementById("vpp-run-meta");
    var kpiGrid = document.getElementById("vpp-kpis");
    var slaBox = document.getElementById("vpp-sla-bars");
    var burnBox = document.getElementById("vpp-overview-burndown");
    clearNode(kpiGrid);
    clearNode(slaBox);
    clearNode(burnBox);
    var ov = state.overview;
    if (!ov || !ov.summary) {
      metaNode.textContent = state.runId ? ("Run: " + state.runId) : "Waiting for run overview...";
      slaBox.appendChild(el("div", "vpp-empty", "No SLA distribution loaded yet."));
      burnBox.appendChild(el("div", "vpp-empty", "No remediation burn-down loaded yet."));
      return;
    }
    var s = ov.summary;
    var tiers = s.by_priority_tier || s.by_priority || {};
    var slas = s.by_sla_bucket || s.by_sla || {};
    var statuses = s.by_decision_status || {};
    var profile = (ov.run_meta && ov.run_meta.profile) ? ov.run_meta.profile : "default";
    metaNode.textContent = "Run: " + String(ov.run_id || s.run_id || "n/a") +
      " | Profile: " + String(profile) +
      " | Mode: " + String(state.mode) +
      (state.mode === "loopback" ? (" | Write: " + (state.allowWrite ? "ENABLED" : "READ-ONLY")) : "");

    var p1Total = safeNum(tiers.P1, 0) + safeNum(tiers.P1B, 0);
    var sla3Total = 0;
    Object.keys(slas).forEach(function (k) {
      if (isThreeDaySla(k)) { sla3Total += safeNum(slas[k], 0); }
    });
    var waivedTotal = safeNum(statuses.deferred_valid, 0) + safeNum(statuses.accepted_valid, 0) + safeNum(statuses.mitigated, 0) + safeNum(statuses.deferred, 0) + safeNum(statuses.accepted, 0);
    var invTotal = safeNum(statuses.deferred_invalidated, 0) + safeNum(statuses.accepted_invalidated, 0) + safeNum(statuses.mitigated_invalidated, 0);

    var cards = [
      ["Findings", s.total_findings || 0, "Track A: " + String(s.cve_findings || 0) + " / B: " + String(s.exposure_findings || 0), null],
      ["P1 Priority", p1Total, "P2: " + String(tiers.P2 || 0) + " | P3: " + String(tiers.P3 || 0), null],
      ["3-Day SLA", sla3Total, "Urgent remediation", null],
      ["CISA KEV", s.kev_findings || 0, "Known exploited", null],
      ["Pre-KEV", s.pre_kev_findings || state.preKevFindings.length || 0, "Velocity breakouts", null],
      ["Shadow IT", s.shadow_assets || 0, "of " + String(s.total_assets || 0) + " assets", "assets"],
      ["Active Waivers", waivedTotal, "Deferred / Accepted / Mitigated", "deferrals:all"],
      ["Invalidated Waivers", invTotal, "Assumptions drifted", "deferrals:invalidated"]
    ];
    for (var i = 0; i < cards.length; i += 1) {
      (function (cd) {
        var clickAction = cd[3];
        var card = el("div", clickAction ? "vpp-kpi vpp-kpi-click" : "vpp-kpi");
        card.appendChild(el("div", "vpp-kpi-label", cd[0]));
        card.appendChild(el("div", "vpp-kpi-val", cd[1]));
        card.appendChild(el("div", "vpp-kpi-sub", cd[2]));
        if (clickAction) {
          card.addEventListener("click", function () {
            if (clickAction === "assets") {
              switchTab("assets");
            } else if (clickAction.indexOf("deferrals:") === 0) {
              var wantF = clickAction.split(":")[1] || "all";
              setDeferralsFilter(wantF);
              switchTab("deferrals");
            }
          });
        }
        kpiGrid.appendChild(card);
      })(cards[i]);
    }

    var slaKeys = Object.keys(slas);
    var totalF = Math.max(1, safeNum(s.total_findings, 0));
    if (slaKeys.length === 0) {
      slaBox.appendChild(el("div", "vpp-empty", "No SLA buckets recorded."));
    } else {
      slaKeys.forEach(function (bucket) {
        var cnt = safeNum(slas[bucket], 0);
        var pct = Math.max(3, Math.min(100, Math.round((cnt / totalF) * 100)));
        var row = el("div", "vpp-bar-wrap");
        row.appendChild(el("span", "vpp-bar-label", bucket));
        var track = el("div", "vpp-bar-track");
        var fill = el("div", "vpp-bar-fill" + (isThreeDaySla(bucket) ? " vpp-bar-danger" : ""));
        fill.style.width = String(pct) + "%";
        track.appendChild(fill);
        row.appendChild(track);
        row.appendChild(el("span", "vpp-mono", String(cnt)));
        slaBox.appendChild(row);
      });
    }

    var topActs = (state.actions || []).slice(0, 5);
    if (topActs.length === 0) {
      burnBox.appendChild(el("div", "vpp-empty", "No Remediation@1.0 actions available."));
    } else {
      for (var j = 0; j < topActs.length; j += 1) {
        var a = topActs[j];
        var cumPct = Math.max(4, Math.min(100, Math.round(safeNum(a.cumulative_risk_share, 0) * 100)));
        var bRow = el("div", "vpp-bar-wrap");
        bRow.appendChild(el("span", "vpp-bar-label", "#" + String(a.rank || (j + 1)) + " " + String(a.title || a.action_id)));
        var bTrack = el("div", "vpp-bar-track");
        var bFill = el("div", "vpp-bar-fill vpp-bar-ok");
        bFill.style.width = String(cumPct) + "%";
        bTrack.appendChild(bFill);
        bRow.appendChild(bTrack);
        bRow.appendChild(el("span", "vpp-mono", String(cumPct) + "%"));
        burnBox.appendChild(bRow);
      }
    }
  }

  function renderTriageReadiness() {
    var box = document.getElementById("vpp-triage-readiness");
    if (!box) { return; }
    clearNode(box);
    var trData = state.triageRuns;
    if (!trData || typeof trData !== "object") {
      box.appendChild(el("div", "vpp-empty", "No BOD 26-04 3-day forensic triage runs loaded."));
      return;
    }
    var total3d = safeNum(trData.three_day_total, 0);
    var covered3d = safeNum(trData.covered_3day_findings, 0);
    var clean3d = safeNum(trData.verified_clean_3day_findings, 0);
    var susp3d = safeNum(trData.suspicious_3day_findings, 0);
    var strip = el("div", "vpp-meta-strip");
    var kvs = [
      ["3-Day Findings", String(total3d), total3d > 0 ? "vpp-kv-val-warn" : ""],
      ["Covered", String(covered3d) + "/" + String(total3d), ""],
      ["Verified Clean", String(clean3d), clean3d > 0 ? "vpp-kv-val-ok" : ""],
      ["Escalated IR", String(susp3d), susp3d > 0 ? "vpp-kv-val-danger" : ""]
    ];
    for (var k = 0; k < kvs.length; k += 1) {
      var pair = el("span", "vpp-kv-inline");
      pair.appendChild(el("span", "vpp-kv-key", kvs[k][0] + ":"));
      pair.appendChild(el("span", "vpp-kv-val" + (kvs[k][2] ? (" " + kvs[k][2]) : ""), kvs[k][1]));
      strip.appendChild(pair);
    }
    box.appendChild(strip);

    var runs = Array.isArray(trData.triage_runs) ? trData.triage_runs : [];
    if (runs.length === 0) {
      box.appendChild(el("div", "vpp-empty", "No forensic triage runs recorded yet. Run vpp triage plan to generate offline collection kits."));
      return;
    }
    var tbl = el("table", "vpp-table");
    var thead = document.createElement("thead");
    var hRow = document.createElement("tr");
    var cols = ["Triage ID", "Playbooks", "Status", "Verdict", "Assets/Findings", "IOC Hits", "Manifest SHA-256"];
    for (var c = 0; c < cols.length; c += 1) {
      hRow.appendChild(el("th", "", cols[c]));
    }
    thead.appendChild(hRow);
    tbl.appendChild(thead);
    var tbody = document.createElement("tbody");
    for (var i = 0; i < Math.min(25, runs.length); i += 1) {
      var r = runs[i] || {};
      var row = document.createElement("tr");
      row.appendChild(el("td", "vpp-mono", String(r.triage_id || "")));
      var pbs = Array.isArray(r.playbook_ids) ? r.playbook_ids.join(", ") : "";
      row.appendChild(el("td", "", pbs || "N/A"));
      row.appendChild(el("td", "", String(r.status || "PLANNED")));
      var vTd = document.createElement("td");
      var verdict = String(r.verdict || "PENDING");
      var vCls = "vpp-badge";
      if (verdict === "CLEAN_NO_IOC_DETECTED") { vCls += " vpp-badge-ok"; }
      else if (verdict === "SUSPICIOUS_ESCALATE_IR") { vCls += " vpp-badge-danger"; }
      else if (verdict !== "PENDING") { vCls += " vpp-badge-warn"; }
      vTd.appendChild(el("span", vCls, verdict));
      row.appendChild(vTd);
      row.appendChild(el("td", "vpp-mono", String(safeNum(r.target_asset_count, 0)) + "/" + String(safeNum(r.target_finding_count, 0))));
      row.appendChild(el("td", "vpp-mono", String(safeNum(r.ioc_hit_count, 0))));
      var shaText = r.manifest_sha256 ? String(r.manifest_sha256).slice(0, 16) : "pending";
      row.appendChild(el("td", "vpp-mono", shaText));
      tbody.appendChild(row);
    }
    tbl.appendChild(tbody);
    box.appendChild(tbl);
    var shownRuns = Math.min(25, runs.length);
    var totalRuns = Math.max(runs.length, safeNum(trData.triage_run_count, runs.length));
    if (trData.truncated || totalRuns > shownRuns) {
      var truncNote = document.createElement("p");
      truncNote.className = "vpp-empty";
      truncNote.textContent = "Showing " + String(shownRuns) + " of " + String(totalRuns) + " recorded triage runs.";
      box.appendChild(truncNote);
    }
  }

  function shQuote(v) {
    var s = String(v || "");
    if (/^[A-Za-z0-9_./:@+-]+$/.test(s)) { return s; }
    return "'" + s.replace(/'/g, "'\\\\''") + "'";
  }

  function elVal(id) {
    var n = document.getElementById(id);
    return n ? String(n.value || "").trim() : "";
  }

  function elChk(id, dflt) {
    var n = document.getElementById(id);
    return n ? Boolean(n.checked) : Boolean(dflt);
  }

  function buildTriageCliText() {
    var mode = state.triageCliMode || "plan";
    var dbHint = ".vpp.db";
    var parts = ["vpp", "triage", mode];
    if (mode === "plan") {
      parts.push("--db", dbHint);
      if (state.runId) { parts.push("--run-id", shQuote(state.runId)); }
      if (elChk("vpp-trg-strict", true)) { parts.push("--strict-4factor"); }
      if (elChk("vpp-trg-inc14", false)) { parts.push("--include-14day"); }
      var hof = elVal("vpp-trg-handoff");
      if (hof) { parts.push("--handoff", shQuote(hof)); }
      var cves = elVal("vpp-trg-cves");
      if (cves) {
        cves.split(",").forEach(function (c) {
          var tc = c.trim();
          if (tc) { parts.push("--cve", shQuote(tc)); }
        });
      }
      var assets = elVal("vpp-trg-assets");
      if (assets) {
        assets.split(",").forEach(function (a) {
          var ta = a.trim();
          if (ta) { parts.push("--asset", shQuote(ta)); }
        });
      }
      var ws = elVal("vpp-trg-ws");
      if (ws) { parts.push("--collection-workspace", shQuote(ws)); }
      var ml = elVal("vpp-trg-ml");
      if (ml && ml !== "active") { parts.push("--ml-mode", shQuote(ml)); }
      parts.push("--output-dir", shQuote(elVal("vpp-trg-outdir") || "triage_kits/latest"));
      return parts.join(" ");
    }
    if (mode === "pack") {
      parts.push("--db", dbHint);
      parts.push("--plan", shQuote(elVal("vpp-trg-pack-plan") || "<triage_id_or_plan.json>"));
      parts.push("--artifacts-dir", shQuote(elVal("vpp-trg-pack-artifacts") || "<collected_artifacts_dir>"));
      var pout = elVal("vpp-trg-pack-out");
      if (pout) { parts.push("--output-dir", shQuote(pout)); }
      var parch = elVal("vpp-trg-pack-archive");
      if (parch) { parts.push("--archive", shQuote(parch)); }
      if (elChk("vpp-trg-pack-hashonly", false)) { parts.push("--hash-only-artifacts"); }
      if (!elChk("vpp-trg-pack-prepatch", true)) { parts.push("--collected-after-patch"); }
      var pfrag = elVal("vpp-trg-pack-frag");
      if (pfrag) {
        parts.push("--emit-decision-fragment", shQuote(pfrag));
        var pown = elVal("vpp-trg-pack-owner");
        if (pown) { parts.push("--decision-owner", shQuote(pown)); }
        var pexp = elVal("vpp-trg-pack-exp");
        if (pexp) { parts.push("--decision-expires-at", shQuote(pexp)); }
      }
      return parts.join(" ");
    }
    parts.push("--db", dbHint);
    parts.push(shQuote(elVal("vpp-trg-ver-target") || "<evidence_dir_or_tar.gz>"));
    if (elChk("vpp-trg-ver-hmac", false)) { parts.push("--require-hmac"); }
    var fo = elVal("vpp-trg-ver-failon");
    if (fo && fo !== "tamper") { parts.push("--fail-on", shQuote(fo)); }
    return parts.join(" ");
  }

  function renderTriageCliBar() {
    var out = document.getElementById("vpp-trg-cli-out");
    if (out) { out.textContent = buildTriageCliText(); }
    var sel = document.getElementById("vpp-trg-cli-mode");
    if (sel && sel.value !== state.triageCliMode) { sel.value = state.triageCliMode; }
  }

  function unescMd(s) {
    return String(s || "").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");
  }

  function selectTriageInspectorFile(rel) {
    if (!rel) { return; }
    for (var fi = 0; fi < state.triageFiles.length; fi += 1) {
      if (state.triageFiles[fi].rel_path === rel) {
        if (state.triageFiles[fi].content !== null && state.triageFiles[fi].content !== undefined) {
          state.triageActiveFile = state.triageFiles[fi];
          renderTriageInspector();
          return;
        }
        break;
      }
    }
    if (state.triageInspectRef) { inspectBundleArtifact(state.triageInspectRef, rel); }
  }

  function appendInlineMd(parent, text) {
    var src = String(text || "");
    var idx = 0;
    var inlineSpans = 0;
    while (idx < src.length) {
      if (inlineSpans >= 200) {
        parent.appendChild(document.createTextNode(unescMd(src.slice(idx))));
        break;
      }
      var bt = src.indexOf("`", idx);
      var bd = src.indexOf("**", idx);
      var next = -1;
      var kind = "";
      if (bt >= 0 && (bd < 0 || bt < bd)) { next = bt; kind = "code"; }
      else if (bd >= 0) { next = bd; kind = "bold"; }
      if (next < 0) {
        parent.appendChild(document.createTextNode(unescMd(src.slice(idx))));
        break;
      }
      if (next > idx) {
        parent.appendChild(document.createTextNode(unescMd(src.slice(idx, next))));
      }
      if (kind === "code") {
        var endBt = src.indexOf("`", next + 1);
        if (endBt > next) {
          var tok = unescMd(src.slice(next + 1, endBt));
          var codeEl = el("code", "", tok);
          var isFileRef = false;
          for (var tf = 0; tf < state.triageFiles.length; tf += 1) {
            if (state.triageFiles[tf] && state.triageFiles[tf].rel_path === tok) { isFileRef = true; break; }
          }
          if (isFileRef) {
            codeEl.style.cursor = "pointer";
            codeEl.style.textDecoration = "underline";
            codeEl.title = "Open " + tok + " in Inspector";
            (function (targetRel) {
              codeEl.addEventListener("click", function () { selectTriageInspectorFile(targetRel); });
            })(tok);
          }
          parent.appendChild(codeEl);
          inlineSpans += 1;
          idx = endBt + 1;
        } else {
          parent.appendChild(document.createTextNode("`"));
          idx = next + 1;
        }
      } else {
        var endBd = src.indexOf("**", next + 2);
        if (endBd > next + 1) {
          parent.appendChild(el("strong", "", unescMd(src.slice(next + 2, endBd))));
          inlineSpans += 1;
          idx = endBd + 2;
        } else {
          parent.appendChild(document.createTextNode("**"));
          idx = next + 2;
        }
      }
    }
  }

  function renderSafeMarkdown(container, rawText) {
    var mdBox = el("div", "vpp-md");
    var srcText = String(rawText || "");
    if (srcText.length > 262144) {
      mdBox.appendChild(el("div", "vpp-sub", "Showing plain text because this Markdown document exceeds the interactive rendering budget (" + String(srcText.length) + " chars)."));
      mdBox.appendChild(el("pre", "vpp-code-view vpp-pre vpp-mono vpp-viewer-pre", srcText));
      container.appendChild(mdBox);
      return;
    }
    var lines = srcText.replace(/\\r\\n/g, "\\n").split("\\n");
    if (lines.length > 2000) {
      mdBox.appendChild(el("div", "vpp-sub", "Showing plain text because this Markdown document exceeds the interactive rendering budget (" + String(lines.length) + " lines)."));
      mdBox.appendChild(el("pre", "vpp-code-view vpp-pre vpp-mono vpp-viewer-pre", srcText));
      container.appendChild(mdBox);
      return;
    }
    var i = 0;
    while (i < lines.length) {
      var ln = lines[i];
      if (/^```/.test(ln.trim())) {
        var codeBuf = [];
        i += 1;
        while (i < lines.length && !/^```/.test(lines[i].trim())) {
          codeBuf.push(lines[i]);
          i += 1;
        }
        if (i < lines.length) { i += 1; }
        mdBox.appendChild(el("pre", "vpp-pre vpp-mono", codeBuf.join("\\n")));
        continue;
      }
      var trimmed = ln.trim();
      if (!trimmed) { i += 1; continue; }
      if (/^---+$/.test(trimmed)) {
        mdBox.appendChild(document.createElement("hr"));
        i += 1;
        continue;
      }
      var hMatch = /^(#{1,4})\\s+(.*)$/.exec(trimmed);
      if (hMatch) {
        var lvl = Math.min(4, Math.max(2, hMatch[1].length + 1));
        var hEl = document.createElement("h" + String(lvl));
        appendInlineMd(hEl, hMatch[2]);
        mdBox.appendChild(hEl);
        i += 1;
        continue;
      }
      if (trimmed.indexOf("|") === 0 && i + 1 < lines.length && /^\\|?[\\s:-]+\\|/.test(lines[i + 1].trim())) {
        var pipeSep = String.fromCharCode(1);
        var parseRow = function (rStr) {
          var s = rStr.trim().replace(/^\\|/, "").replace(/\\|$/, "").replace(/\\\\\\|/g, pipeSep);
          return s.split("|").map(function (c) { return c.split(pipeSep).join("|").trim(); });
        };
        var tbl = el("table", "vpp-table");
        var th = document.createElement("thead");
        var htr = document.createElement("tr");
        var hCells = parseRow(trimmed);
        for (var hc = 0; hc < hCells.length; hc += 1) {
          var thEl = document.createElement("th");
          appendInlineMd(thEl, hCells[hc]);
          htr.appendChild(thEl);
        }
        th.appendChild(htr);
        tbl.appendChild(th);
        var tb = document.createElement("tbody");
        i += 2;
        while (i < lines.length && lines[i].trim().indexOf("|") === 0) {
          var btr = document.createElement("tr");
          var bCells = parseRow(lines[i]);
          for (var bc = 0; bc < bCells.length; bc += 1) {
            var tdEl = document.createElement("td");
            appendInlineMd(tdEl, bCells[bc]);
            btr.appendChild(tdEl);
          }
          tb.appendChild(btr);
          i += 1;
        }
        tbl.appendChild(tb);
        var wrap = el("div", "vpp-table-wrap");
        wrap.appendChild(tbl);
        mdBox.appendChild(wrap);
        continue;
      }
      if (/^>\\s?/.test(trimmed)) {
        var bq = document.createElement("blockquote");
        var qLines = [];
        while (i < lines.length && /^>\\s?/.test(lines[i].trim())) {
          qLines.push(lines[i].trim().replace(/^>\\s?/, ""));
          i += 1;
        }
        appendInlineMd(bq, qLines.join(" "));
        mdBox.appendChild(bq);
        continue;
      }
      if (/^([-*]|\\d+\\.)\\s+/.test(trimmed)) {
        var ul = document.createElement("ul");
        while (i < lines.length && /^([-*]|\\d+\\.)\\s+/.test(lines[i].trim())) {
          var li = document.createElement("li");
          appendInlineMd(li, lines[i].trim().replace(/^([-*]|\\d+\\.)\\s+/, ""));
          ul.appendChild(li);
          i += 1;
        }
        mdBox.appendChild(ul);
        continue;
      }
      var pEl = document.createElement("p");
      appendInlineMd(pEl, trimmed);
      mdBox.appendChild(pEl);
      i += 1;
    }
    container.appendChild(mdBox);
  }

  function setTriagePreviewFiles(filesArr, inspectRef, preferredRel) {
    state.triageFiles = Array.isArray(filesArr) ? filesArr : [];
    state.triageInspectRef = inspectRef || null;
    var pick = null;
    if (preferredRel) {
      for (var i = 0; i < state.triageFiles.length; i += 1) {
        if (state.triageFiles[i].rel_path === preferredRel) { pick = state.triageFiles[i]; break; }
      }
    }
    if (!pick && state.triageFiles.length > 0) {
      var prefs = ["TRIAGE_REPORT.md", "PLAYBOOK.md", "triage_evidence_manifest.json", "triage_plan.json"];
      for (var p = 0; p < prefs.length && !pick; p += 1) {
        for (var j = 0; j < state.triageFiles.length; j += 1) {
          if (state.triageFiles[j].rel_path === prefs[p]) { pick = state.triageFiles[j]; break; }
        }
      }
      if (!pick) { pick = state.triageFiles[0]; }
    }
    state.triageActiveFile = pick;
  }

  function inspectBundleArtifact(refObj, relPath) {
    if (state.mode !== "loopback") { return; }
    var req = cleanParams({
      triage_id: refObj && refObj.triage_id ? refObj.triage_id : undefined,
      bundle_dir: refObj && refObj.bundle_dir ? refObj.bundle_dir : undefined,
      run_id: state.runId || undefined,
      rel_path: relPath || undefined
    });
    callLoopbackRpc("gui_inspect_triage_artifact", req).then(function (res) {
      var avail = Array.isArray(res.available_files) ? res.available_files : [];
      var list = [];
      for (var i = 0; i < avail.length; i += 1) {
        var rp = String(avail[i]);
        if (rp === res.rel_path) {
          list.push({ rel_path: rp, kind: res.kind, size_bytes: res.size_bytes, content: res.content });
        } else {
          list.push({ rel_path: rp, kind: rp.endsWith(".md") ? "markdown" : (rp.endsWith(".json") ? "json" : "code"), size_bytes: null, content: null });
        }
      }
      if (list.length === 0 && res.rel_path) {
        list.push({ rel_path: res.rel_path, kind: res.kind, size_bytes: res.size_bytes, content: res.content });
      }
      state.triageInspectRef = refObj;
      setTriagePreviewFiles(list, refObj, res.rel_path);
      renderTriageTab();
    }).catch(function (err) {
      state.triageBanner = { kind: "danger", title: "Inspect Failed", detail: String(err.message || err) };
      renderTriageTab();
    });
  }

  function renderTriageInspector() {
    var banner = document.getElementById("vpp-trg-res-banner");
    var sel = document.getElementById("vpp-trg-file-sel");
    var rawBtn = document.getElementById("vpp-trg-raw-btn");
    var viewer = document.getElementById("vpp-trg-viewer");
    if (!viewer) { return; }
    if (banner) {
      clearNode(banner);
      if (state.triageBanner) {
        var b = state.triageBanner;
        var box = el("div", "vpp-handoff-box");
        var top = el("div", "vpp-row-top");
        var badgeCls = "vpp-badge" + (b.kind === "ok" ? " vpp-badge-ok" : (b.kind === "danger" ? " vpp-badge-danger" : (b.kind === "warn" ? " vpp-badge-warn" : " vpp-badge-accent")));
        top.appendChild(el("span", badgeCls, String(b.title || "Result")));
        if (b.meta) { top.appendChild(el("span", "vpp-sub vpp-mono", String(b.meta))); }
        box.appendChild(top);
        if (b.detail) { box.appendChild(el("div", "vpp-sub", String(b.detail))); }
        if (Array.isArray(b.hits) && b.hits.length > 0) {
          var ul = document.createElement("ul");
          for (var h = 0; h < Math.min(12, b.hits.length); h += 1) {
            var hit = b.hits[h] || {};
            var hitPath = String(hit.rel_path || hit.artifact || hit.artifact_id || "");
            var hitExcerpt = String(hit.evidence_excerpt || hit.description || hit.rationale || hit.title || "");
            ul.appendChild(el("li", "vpp-mono", "[" + String(hit.severity || "high") + "] " + String(hit.rule_id || "ioc") + " @ " + hitPath + ": " + hitExcerpt));
          }
          box.appendChild(ul);
        }
        if (Array.isArray(b.errors) && b.errors.length > 0) {
          var eul = document.createElement("ul");
          for (var e = 0; e < Math.min(10, b.errors.length); e += 1) {
            eul.appendChild(el("li", "vpp-sub", String(b.errors[e])));
          }
          box.appendChild(eul);
        }
        banner.appendChild(box);
      }
    }
    if (sel) {
      clearNode(sel);
      if (state.triageFiles.length === 0) {
        var emp = el("option", null, "(no artifact loaded)");
        emp.value = "";
        sel.appendChild(emp);
      } else {
        for (var i = 0; i < state.triageFiles.length; i += 1) {
          var f = state.triageFiles[i];
          var opt = el("option", null, String(f.rel_path));
          opt.value = String(f.rel_path);
          if (state.triageActiveFile && state.triageActiveFile.rel_path === f.rel_path) { opt.selected = true; }
          sel.appendChild(opt);
        }
      }
    }
    if (rawBtn) {
      rawBtn.textContent = state.triageRawMode ? "Rendered View" : "Raw Source";
    }
    clearNode(viewer);
    var cur = state.triageActiveFile;
    if (!cur || cur.content === null || cur.content === undefined) {
      viewer.appendChild(el("div", "vpp-empty", "Preview a triage plan, click Inspect on a recorded triage run, or Pack/Verify an evidence bundle to inspect Markdown playbooks, collector scripts, and reports here."));
      return;
    }
    if (cur.kind === "markdown" && !state.triageRawMode) {
      renderSafeMarkdown(viewer, cur.content);
    } else {
      viewer.appendChild(el("pre", "vpp-pre vpp-mono vpp-viewer-pre", String(cur.content)));
    }
  }

  function renderTriageTab() {
    renderTriageCliBar();
    var kpiNode = document.getElementById("vpp-triage-tab-kpis");
    var dl = document.getElementById("vpp-trg-handoff-list");
    if (dl) {
      clearNode(dl);
      for (var hi = 0; hi < state.triageHandoffs.length; hi += 1) {
        var ho = document.createElement("option");
        ho.value = String((state.triageHandoffs[hi] && state.triageHandoffs[hi].handoff_id) || "");
        if (ho.value) { dl.appendChild(ho); }
      }
    }
    var trData = state.triageRuns || {};
    if (kpiNode) {
      clearNode(kpiNode);
      var kpis = [
        ["3-Day Findings", String(safeNum(trData.three_day_total, 0)), "BOD 26-04 scope"],
        ["Covered by Plan", String(safeNum(trData.covered_3day_findings, 0)), "Assigned playbooks"],
        ["Verified Clean", String(safeNum(trData.verified_clean_3day_findings, 0)), "Waiver-eligible"],
        ["Escalated IR", String(safeNum(trData.suspicious_3day_findings, 0)), "IOC hits flagged"],
        ["Unverified", String(safeNum(trData.unverified_3day_findings, 0)), "Pending triage"],
        ["Recorded Runs", String(safeNum(trData.triage_run_count, 0)), state.allowWrite ? "Write-enabled" : "Read-only mode"]
      ];
      for (var k = 0; k < kpis.length; k += 1) {
        var card = el("div", "vpp-kpi");
        card.appendChild(el("div", "vpp-kpi-label", kpis[k][0]));
        card.appendChild(el("div", "vpp-kpi-val", kpis[k][1]));
        card.appendChild(el("div", "vpp-kpi-sub", kpis[k][2]));
        kpiNode.appendChild(card);
      }
    }
    var runsBox = document.getElementById("vpp-trg-runs-box");
    if (runsBox) {
      clearNode(runsBox);
      var runs = Array.isArray(trData.triage_runs) ? trData.triage_runs : [];
      if (runs.length === 0) {
        runsBox.appendChild(el("div", "vpp-empty", "No forensic triage runs recorded for this scan yet. Use Step 1 above to preview or compile a collection kit."));
      } else {
        var tbl = el("table", "vpp-table");
        var th = document.createElement("thead");
        var hr = document.createElement("tr");
        ["Triage ID", "Status", "Verdict", "Targets", "Actions"].forEach(function (c) { hr.appendChild(el("th", "", c)); });
        th.appendChild(hr);
        tbl.appendChild(th);
        var tb = document.createElement("tbody");
        for (var i = 0; i < Math.min(25, runs.length); i += 1) {
          (function (r) {
            var tr = document.createElement("tr");
            tr.appendChild(el("td", "vpp-mono", String(r.triage_id || "")));
            tr.appendChild(el("td", "", String(r.status || "PLANNED")));
            var vTd = document.createElement("td");
            var verd = String(r.verdict || "PENDING");
            var vc = "vpp-badge" + (verd === "CLEAN_NO_IOC_DETECTED" ? " vpp-badge-ok" : (verd === "SUSPICIOUS_ESCALATE_IR" ? " vpp-badge-danger" : (verd !== "PENDING" ? " vpp-badge-warn" : "")));
            vTd.appendChild(el("span", vc, verd));
            tr.appendChild(vTd);
            tr.appendChild(el("td", "vpp-mono", String(safeNum(r.target_asset_count, 0)) + "/" + String(safeNum(r.target_finding_count, 0))));
            var actTd = document.createElement("td");
            var bar = el("div", "vpp-toolbar");
            if (state.mode === "loopback" && r.bundle_path) {
              var iBtn = el("button", "vpp-btn", "Inspect");
              iBtn.type = "button";
              iBtn.addEventListener("click", function () {
                inspectBundleArtifact({ triage_id: r.triage_id }, null);
              });
              bar.appendChild(iBtn);
            }
            var pBtn = el("button", "vpp-btn", "Pack");
            pBtn.type = "button";
            pBtn.addEventListener("click", function () {
              var pi = document.getElementById("vpp-trg-pack-plan");
              if (pi) { pi.value = String(r.triage_id || ""); }
              state.triageCliMode = "pack";
              renderTriageCliBar();
            });
            bar.appendChild(pBtn);
            if (r.bundle_path && (String(r.status || "") === "PACKED" || String(r.status || "") === "VERIFIED")) {
              var vBtn = el("button", "vpp-btn", "Verify");
              vBtn.type = "button";
              vBtn.addEventListener("click", function () {
                var vi = document.getElementById("vpp-trg-ver-target");
                if (vi) { vi.value = String(r.bundle_path || ""); }
                state.triageCliMode = "verify";
                renderTriageCliBar();
              });
              bar.appendChild(vBtn);
            }
            if (verd === "CLEAN_NO_IOC_DETECTED" && r.manifest_sha256) {
              var wBtn = el("button", "vpp-btn vpp-btn-primary", "Waiver");
              wBtn.type = "button";
              wBtn.addEventListener("click", function () {
                state.triageWaiverEvidence = {
                  triage_id: String(r.triage_id || ""),
                  manifest_sha256: String(r.manifest_sha256 || ""),
                  verdict: verd,
                  verified_at_utc: String(r.updated_at_utc || new Date().toISOString()),
                  bundle_ref: String(r.bundle_path || r.triage_id || "")
                };
                var box = document.getElementById("vpp-deferral-box");
                if (box) { box.classList.remove("vpp-hidden"); }
                var ap = document.getElementById("vpp-def-asset");
                if (ap && Array.isArray(r.target_asset_ids) && r.target_asset_ids.length > 0 && !ap.value.trim()) {
                  ap.value = String(r.target_asset_ids[0]);
                }
                var kh = document.getElementById("vpp-def-kev-hint");
                if (kh) { kh.textContent = "Attached CLEAN forensic evidence: " + String(r.triage_id) + " (" + String(r.manifest_sha256).slice(0, 16) + "...)."; }
                switchTab("findings");
              });
              bar.appendChild(wBtn);
            }
            actTd.appendChild(bar);
            tr.appendChild(actTd);
            tb.appendChild(tr);
          })(runs[i] || {});
        }
        tbl.appendChild(tb);
        runsBox.appendChild(tbl);
      }
    }
    renderTriageInspector();
  }

  function renderPreKev() {
    var listNode = document.getElementById("vpp-prekev-list");
    clearNode(listNode);
    var items = state.preKevFindings || [];
    if (items.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No Pre-KEV emerging threat signals detected."));
      return;
    }
    for (var i = 0; i < Math.min(10, items.length); i += 1) {
      (function (item) {
        var row = el("div", "vpp-row");
        var top = el("div", "vpp-row-top");
        var headLeft = el("div", "vpp-toolbar");
        headLeft.appendChild(el("span", "vpp-cve-pill", String(item.primary_cve || item.finding_id)));
        if (item.title) {
          headLeft.appendChild(el("span", "vpp-finding-title", String(item.title)));
        }
        top.appendChild(headLeft);
        var pkScore = item.pre_kev_score !== undefined && item.pre_kev_score !== null ? safeNum(item.pre_kev_score, 0).toFixed(3) : "n/a";
        top.appendChild(el("span", "vpp-badge vpp-badge-warn", "Pre-KEV " + pkScore));
        row.appendChild(top);
        var slopeVal = item.epss_slope !== undefined && item.epss_slope !== null ? safeNum(item.epss_slope, 0).toFixed(4) : "n/a";
        var reasons = Array.isArray(item.pre_kev_reasons) && item.pre_kev_reasons.length > 0 ? item.pre_kev_reasons.join(", ") : "velocity signal";
        var pkMeta = el("div", "vpp-meta-strip");
        pkMeta.appendChild(kvInline("Asset", item.hostname || item.ip_address || item.asset_id || "n/a", "vpp-kv-val-accent", true));
        pkMeta.appendChild(kvInline("EPSS Slope", slopeVal, "vpp-kv-val-warn", true));
        pkMeta.appendChild(kvInline("Signal", reasons, "", false));
        row.appendChild(pkMeta);
        if (state.mode !== "static-simulator") {
          var btn = el("button", "vpp-btn", "Inspect Trace");
          btn.type = "button";
          btn.addEventListener("click", function () {
            switchTab("findings");
            callServerTool("vpp_explain_finding", { finding_id: item.finding_id, run_id: state.runId || undefined });
          });
          row.appendChild(btn);
        }
        listNode.appendChild(row);
      })(items[i]);
    }
  }

  function renderRemediation() {
    var listNode = document.getElementById("vpp-remediation-list");
    var simNode = document.getElementById("vpp-sim-summary");
    var kevWarn = document.getElementById("vpp-sim-kev-warn");
    var burnNode = document.getElementById("vpp-sim-burndown");
    clearNode(listNode);
    clearNode(simNode);
    clearNode(kevWarn);
    clearNode(burnNode);

    var sr = state.simResult;
    if (sr) {
      simNode.style.display = "flex";
      var b = sr.before || {};
      var a = sr.after || {};
      var d = sr.delta || {};
      var actList = sr.matched_action_ids || sr.action_ids || [];
      var rBefore = sr.total_risk_before !== undefined ? safeNum(sr.total_risk_before, 0) : safeNum(b.total_operational_risk, 0);
      var rAfter = sr.simulated_risk_after !== undefined ? safeNum(sr.simulated_risk_after, 0) : safeNum(a.total_operational_risk, 0);
      var rRed = sr.risk_reduced !== undefined ? safeNum(sr.risk_reduced, 0) : safeNum(d.total_operational_risk, 0);
      var pct = safeNum(sr.risk_reduction_pct, rBefore > 0 ? (rRed / rBefore * 100) : 0);
      var fBefore = safeNum(b.finding_count, 0);
      var fAfter = safeNum(a.finding_count, Math.max(0, fBefore - safeNum(sr.findings_resolved, safeNum(d.finding_count, 0))));
      var kBefore = safeNum(b.kev_count, 0);
      var kAfter = safeNum(a.kev_count, Math.max(0, kBefore - safeNum(sr.kev_resolved, safeNum(d.kev_count, 0))));
      var p1Before = safeNum(b.p1_count, 0);
      var p1After = safeNum(a.p1_count, Math.max(0, p1Before - safeNum(sr.p1_resolved, safeNum(d.p1_count, 0))));
      var pkBefore = safeNum(b.pre_kev_count, 0);
      var pkAfter = safeNum(a.pre_kev_count, Math.max(0, pkBefore - safeNum(sr.pre_kev_resolved, safeNum(d.pre_kev_count, 0))));

      simNode.appendChild(el("strong", null, "Counterfactual What-If Simulation (" + String(actList.length) + " action(s) selected)"));
      var kpiRow = el("div", "vpp-kpis");
      var simCards = [
        ["Operational Risk", rBefore.toFixed(1) + " -> " + rAfter.toFixed(1), "-" + rRed.toFixed(2) + " (" + pct.toFixed(1) + "% cut)"],
        ["Active Findings", String(fBefore) + " -> " + String(fAfter), "-" + String(Math.max(0, fBefore - fAfter)) + " resolved"],
        ["P1 Priority", String(p1Before) + " -> " + String(p1After), "-" + String(Math.max(0, p1Before - p1After)) + " cleared"],
        ["CISA KEV", String(kBefore) + " -> " + String(kAfter), "-" + String(Math.max(0, kBefore - kAfter)) + " cleared"],
        ["Pre-KEV Signals", String(pkBefore) + " -> " + String(pkAfter), "-" + String(Math.max(0, pkBefore - pkAfter)) + " cleared"]
      ];
      if (b.sla_3d_count !== undefined && a.sla_3d_count !== undefined) {
        simCards.push(["3-Day SLA", String(b.sla_3d_count) + " -> " + String(a.sla_3d_count), "-" + String(Math.max(0, safeNum(b.sla_3d_count, 0) - safeNum(a.sla_3d_count, 0))) + " cleared"]);
      }
      for (var scIdx = 0; scIdx < simCards.length; scIdx += 1) {
        var c = el("div", "vpp-kpi");
        c.appendChild(el("div", "vpp-kpi-label", simCards[scIdx][0]));
        c.appendChild(el("div", "vpp-kpi-val", simCards[scIdx][1]));
        c.appendChild(el("div", "vpp-kpi-sub", simCards[scIdx][2]));
        kpiRow.appendChild(c);
      }
      simNode.appendChild(kpiRow);

      if (sr.by_sla && typeof sr.by_sla === "object") {
        var slaShift = el("div", "vpp-toolbar");
        Object.keys(sr.by_sla).forEach(function (bk) {
          var row = sr.by_sla[bk] || {};
          var bv = safeNum(row.before, 0);
          var av = safeNum(row.after, 0);
          if (bv === 0 && av === 0) { return; }
          slaShift.appendChild(el("span", "vpp-badge " + (isThreeDaySla(bk) && av > 0 ? "vpp-badge-danger" : "vpp-badge-accent"), bk + ": " + String(bv) + " -> " + String(av)));
        });
        if (slaShift.childNodes.length > 0) { simNode.appendChild(slaShift); }
      } else {
        var bSla = b.by_sla_bucket || b.sla_counts || null;
        var aSla = a.by_sla_bucket || a.sla_counts || null;
        if (bSla && aSla) {
          var slaShift2 = el("div", "vpp-toolbar");
          Object.keys(bSla).forEach(function (bk) {
            var bv = safeNum(bSla[bk], 0);
            var av = safeNum(aSla[bk], 0);
            slaShift2.appendChild(el("span", "vpp-badge " + (isThreeDaySla(bk) && av > 0 ? "vpp-badge-danger" : "vpp-badge-accent"), bk + ": " + String(bv) + " -> " + String(av)));
          });
          simNode.appendChild(slaShift2);
        }
      }

      if (kAfter > 0) {
        kevWarn.className = "vpp-callout vpp-callout-warn";
        var unres = Array.isArray(sr.unresolved_kevs) && sr.unresolved_kevs.length > 0 ? (" [" + sr.unresolved_kevs.slice(0, 8).join(", ") + "]") : "";
        kevWarn.textContent = "Residual KEV Warning: " + String(kAfter) + " CISA KEV finding(s) remain unresolved in this simulated plan" + unres + ". Use 'Clear KEVs' to isolate mandatory patches.";
      } else if (kBefore > 0 && kAfter === 0) {
        kevWarn.className = "vpp-callout vpp-callout-ok";
        kevWarn.textContent = "All " + String(kBefore) + " CISA KEV finding(s) are eliminated under this simulated plan.";
      } else {
        kevWarn.className = "vpp-hidden";
      }

      var barRow = el("div", "vpp-bar-wrap");
      barRow.appendChild(el("span", "vpp-bar-label", "Risk Burn-Down"));
      var trk = el("div", "vpp-bar-track");
      var fl = el("div", "vpp-bar-fill vpp-bar-ok");
      fl.style.width = String(Math.max(0, Math.min(100, pct))) + "%";
      trk.appendChild(fl);
      barRow.appendChild(trk);
      barRow.appendChild(el("span", "vpp-mono", pct.toFixed(1) + "%"));
      burnNode.appendChild(barRow);
    } else {
      simNode.style.display = "none";
      kevWarn.className = "vpp-hidden";
    }

    var filtered = (state.actions || []).filter(function (act) {
      return state.actionTypeFilter === "all" || act.action_type === state.actionTypeFilter;
    });
    if (filtered.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No Remediation@1.0 actions match the active filter."));
      renderHandoffBuilder();
      return;
    }

    for (var i = 0; i < filtered.length; i += 1) {
      (function (act) {
        var row = el("div", "vpp-row");
        var top = el("div", "vpp-row-top");
        var lbl = el("label", "vpp-row-label");
        var cb = el("input");
        cb.type = "checkbox";
        cb.checked = Boolean(state.selectedActionIds[act.action_id]);
        cb.addEventListener("change", function () {
          state.selectedActionIds[act.action_id] = cb.checked;
          state.activeSimGoal = null;
          state.activeSimTargetRiskPct = null;
          state.handoffPreview = null;
          state.handoffPreviewKey = null;
          var goalSel = document.getElementById("vpp-handoff-goal");
          if (goalSel) { goalSel.value = ""; }
          triggerRemediationSimulation();
        });
        lbl.appendChild(cb);
        lbl.appendChild(el("span", null, "#" + String(act.rank || (i + 1)) + " " + String(act.title || act.target_key || act.action_id)));
        top.appendChild(lbl);
        var badges = el("div", "vpp-toolbar");
        badges.appendChild(el("span", "vpp-badge", String(act.action_type || "patch")));
        if (safeNum(act.kev_count, 0) > 0) {
          badges.appendChild(el("span", "vpp-badge vpp-badge-danger", "KEV " + String(act.kev_count)));
        }
        badges.appendChild(el("span", "vpp-badge vpp-badge-ok", "-" + safeNum(act.operational_risk_reduced, 0).toFixed(2) + " risk"));
        top.appendChild(badges);
        row.appendChild(top);
        var metaStrip = el("div", "vpp-meta-strip");
        metaStrip.appendChild(kvInline("Findings", String(act.finding_count || 0), "", true));
        metaStrip.appendChild(kvInline("Assets", String(act.asset_count || 0), "", true));
        metaStrip.appendChild(kvInline("P1", String(act.p1_count || 0), safeNum(act.p1_count, 0) > 0 ? "vpp-kv-val-danger" : "", true));
        metaStrip.appendChild(kvInline("Pre-KEV", String(act.pre_kev_count || 0), safeNum(act.pre_kev_count, 0) > 0 ? "vpp-kv-val-warn" : "", true));
        metaStrip.appendChild(kvInline("Cum. Share", (safeNum(act.cumulative_risk_share, 0) * 100).toFixed(1) + "%", "vpp-kv-val-accent", true));
        row.appendChild(metaStrip);
        listNode.appendChild(row);
      })(filtered[i]);
    }
    renderHandoffBuilder();
  }

  function buildHandoffRequestParams() {
    var req = { run_id: state.runId || undefined };
    var goalSel = document.getElementById("vpp-handoff-goal");
    var pickedGoal = goalSel && goalSel.value ? String(goalSel.value).trim() : "";
    var chosen = [];
    Object.keys(state.selectedActionIds).forEach(function (aid) {
      if (state.selectedActionIds[aid]) { chosen.push(aid); }
    });
    if (pickedGoal) {
      req.goal = pickedGoal;
      if (pickedGoal === "risk-pct") {
        req.target_risk_pct = state.activeSimTargetRiskPct || 80;
      }
    } else if (chosen.length > 0) {
      req.action_ids = chosen;
    } else if (state.activeSimGoal) {
      req.goal = state.activeSimGoal;
      if (state.activeSimGoal === "risk-pct") {
        req.target_risk_pct = state.activeSimTargetRiskPct || 80;
      }
    } else {
      req.top_n = 3;
    }
    return req;
  }

  function renderHandoffBuilder() {
    var bar = document.getElementById("vpp-handoff-bar");
    var saveBtn = document.getElementById("vpp-handoff-save-btn");
    var msgNode = document.getElementById("vpp-handoff-msg");
    var prevNode = document.getElementById("vpp-handoff-preview");
    var isLoopback = state.mode === "loopback";
    if (bar) {
      bar.classList.toggle("vpp-hidden", !isLoopback);
    }
    if (saveBtn) {
      var canSave = isLoopback && state.allowWrite;
      saveBtn.classList.toggle("vpp-hidden", !canSave);
      saveBtn.disabled = !canSave;
    }
    if (msgNode) { msgNode.textContent = state.handoffMsg || ""; }
    if (!prevNode) { return; }
    clearNode(prevNode);
    var hp = state.handoffPreview;
    if (!isLoopback || !hp || !hp.handoff) {
      prevNode.classList.add("vpp-hidden");
      return;
    }
    prevNode.classList.remove("vpp-hidden");
    var h = hp.handoff;
    var imp = h.projected_impact || {};
    var vc = h.verification_contract || {};
    var hHead = el("div", "vpp-row-top");
    var hLeft = el("div", "vpp-toolbar");
    hLeft.appendChild(el("span", "vpp-cve-pill", String(hp.handoff_id || h.handoff_id || "handoff")));
    hLeft.appendChild(el("span", "vpp-badge " + (hp.persisted ? "vpp-badge-ok" : "vpp-badge-accent"), hp.persisted ? "SAVED & LEDGER CHAINED" : "PREVIEW (READ-ONLY)"));
    hHead.appendChild(hLeft);
    hHead.appendChild(el("span", "vpp-mono", "SHA-256: " + String(hp.payload_sha256 || "").slice(0, 20) + "..."));
    prevNode.appendChild(hHead);

    var hGrid = el("div", "vpp-kv-grid");
    hGrid.appendChild(kvCell("Actions Selected", String(imp.actions_selected || 0), "vpp-kv-val-accent", true));
    hGrid.appendChild(kvCell("Findings Closed", String(imp.findings_closed || 0), "vpp-kv-val-ok", true));
    hGrid.appendChild(kvCell("Assets Touched", String(imp.assets_touched || 0), "", true));
    hGrid.appendChild(kvCell("KEV Cleared", String(imp.kev_cleared || 0), safeNum(imp.kev_cleared, 0) > 0 ? "vpp-kv-val-ok" : "", true));
    hGrid.appendChild(kvCell("P1 Cleared", String(imp.p1_cleared || 0), "", true));
    hGrid.appendChild(kvCell("Projected Risk Cut", "-" + safeNum(imp.risk_reduced, 0).toFixed(2) + " (" + safeNum(imp.risk_reduction_pct, 0).toFixed(1) + "%)", "vpp-kv-val-ok", true));
    prevNode.appendChild(hGrid);

    var fids = Array.isArray(vc.expected_closed_finding_ids) ? vc.expected_closed_finding_ids : [];
    var targetStrip = el("div", "vpp-meta-strip");
    var shownFids = fids.slice(0, 8).join(", ") + (fids.length > 8 ? (" (+" + String(fids.length - 8) + " more)") : "");
    targetStrip.appendChild(kvInline("Sanitized Target Findings", shownFids || "none", "", true));
    prevNode.appendChild(targetStrip);

    var hActs = Array.isArray(h.actions) ? h.actions : [];
    for (var hi = 0; hi < Math.min(6, hActs.length); hi += 1) {
      var ha = hActs[hi] || {};
      var haRow = el("div", "vpp-detail-item");
      haRow.appendChild(el("strong", "vpp-kv-key", "#" + String(ha.rank || (hi + 1)) + " " + String(ha.title || ha.action_id || "")));
      var cveCount = Array.isArray(ha.cves) ? ha.cves.length : 0;
      haRow.appendChild(el("span", "vpp-mono", String((ha.finding_ids || []).length) + " finding(s) | " + String(cveCount) + " CVE(s)"));
      prevNode.appendChild(haRow);
    }

    if (hp.pr_brief) {
      var briefDet = el("details");
      briefDet.appendChild(el("summary", "vpp-summary-toggle", "Inspect Sanitized PR_BRIEF.md"));
      briefDet.appendChild(el("pre", "vpp-pre vpp-mono", String(hp.pr_brief)));
      prevNode.appendChild(briefDet);
    }
    if (hp.sha256sums) {
      var sumDet = el("details");
      sumDet.appendChild(el("summary", "vpp-summary-toggle", "SHA256SUMS Manifest"));
      sumDet.appendChild(el("pre", "vpp-pre vpp-mono", String(hp.sha256sums)));
      prevNode.appendChild(sumDet);
    }
  }

  function renderAssetFragmentBox() {
    var box = document.getElementById("vpp-fragment-box");
    var nameNode = document.getElementById("vpp-fragment-filename");
    var preNode = document.getElementById("vpp-fragment-yaml");
    var msgNode = document.getElementById("vpp-fragment-msg");
    if (!box) { return; }
    var frag = state.assetFragment;
    if (state.mode !== "loopback" || !frag || !frag.yaml) {
      box.classList.add("vpp-hidden");
      return;
    }
    box.classList.remove("vpp-hidden");
    if (nameNode) { nameNode.textContent = String(frag.filename || frag.suggested_filename || "assets.d/asset.yaml"); }
    if (preNode) { preNode.textContent = String(frag.yaml); }
    if (msgNode) { msgNode.textContent = state.fragmentMsg || ""; }
  }

  function renderDecisionFragmentBox() {
    var box = document.getElementById("vpp-def-fragment-box");
    var nameNode = document.getElementById("vpp-def-fragment-filename");
    var preNode = document.getElementById("vpp-def-fragment-yaml");
    var msgNode = document.getElementById("vpp-def-fragment-msg");
    if (!box) { return; }
    var frag = state.decisionFragment;
    if (state.mode !== "loopback" || !frag || !frag.fragment_yaml) {
      box.classList.add("vpp-hidden");
      return;
    }
    box.classList.remove("vpp-hidden");
    if (nameNode) { nameNode.textContent = String(frag.filename || frag.suggested_filename || "decisions.d/decision.yaml"); }
    if (preNode) { preNode.textContent = String(frag.fragment_yaml); }
    if (msgNode) { msgNode.textContent = state.decisionFragmentMsg || ""; }
  }

  function formatEnvTags(raw) {
    if (!raw) { return ""; }
    if (Array.isArray(raw)) { return raw.join(", "); }
    if (typeof raw === "object") {
      if (Array.isArray(raw.env)) { return raw.env.join(", "); }
      if (Array.isArray(raw.env_tags)) { return raw.env_tags.join(", "); }
    }
    if (typeof raw === "string") { return raw; }
    return "";
  }

  function renderFindings() {
    var listNode = document.getElementById("vpp-findings-list");
    var countNode = document.getElementById("vpp-findings-count");
    var prevBtn = document.getElementById("vpp-findings-prev");
    var nextBtn = document.getElementById("vpp-findings-next");
    clearNode(listNode);
    var items = state.findings || [];
    var pageSize = Math.max(1, safeNum(state.findingsPageSize, 100));
    var totalCount = safeNum(state.findingsTotal, items.length);
    if (state.mode === "static-simulator") {
      if (state.findingsFilter === "deferred" && state.snapshot && Array.isArray(state.snapshot.deferred_findings)) {
        items = state.snapshot.deferred_findings.filter(function (f) { return isWaivedStatus(f.decision_status); });
      } else if (state.findingsFilter === "invalidated" && state.snapshot && Array.isArray(state.snapshot.deferred_findings)) {
        items = state.snapshot.deferred_findings.filter(function (f) { return isInvalidatedStatus(f.decision_status); });
      }
      var q = (state.findingsSearch || "").trim().toLowerCase();
      items = items.filter(function (f) {
        if (state.findingsFilter === "active" && normDecisionStatus(f.decision_status) !== "active") { return false; }
        if (state.findingsFilter === "deferred" && !isWaivedStatus(f.decision_status)) { return false; }
        if (state.findingsFilter === "invalidated" && !isInvalidatedStatus(f.decision_status)) { return false; }
        if (state.findingsFilter === "p1" && !isP1Tier(f.priority_tier)) { return false; }
        if (state.findingsFilter === "kev" && !f.in_kev) { return false; }
        if (state.findingsFilter === "prekev" && !f.pre_kev_flag) { return false; }
        if (state.findingsFilter === "shadow" && f.inventory_status !== "unmatched_shadow") { return false; }
        if (state.findingsFilter === "track_a" && f.scoring_track !== "cve_threat") { return false; }
        if (state.findingsFilter === "track_b" && f.scoring_track !== "exposure_weakness") { return false; }
        if (q) {
          var hay = (String(f.primary_cve || "") + " " + String(f.title || "") + " " + String(f.hostname || "") + " " + String(f.finding_id || "") + " " + String(f.decision_id || "")).toLowerCase();
          if (hay.indexOf(q) === -1) { return false; }
        }
        return true;
      });
      totalCount = items.length;
      state.findingsTotal = totalCount;
      if (state.findingsOffset >= totalCount) {
        state.findingsOffset = totalCount > 0 ? (Math.floor((totalCount - 1) / pageSize) * pageSize) : 0;
      }
      items = items.slice(state.findingsOffset, state.findingsOffset + pageSize);
    }
    var offsetVal = Math.max(0, safeNum(state.findingsOffset, 0));
    if (countNode) {
      if (totalCount === 0 || items.length === 0) {
        countNode.textContent = "Showing 0 of " + String(totalCount);
      } else {
        var startIdx = offsetVal + 1;
        var endIdx = Math.min(totalCount, offsetVal + items.length);
        countNode.textContent = "Showing " + String(startIdx) + "-" + String(endIdx) + " of " + String(totalCount);
      }
    }
    if (prevBtn) { prevBtn.disabled = offsetVal <= 0; }
    if (nextBtn) { nextBtn.disabled = (offsetVal + items.length) >= totalCount; }
    if (items.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No findings match the current filter."));
      return;
    }
    for (var i = 0; i < items.length; i += 1) {
      (function (item) {
        var isSel = state.selectedFindingId && state.selectedFindingId === item.finding_id;
        var badgeSpec = decisionBadgeSpec(item.decision_status);
        var rowCls = "vpp-row vpp-row-click" + (isSel ? " vpp-row-selected" : "");
        if (badgeSpec) {
          rowCls += badgeSpec.kind === "invalidated" ? " vpp-row-invalidated" : " vpp-row-waived";
        }
        var row = el("div", rowCls);
        var top = el("div", "vpp-row-top");
        var headLeft = el("div", "vpp-toolbar");
        headLeft.appendChild(el("span", "vpp-cve-pill", String(item.primary_cve || item.finding_id)));
        if (item.title) {
          headLeft.appendChild(el("span", "vpp-finding-title", String(item.title)));
        }
        top.appendChild(headLeft);
        var badges = el("div", "vpp-toolbar");
        if (badgeSpec) {
          badges.appendChild(el("span", badgeSpec.cls, badgeSpec.label));
        }
        if (item.priority_tier) {
          badges.appendChild(el("span", "vpp-badge " + (isP1Tier(item.priority_tier) ? "vpp-badge-danger" : "vpp-badge-accent"), item.priority_tier));
        }
        if (item.in_kev) { badges.appendChild(el("span", "vpp-badge vpp-badge-danger", "KEV")); }
        if (item.pre_kev_flag) { badges.appendChild(el("span", "vpp-badge vpp-badge-warn", "Pre-KEV")); }
        badges.appendChild(el("span", "vpp-badge", "Score " + safeNum(item.operational_score, 0).toFixed(2)));
        top.appendChild(badges);
        row.appendChild(top);
        var meta = el("div", "vpp-meta-strip");
        meta.appendChild(kvInline("Asset", item.hostname || item.ip_address || item.asset_id || "n/a", "vpp-kv-val-accent", true));
        meta.appendChild(kvInline("SLA", item.sla_bucket || "n/a", slaToneCls(item.sla_bucket), false));
        meta.appendChild(kvInline("Track", item.scoring_track || "n/a", "", true));
        if (item.inventory_status === "unmatched_shadow") {
          meta.appendChild(el("span", "vpp-badge vpp-badge-warn", "SHADOW IT"));
        }
        if (badgeSpec || item.decision_id) {
          var decLabel = String(item.decision_id || normDecisionStatus(item.decision_status));
          if (item.decision_id && badgeSpec) {
            decLabel += " (" + String(normDecisionStatus(item.decision_status)) + ")";
          }
          meta.appendChild(kvInline("Decision", decLabel, badgeSpec && badgeSpec.kind === "invalidated" ? "vpp-kv-val-danger" : "vpp-kv-val-ok", true));
        }
        row.appendChild(meta);
        row.addEventListener("click", function () {
          state.selectedFindingId = item.finding_id;
          if (state.mode === "static-simulator") {
            state.findingDetail = { finding: item, score_trace: {}, ssvc: { priority_tier: item.priority_tier, sla_bucket: item.sla_bucket, decision_status: item.decision_status || "active", decision_id: item.decision_id || null, rationale_summary: item.rationale_summary || "" }, ml_aci: {}, pre_kev: { flag: item.pre_kev_flag }, evidence: [], remediation_actions: [] };
            renderFindings();
            renderFindingDetail();
          } else {
            callServerTool("vpp_explain_finding", { finding_id: item.finding_id, run_id: state.runId || undefined });
          }
        });
        listNode.appendChild(row);
      })(items[i]);
    }
  }

  function renderFindingDetail() {
    var box = document.getElementById("vpp-finding-detail");
    var defBox = document.getElementById("vpp-deferral-box");
    var defSubmitBtn = document.getElementById("vpp-def-submit");
    var defTitleEl = document.getElementById("vpp-def-box-title");
    clearNode(box);
    if (defBox) {
      if (state.mode === "loopback") { defBox.classList.remove("vpp-hidden"); }
      else { defBox.classList.add("vpp-hidden"); }
    }
    if (defSubmitBtn) {
      var canWriteDef = state.mode === "loopback" && state.allowWrite;
      defSubmitBtn.disabled = !canWriteDef;
      defSubmitBtn.classList.toggle("vpp-hidden", !canWriteDef);
    }
    if (defTitleEl) {
      defTitleEl.textContent = state.allowWrite
        ? "Propose Deferral / GitOps Fragment"
        : "Compose GitOps Decision Fragment (Read-Only)";
    }
    renderDecisionFragmentBox();
    var d = state.findingDetail;
    if (!d || !d.finding) {
      box.appendChild(el("div", "vpp-empty", "Click a finding row or call vpp_explain_finding to inspect SSVC path, CVSS provenance, ACI@3.0 ML attributions, Pre-KEV velocity, and evidence."));
      return;
    }
    var f = d.finding;
    var st = d.score_trace || {};
    var ssvc = d.ssvc || {};
    var detBadge = decisionBadgeSpec(ssvc.decision_status);
    if (detBadge) {
      var govCallout = el("div", detBadge.kind === "invalidated" ? "vpp-callout vpp-callout-warn" : "vpp-callout vpp-callout-ok");
      var govTop = el("div", "vpp-row-top");
      var govText = "Governance Tag: " + detBadge.label +
        (ssvc.decision_id ? (" (" + String(ssvc.decision_id) + ")") : "") +
        " — status: " + String(ssvc.decision_status || "active");
      govTop.appendChild(el("span", null, govText));
      var goDefBtn = el("button", "vpp-btn", "View in Deferrals & Waivers");
      goDefBtn.type = "button";
      goDefBtn.addEventListener("click", function () { switchTab("deferrals"); });
      govTop.appendChild(goDefBtn);
      govCallout.appendChild(govTop);
      var assumedState = ssvc.assumed_state && typeof ssvc.assumed_state === "object" ? ssvc.assumed_state : {};
      var vPreds = Array.isArray(assumedState.violated_predicates) ? assumedState.violated_predicates : [];
      if (vPreds.length > 0) {
        var violStrip = el("div", "vpp-meta-strip");
        violStrip.appendChild(kvInline("Violated Assumptions", vPreds.join(", "), "vpp-kv-val-danger", true));
        govCallout.appendChild(violStrip);
      }
      box.appendChild(govCallout);
    }
    var detHead = el("div", "vpp-toolbar");
    detHead.appendChild(el("span", "vpp-cve-pill", String(f.primary_cve || f.finding_id)));
    if (f.title) {
      detHead.appendChild(el("span", "vpp-inspector-title", String(f.title)));
    }
    box.appendChild(detHead);

    var coreGrid = el("div", "vpp-kv-grid");
    coreGrid.appendChild(kvCell("Asset", f.hostname || f.ip_address || f.asset_id || "n/a", "vpp-kv-val-accent", true));
    coreGrid.appendChild(kvCell(
      "Operational Score",
      safeNum(f.operational_score, 0).toFixed(2) + " (" + String(f.risk_band || "n/a") + ")",
      scoreToneCls(f.operational_score, f.risk_band),
      false
    ));
    coreGrid.appendChild(kvCell(
      "Priority Tier",
      String(ssvc.priority_tier || "n/a") + (ssvc.oal_compat ? (" (" + String(ssvc.oal_compat) + ")") : ""),
      tierToneCls(ssvc.priority_tier),
      false
    ));
    coreGrid.appendChild(kvCell("SSVC Action", ssvc.ssvc_action || "n/a", "", false));
    coreGrid.appendChild(kvCell("SLA Bucket", ssvc.sla_bucket || "n/a", slaToneCls(ssvc.sla_bucket), false));
    var decTone = detBadge ? (detBadge.kind === "invalidated" ? "vpp-kv-val-danger" : "vpp-kv-val-ok") : "";
    coreGrid.appendChild(kvCell("Decision Status", ssvc.decision_status || "active", decTone, true));
    coreGrid.appendChild(kvCell("Scoring Track", f.scoring_track || "n/a", "", true));
    var cvssVal = String(st.cvss_score !== undefined && st.cvss_score !== null ? st.cvss_score : "n/a");
    if (st.cvss_provenance) { cvssVal += " (" + String(st.cvss_provenance) + ")"; }
    coreGrid.appendChild(kvCell("CVSS / Provenance", cvssVal, "", true));
    coreGrid.appendChild(kvCell("EPSS Probability", st.epss_score !== undefined && st.epss_score !== null ? String(st.epss_score) : "n/a", "", true));
    box.appendChild(coreGrid);

    if (ssvc.ssvc_path || ssvc.rationale_summary) {
      var ratBlock = el("div", "vpp-detail-block");
      ratBlock.appendChild(el("strong", "vpp-kv-key", "SSVC Path / Rationale: "));
      ratBlock.appendChild(el("span", null, String(ssvc.ssvc_path || ssvc.rationale_summary)));
      box.appendChild(ratBlock);
    }

    var ml = d.ml_aci || {};
    var attrs = Array.isArray(ml.attributions) ? ml.attributions : [];
    var mlHead = el("div", "vpp-section-head");
    mlHead.appendChild(el("span", null, "ACI@3.0 ML Attributions"));
    var mlMeta = el("div", "vpp-meta-strip");
    mlMeta.appendChild(kvInline("Model", String(ml.model_id || "heuristic/off"), "", true));
    mlMeta.appendChild(kvInline("Confidence", ml.confidence !== null && ml.confidence !== undefined ? safeNum(ml.confidence, 0).toFixed(3) : "n/a", "vpp-kv-val-accent", true));
    mlHead.appendChild(mlMeta);
    box.appendChild(mlHead);
    if (attrs.length === 0) {
      box.appendChild(el("div", "vpp-empty", "No ML feature attributions attached."));
    } else {
      for (var i = 0; i < attrs.length; i += 1) {
        var a = attrs[i] || {};
        var barRow = el("div", "vpp-bar-wrap");
        barRow.appendChild(el("span", "vpp-mono vpp-bar-label", String(a.feature || a.token || ("feature_" + i))));
        var track = el("div", "vpp-bar-track");
        var fill = el("div", "vpp-bar-fill");
        var rawContrib = Number(a.contribution !== undefined ? a.contribution : (a.weight || 0));
        var safeContrib = Number.isFinite(rawContrib) ? rawContrib : 0;
        var contrib = Math.abs(safeContrib);
        var pct = Math.max(4, Math.min(100, contrib * 100));
        fill.style.width = String(pct) + "%";
        track.appendChild(fill);
        barRow.appendChild(track);
        barRow.appendChild(el("span", "vpp-kv-val vpp-mono", safeContrib.toFixed(4)));
        box.appendChild(barRow);
      }
    }

    var pk = d.pre_kev || {};
    var pkHead = el("div", "vpp-section-head");
    pkHead.appendChild(el("span", null, "Pre-KEV Velocity"));
    box.appendChild(pkHead);
    var pkGrid = el("div", "vpp-kv-grid");
    pkGrid.appendChild(kvCell("Pre-KEV Flag", String(Boolean(pk.flag)), Boolean(pk.flag) ? "vpp-kv-val-warn" : "", true));
    pkGrid.appendChild(kvCell("Velocity Score", pk.score !== null && pk.score !== undefined ? safeNum(pk.score, 0).toFixed(3) : "n/a", Boolean(pk.flag) ? "vpp-kv-val-warn" : "", true));
    pkGrid.appendChild(kvCell("7d Delta", pk.epss_delta_7d !== null && pk.epss_delta_7d !== undefined ? safeNum(pk.epss_delta_7d, 0).toFixed(4) : "n/a", "", true));
    pkGrid.appendChild(kvCell("30d Delta", pk.epss_delta_30d !== null && pk.epss_delta_30d !== undefined ? safeNum(pk.epss_delta_30d, 0).toFixed(4) : "n/a", "", true));
    pkGrid.appendChild(kvCell("EPSS Slope", pk.epss_slope !== null && pk.epss_slope !== undefined ? safeNum(pk.epss_slope, 0).toFixed(4) : "n/a", "", true));
    box.appendChild(pkGrid);

    var evs = Array.isArray(d.evidence) ? d.evidence : [];
    var evHead = el("div", "vpp-section-head");
    evHead.appendChild(el("span", null, "Evidence (" + String(evs.length) + ")"));
    box.appendChild(evHead);
    if (evs.length === 0) {
      box.appendChild(el("div", "vpp-empty", "No raw scanner evidence records attached."));
    } else {
      for (var eIdx = 0; eIdx < Math.min(5, evs.length); eIdx += 1) {
        var ev = evs[eIdx] || {};
        var evRow = el("div", "vpp-detail-item");
        var evTop = el("div", "vpp-toolbar");
        evTop.appendChild(el("span", "vpp-badge vpp-badge-accent", String(ev.source_format || "scan")));
        var sigLoc = String(ev.scanner_sig || ev.raw_location || "");
        if (sigLoc) {
          evTop.appendChild(el("strong", "vpp-kv-key vpp-mono", sigLoc));
        }
        evRow.appendChild(evTop);
        var excerpt = String(ev.evidence_excerpt || "").slice(0, 180);
        if (excerpt) {
          evRow.appendChild(el("div", "vpp-mono", excerpt));
        }
        box.appendChild(evRow);
      }
    }

    var rems = Array.isArray(d.remediation_actions) ? d.remediation_actions : [];
    var remHead = el("div", "vpp-section-head");
    remHead.appendChild(el("span", null, "Linked Remediation Actions (" + String(rems.length) + ")"));
    box.appendChild(remHead);
    if (rems.length === 0) {
      box.appendChild(el("div", "vpp-empty", "No linked remediation actions for this finding."));
    } else {
      for (var j = 0; j < rems.length; j += 1) {
        var ra = rems[j];
        var remRow = el("div", "vpp-detail-item");
        remRow.appendChild(el("strong", "vpp-kv-key", "#" + String(ra.rank || (j + 1)) + " " + String(ra.title || ra.target_key || ra.action_id)));
        remRow.appendChild(el("span", "vpp-badge vpp-badge-ok", "risk -" + safeNum(ra.operational_risk_reduced, 0).toFixed(2)));
        box.appendChild(remRow);
      }
    }

    var det = el("details");
    det.appendChild(el("summary", "vpp-summary-toggle", "Raw score_trace JSON"));
    det.appendChild(el("pre", "vpp-pre vpp-mono", JSON.stringify(st, null, 2)));
    box.appendChild(det);

    if (state.mode === "loopback" && state.lastPrefilledFindingId !== f.finding_id) {
      state.lastPrefilledFindingId = f.finding_id;
      state.decisionFragment = null;
      state.decisionFragmentMsg = "";
      renderDecisionFragmentBox();
      var apIn = document.getElementById("vpp-def-asset");
      var cvIn = document.getElementById("vpp-def-cve");
      var noKevCb = document.getElementById("vpp-def-asm-nokev");
      var kevHint = document.getElementById("vpp-def-kev-hint");
      if (apIn) { apIn.value = f.hostname || f.ip_address || f.asset_id || ""; }
      if (cvIn) {
        var firstSig = evs.length > 0 && evs[0] && evs[0].scanner_sig ? evs[0].scanner_sig : "";
        cvIn.value = f.primary_cve || firstSig || f.finding_id || "";
      }
      if (noKevCb) {
        if (Boolean(f.in_kev)) {
          noKevCb.checked = false;
          if (kevHint) {
            kevHint.textContent = "Already in CISA KEV (in_kev=true). Left unchecked to avoid immediate kev_flipped invalidation — set at least one falsifiable guardrail (e.g. Max EPSS or Internet Facing) before saving.";
          }
        } else {
          noKevCb.checked = true;
          if (kevHint) {
            kevHint.textContent = "Auto-checked: if this CVE later enters CISA KEV, VulnParse-Pin automatically invalidates the deferral.";
          }
        }
      }
    }
  }

  function renderAssets() {
    var kpiNode = document.getElementById("vpp-assets-kpis");
    var listNode = document.getElementById("vpp-assets-list");
    var staleNode = document.getElementById("vpp-stale-rules-list");
    var promoBox = document.getElementById("vpp-promote-box");
    clearNode(kpiNode);
    clearNode(listNode);
    clearNode(staleNode);
    if (promoBox) {
      if (state.mode === "loopback" && state.allowWrite) { promoBox.classList.remove("vpp-hidden"); }
      else { promoBox.classList.add("vpp-hidden"); }
    }
    var ao = state.assetsOverview;
    var assets = ao && Array.isArray(ao.assets) ? ao.assets : ((state.overview && Array.isArray(state.overview.shadow_assets)) ? state.overview.shadow_assets : []);
    var stale = ao && Array.isArray(ao.stale_rules) ? ao.stale_rules : [];
    var totalA = ao ? safeNum(ao.total_assets, assets.length) : (state.overview && state.overview.summary ? safeNum(state.overview.summary.total_assets, assets.length) : assets.length);
    var matchedA = ao ? safeNum(ao.matched_assets, 0) : (state.overview && state.overview.summary ? safeNum(state.overview.summary.matched_assets, 0) : 0);
    var shadowA = ao ? safeNum(ao.shadow_assets_count, 0) : (state.overview && state.overview.summary ? safeNum(state.overview.summary.shadow_assets, 0) : 0);
    var covPct = ao ? safeNum(ao.coverage_pct, 0) : (totalA > 0 ? Math.round((matchedA / totalA) * 1000) / 10 : 100);

    var aCards = [
      ["Total Assets", totalA],
      ["Matched Inventory", matchedA],
      ["Unmatched Shadow IT", shadowA],
      ["Inventory Coverage", covPct.toFixed(1) + "%"],
      ["Stale assets.yaml Rules", stale.length]
    ];
    for (var k = 0; k < aCards.length; k += 1) {
      var kc = el("div", "vpp-kpi");
      kc.appendChild(el("div", "vpp-kpi-label", aCards[k][0]));
      kc.appendChild(el("div", "vpp-kpi-val", aCards[k][1]));
      kpiNode.appendChild(kc);
    }

    var filtered = assets.filter(function (a) {
      if (state.assetsFilter === "shadow") { return isShadowAsset(a); }
      if (state.assetsFilter === "matched") { return !isShadowAsset(a); }
      return true;
    });
    if (filtered.length === 0) {
      listNode.appendChild(el("div", "vpp-empty", "No assets to display."));
    } else {
      var tbl = el("table", "vpp-table");
      var thead = el("thead");
      var htr = el("tr");
      ["Asset", "Status", "Rule", "Criticality", "Open Ports", "Findings", "Action"].forEach(function (h) {
        htr.appendChild(el("th", null, h));
      });
      thead.appendChild(htr);
      tbl.appendChild(thead);
      var tbody = el("tbody");
      for (var i = 0; i < filtered.length; i += 1) {
        (function (a) {
          var tr = el("tr");
          var label = String(a.hostname || a.label || a.ip_address || a.target_uri || a.image_or_repo || a.asset_id || "n/a");
          var sub = a.ip_address && a.hostname ? (" (" + a.ip_address + ")") : "";
          tr.appendChild(el("td", "vpp-mono", label + sub));
          var stTd = el("td");
          var isShadow = isShadowAsset(a);
          stTd.appendChild(el("span", "vpp-badge " + (isShadow ? "vpp-badge-warn" : "vpp-badge-ok"), isShadow ? "unmatched_shadow" : "matched"));
          tr.appendChild(stTd);
          tr.appendChild(el("td", "vpp-mono", String(a.matched_rule_id || "—")));
          tr.appendChild(el("td", null, String(a.declared_criticality || a.derived_criticality || "n/a") + (a.internet_facing ? " (internet)" : "")));
          var ports = Array.isArray(a.open_ports) ? a.open_ports.join(", ") : "";
          tr.appendChild(el("td", "vpp-mono", ports || "—"));
          tr.appendChild(el("td", "vpp-mono", String(a.finding_count || 0) + (safeNum(a.kev_count, 0) > 0 ? (" / " + String(a.kev_count) + " KEV") : "")));
          var actTd = el("td");
          if (isShadow && state.mode === "loopback") {
            var qt = el("div", "vpp-quick-tag");
            var critSel = el("select", "vpp-select vpp-select-sm");
            critSel.setAttribute("aria-label", "Criticality");
            var defCrit = String(a.derived_criticality || a.declared_criticality || "medium").toLowerCase();
            ["critical", "high", "medium", "low"].forEach(function (cv) {
              var co = el("option", null, cv);
              co.value = cv;
              if (cv === defCrit) { co.selected = true; }
              critSel.appendChild(co);
            });
            var faceSel = el("select", "vpp-select vpp-select-sm");
            faceSel.setAttribute("aria-label", "Internet facing");
            var foFalse = el("option", null, "internal");
            foFalse.value = "false";
            var foTrue = el("option", null, "internet");
            foTrue.value = "true";
            if (Boolean(a.internet_facing)) { foTrue.selected = true; }
            else { foFalse.selected = true; }
            faceSel.appendChild(foFalse);
            faceSel.appendChild(foTrue);
            var ownIn = el("input", "vpp-input vpp-input-sm");
            ownIn.type = "text";
            ownIn.placeholder = "owner";
            ownIn.value = a.owner ? String(a.owner) : "";
            var envIn = el("input", "vpp-input vpp-input-sm");
            envIn.type = "text";
            envIn.placeholder = "env tags";
            envIn.value = formatEnvTags(a.env_tags);
            var buildRowPayload = function () {
              var eRaw = envIn.value.trim();
              var eList = eRaw ? eRaw.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : [];
              return {
                run_id: state.runId || undefined,
                asset_id: a.asset_id || undefined,
                ip: a.ip_address || undefined,
                hostname: a.hostname || undefined,
                uri: a.target_uri || undefined,
                image: a.image_or_repo || undefined,
                criticality: critSel.value,
                internet_facing: faceSel.value === "true",
                owner: ownIn.value.trim() || undefined,
                env_tags: eList.length ? eList : undefined
              };
            };
            var fragBtn = el("button", "vpp-btn", "Export GitOps assets.d/ YAML");
            fragBtn.type = "button";
            fragBtn.addEventListener("click", function () {
              state.fragmentMsg = "Rendering GitOps assets.d/ YAML...";
              renderAssetFragmentBox();
              callLoopbackRpc("gui_render_asset_fragment", buildRowPayload()).then(function (res) {
                state.assetFragment = res;
                state.fragmentMsg = "Rendered " + String(res.filename || "assets.d/asset.yaml") + " (read-only, 0 disk writes).";
                renderAssetFragmentBox();
              }).catch(function (err) {
                state.fragmentMsg = "Fragment error: " + String(err.message || err);
                renderAssetFragmentBox();
              });
            });
            qt.appendChild(critSel);
            qt.appendChild(faceSel);
            qt.appendChild(ownIn);
            qt.appendChild(envIn);
            qt.appendChild(fragBtn);
            if (state.allowWrite) {
              var promoBtn = el("button", "vpp-btn vpp-btn-primary", "Promote Rule");
              promoBtn.type = "button";
              promoBtn.addEventListener("click", function () {
                var msgEl = document.getElementById("vpp-promo-msg");
                var pPayload = buildRowPayload();
                if (state.assetsSha256) { pPayload.expected_assets_sha256 = state.assetsSha256; }
                var hdrs = state.assetsSha256 ? { "If-Match": '"' + state.assetsSha256 + '"' } : undefined;
                if (msgEl) { msgEl.textContent = "Promoting shadow asset rule..."; }
                state.statusText = "Promoting shadow asset rule...";
                renderStatus();
                callLoopbackRpc("gui_promote_shadow_asset", pPayload, hdrs).then(function (res) {
                  if (res && res.assets_sha256) { state.assetsSha256 = String(res.assets_sha256); }
                  var okTxt = "Promoted rule '" + String(res.rule_id || "auto") + "' to assets.yaml (ledger chained).";
                  if (msgEl) { msgEl.textContent = okTxt; }
                  state.statusText = okTxt;
                  loadLoopbackRunData(state.runId);
                }).catch(function (err) {
                  var errTxt = (err && err.status === 409)
                    ? ("Conflict (409): assets.yaml changed on disk — refreshing overview. " + String(err.message || ""))
                    : ("Error: " + String(err.message || err));
                  if (msgEl) { msgEl.textContent = errTxt; }
                  state.statusText = errTxt;
                  renderStatus();
                  if (err && err.status === 409) {
                    callServerTool("gui_assets_overview", { run_id: state.runId || undefined });
                  }
                });
              });
              var pBtn = el("button", "vpp-btn", "Prefill Promote");
              pBtn.type = "button";
              pBtn.addEventListener("click", function () {
                var idEl = document.getElementById("vpp-promo-id");
                var ipEl = document.getElementById("vpp-promo-cidr");
                var hostEl = document.getElementById("vpp-promo-host");
                var aidEl = document.getElementById("vpp-promo-asset-id");
                var critEl = document.getElementById("vpp-promo-crit");
                var faceEl = document.getElementById("vpp-promo-facing");
                var ownEl = document.getElementById("vpp-promo-owner");
                var envEl = document.getElementById("vpp-promo-env");
                if (idEl) { idEl.value = "promoted-" + String(a.hostname || a.ip_address || a.asset_id || "shadow").replace(/[^a-zA-Z0-9]+/g, "-").toLowerCase().slice(0, 40); }
                if (ipEl) { ipEl.value = a.ip_address || ""; }
                if (hostEl) { hostEl.value = a.hostname || ""; }
                if (aidEl) { aidEl.value = a.asset_id || ""; }
                if (critEl) { critEl.value = critSel.value; }
                if (faceEl) { faceEl.value = faceSel.value; }
                if (ownEl) { ownEl.value = ownIn.value; }
                if (envEl) { envEl.value = envIn.value; }
              });
              qt.appendChild(promoBtn);
              qt.appendChild(pBtn);
            }
            actTd.appendChild(qt);
          } else {
            actTd.textContent = "—";
          }
          tr.appendChild(actTd);
          tbody.appendChild(tr);
        })(filtered[i]);
      }
      tbl.appendChild(tbody);
      listNode.appendChild(tbl);
    }

    if (stale.length === 0) {
      staleNode.appendChild(el("div", "vpp-empty", "No stale assets.yaml rules detected (or no assets.yaml configured)."));
    } else {
      for (var s = 0; s < stale.length; s += 1) {
        var sr = stale[s];
        var txt = typeof sr === "string" ? sr : (String(sr.rule_id || sr.id || "rule") + (sr.owner ? (" — owner: " + sr.owner) : ""));
        staleNode.appendChild(el("div", "vpp-row vpp-mono", txt));
      }
    }
    renderAssetFragmentBox();
  }

  function setDeferralsFilter(filterKey) {
    state.deferralsFilter = filterKey || "all";
    var dBtns = document.querySelectorAll("[data-dfilter]");
    for (var i = 0; i < dBtns.length; i += 1) {
      dBtns[i].classList.toggle("vpp-btn-active", dBtns[i].getAttribute("data-dfilter") === state.deferralsFilter);
    }
    renderDeferrals();
  }

  function renderDeferrals() {
    var tabBtn = document.getElementById("vpp-tab-deferrals");
    var kpiNode = document.getElementById("vpp-deferrals-kpis");
    var findingsNode = document.getElementById("vpp-deferrals-findings-list");
    var rulesNode = document.getElementById("vpp-deferrals-rules-list");
    var newBtn = document.getElementById("vpp-deferrals-new-btn");
    clearNode(kpiNode);
    clearNode(findingsNode);
    clearNode(rulesNode);
    if (newBtn) {
      if (state.mode === "loopback" && state.allowWrite) { newBtn.classList.remove("vpp-hidden"); }
      else { newBtn.classList.add("vpp-hidden"); }
    }

    var ov = state.deferralsOverview;
    var tagged = ov && Array.isArray(ov.findings) ? ov.findings : [];
    var rules = ov && Array.isArray(ov.rules) ? ov.rules : [];
    var sum = (ov && ov.summary) ? ov.summary : null;
    var statuses = (state.overview && state.overview.summary && state.overview.summary.by_decision_status) ? state.overview.summary.by_decision_status : {};

    var defCnt = sum ? safeNum(sum.deferred_valid_count, 0) : (safeNum(statuses.deferred_valid, 0) + safeNum(statuses.deferred, 0));
    var accCnt = sum ? safeNum(sum.accepted_valid_count, 0) : (safeNum(statuses.accepted_valid, 0) + safeNum(statuses.accepted, 0));
    var mitCnt = sum ? safeNum(sum.mitigated_count, 0) : safeNum(statuses.mitigated, 0);
    var invCnt = sum ? safeNum(sum.invalidated_count, 0) : (safeNum(statuses.deferred_invalidated, 0) + safeNum(statuses.accepted_invalidated, 0) + safeNum(statuses.mitigated_invalidated, 0));
    var regCnt = sum ? safeNum(sum.registry_rule_count, rules.length) : rules.length;
    var badgeTotal = Math.max(defCnt + accCnt + mitCnt + invCnt, tagged.length);
    if (tabBtn) {
      tabBtn.textContent = badgeTotal > 0 ? ("5. Deferrals & Waivers (" + String(badgeTotal) + ")") : "5. Deferrals & Waivers";
    }

    var dCards = [
      ["Active Deferrals", defCnt, "deferred_valid"],
      ["Risk Accepted", accCnt, "accepted_valid"],
      ["Mitigated", mitCnt, "mitigated"],
      ["Invalidated Waivers", invCnt, "Assumptions violated"],
      ["Registry Rules", regCnt, (ov && ov.decisions_path) ? "decisions.yaml / assets.yaml" : "Configured rules"]
    ];
    for (var k = 0; k < dCards.length; k += 1) {
      var kc = el("div", "vpp-kpi");
      kc.appendChild(el("div", "vpp-kpi-label", dCards[k][0]));
      kc.appendChild(el("div", "vpp-kpi-val", dCards[k][1]));
      kc.appendChild(el("div", "vpp-kpi-sub", dCards[k][2]));
      kpiNode.appendChild(kc);
    }

    var filtered = tagged.filter(function (item) {
      var sp = decisionBadgeSpec(item && item.decision_status);
      if (state.deferralsFilter === "all") { return true; }
      return Boolean(sp && sp.kind === state.deferralsFilter);
    });

    if (filtered.length === 0) {
      findingsNode.appendChild(el("div", "vpp-empty",
        tagged.length === 0
          ? "No findings are currently deferred, risk-accepted, mitigated, or invalidated in this run."
          : "No tagged findings match the selected filter."
      ));
    } else {
      var tbl = el("table", "vpp-table");
      var thead = el("thead");
      var htr = el("tr");
      ["Finding / CVE", "Asset", "Tag", "Tier / SLA", "Decision ID", "Owner", "Expires", "Rationale / Drift", "Action"].forEach(function (h) {
        htr.appendChild(el("th", null, h));
      });
      thead.appendChild(htr);
      tbl.appendChild(thead);
      var tbody = el("tbody");
      for (var i = 0; i < filtered.length; i += 1) {
        (function (item) {
          var tr = el("tr");
          tr.appendChild(el("td", "vpp-mono", String(item.primary_cve || item.finding_id) + (item.title ? (" — " + String(item.title).slice(0, 64)) : "")));
          tr.appendChild(el("td", "vpp-mono", String(item.hostname || item.ip_address || item.asset_id || "n/a")));
          var tagTd = el("td");
          var bSpec = decisionBadgeSpec(item.decision_status);
          tagTd.appendChild(el("span", bSpec ? bSpec.cls : "vpp-badge", bSpec ? bSpec.label : String(item.decision_status || "active")));
          tr.appendChild(tagTd);
          tr.appendChild(el("td", "vpp-mono", String(item.priority_tier || "n/a") + " / " + String(item.sla_bucket || "n/a")));
          tr.appendChild(el("td", "vpp-mono", String(item.decision_id || "—")));
          tr.appendChild(el("td", null, String(item.owner || "—")));
          tr.appendChild(el("td", "vpp-mono", String(item.expires_at || "—")));
          var vPreds = Array.isArray(item.violated_predicates) && item.violated_predicates.length > 0 ? ("Violated: " + item.violated_predicates.join(", ") + " | ") : "";
          tr.appendChild(el("td", null, vPreds + String(item.rationale || item.rationale_summary || "—").slice(0, 140)));
          var actTd = el("td");
          var insBtn = el("button", "vpp-btn", "Inspect");
          insBtn.type = "button";
          insBtn.addEventListener("click", function () {
            state.selectedFindingId = item.finding_id;
            state.lastPrefilledFindingId = null;
            switchTab("findings");
            if (state.mode === "static-simulator") {
              state.findingDetail = {
                finding: item,
                score_trace: {},
                ssvc: {
                  priority_tier: item.priority_tier,
                  sla_bucket: item.sla_bucket,
                  decision_status: item.decision_status || "active",
                  decision_id: item.decision_id || null,
                  rationale_summary: item.rationale_summary || "",
                  assumed_state: { violated_predicates: item.violated_predicates || [] }
                },
                ml_aci: {},
                pre_kev: { flag: Boolean(item.pre_kev_flag) },
                evidence: [],
                remediation_actions: []
              };
              renderFindings();
              renderFindingDetail();
            } else {
              callServerTool("vpp_explain_finding", { finding_id: item.finding_id, run_id: state.runId || undefined });
            }
          });
          actTd.appendChild(insBtn);
          tr.appendChild(actTd);
          tbody.appendChild(tr);
        })(filtered[i]);
      }
      tbl.appendChild(tbody);
      findingsNode.appendChild(tbl);
    }

    if (rules.length === 0) {
      rulesNode.appendChild(el("div", "vpp-empty",
        state.mode === "loopback"
          ? "No rules loaded from decisions.yaml or inline assets.yaml decisions."
          : "Registry rule table is displayed in local vpp gui mode when decisions.yaml is attached."
      ));
    } else {
      var rTbl = el("table", "vpp-table");
      var rHead = el("thead");
      var rHtr = el("tr");
      ["Decision ID", "Source", "Declared", "CVE / Rule", "Asset Pattern", "Owner", "Expires", "Assumptions", "Matched in Run"].forEach(function (h) {
        rHtr.appendChild(el("th", null, h));
      });
      rHead.appendChild(rHtr);
      rTbl.appendChild(rHead);
      var rBody = el("tbody");
      for (var rIdx = 0; rIdx < rules.length; rIdx += 1) {
        var r = rules[rIdx] || {};
        var rTr = el("tr");
        rTr.appendChild(el("td", "vpp-mono", String(r.id || "—")));
        rTr.appendChild(el("td", "vpp-mono", String(r.source || "decisions.yaml")));
        var decTd = el("td");
        var rBadge = decisionBadgeSpec(r.status);
        decTd.appendChild(el("span", rBadge ? rBadge.cls : "vpp-badge", rBadge ? rBadge.label : String(r.status || "deferred")));
        rTr.appendChild(decTd);
        rTr.appendChild(el("td", "vpp-mono", String(r.cve_or_rule_id || "—")));
        rTr.appendChild(el("td", "vpp-mono", String(r.asset_pattern || r.asset_id || "(all assets)")));
        rTr.appendChild(el("td", null, String(r.owner || "—")));
        rTr.appendChild(el("td", "vpp-mono", String(r.expires_at || "—")));
        rTr.appendChild(el("td", "vpp-mono", formatAssumptionsText(r.assumptions)));
        var mTd = el("td");
        var mCnt = safeNum(r.matched_findings_count, 0);
        var effMap = r.effective_statuses && typeof r.effective_statuses === "object" ? r.effective_statuses : {};
        var hasInv = Boolean(effMap.deferred_invalidated || effMap.accepted_invalidated || effMap.mitigated_invalidated);
        if (mCnt === 0) {
          mTd.appendChild(el("span", "vpp-badge vpp-badge-warn", "0 matched"));
        } else if (hasInv) {
          mTd.appendChild(el("span", "vpp-badge vpp-badge-danger", String(mCnt) + " invalidated"));
        } else {
          mTd.appendChild(el("span", "vpp-badge vpp-badge-ok", String(mCnt) + " active match"));
        }
        rTr.appendChild(mTd);
        rBody.appendChild(rTr);
      }
      rTbl.appendChild(rBody);
      rulesNode.appendChild(rTbl);
    }
  }

  function renderDiffSectionTable(parent, title, rows, columns) {
    parent.appendChild(el("div", "vpp-card-head", title + " (" + String(rows.length) + ")"));
    if (!rows.length) {
      parent.appendChild(el("div", "vpp-empty", "None recorded."));
      return;
    }
    var wrap = el("div", "vpp-table-wrap");
    var tbl = el("table", "vpp-table");
    var thead = el("thead");
    var htr = el("tr");
    columns.forEach(function (c) { htr.appendChild(el("th", null, c[0])); });
    thead.appendChild(htr);
    tbl.appendChild(thead);
    var tbody = el("tbody");
    for (var i = 0; i < Math.min(50, rows.length); i += 1) {
      var r = rows[i] || {};
      var tr = el("tr");
      columns.forEach(function (c) {
        var val = typeof c[1] === "function" ? c[1](r) : r[c[1]];
        tr.appendChild(el("td", "vpp-mono", val !== undefined && val !== null ? String(val) : "—"));
      });
      tbody.appendChild(tr);
    }
    tbl.appendChild(tbody);
    wrap.appendChild(tbl);
    parent.appendChild(wrap);
  }

  function applyStaticModeControls() {
    var isStatic = state.mode === "static-simulator";
    var refreshBtn = document.getElementById("vpp-refresh-btn");
    if (refreshBtn) {
      refreshBtn.disabled = isStatic;
      refreshBtn.classList.toggle("vpp-hidden", isStatic);
    }
    var diffCtrl = document.getElementById("vpp-diff-controls");
    if (diffCtrl) {
      diffCtrl.classList.toggle("vpp-hidden", isStatic);
    }
    var diffIds = ["vpp-diff-base", "vpp-diff-target", "vpp-run-diff-btn"];
    for (var di = 0; di < diffIds.length; di += 1) {
      var dEl = document.getElementById(diffIds[di]);
      if (dEl) {
        dEl.disabled = isStatic;
        dEl.classList.toggle("vpp-hidden", isStatic);
      }
    }
    var verifyCtrl = document.getElementById("vpp-manifest-verify-controls");
    if (verifyCtrl) {
      verifyCtrl.classList.toggle("vpp-hidden", isStatic);
    }
    var verifyIds = ["vpp-manifest-path-in", "vpp-verify-manifest-btn"];
    for (var vi = 0; vi < verifyIds.length; vi += 1) {
      var vEl = document.getElementById(verifyIds[vi]);
      if (vEl) {
        vEl.disabled = isStatic;
        vEl.classList.toggle("vpp-hidden", isStatic);
      }
    }
    var liveOnlyIds = [
      "vpp-handoff-bar",
      "vpp-handoff-goal",
      "vpp-handoff-preview-btn",
      "vpp-handoff-dl-json",
      "vpp-handoff-dl-brief",
      "vpp-handoff-save-btn",
      "vpp-handoff-preview",
      "vpp-fragment-box",
      "vpp-promo-submit",
      "vpp-promo-export-yaml",
      "vpp-def-submit",
      "vpp-def-fragment-btn",
      "vpp-def-fragment-box"
    ];
    for (var li = 0; li < liveOnlyIds.length; li += 1) {
      var lEl = document.getElementById(liveOnlyIds[li]);
      if (lEl && isStatic) {
        lEl.disabled = true;
        lEl.classList.add("vpp-hidden");
      }
    }
  }

  function renderDiff() {
    var kpiNode = document.getElementById("vpp-diff-kpis");
    var bodyNode = document.getElementById("vpp-diff-tables");
    clearNode(kpiNode);
    clearNode(bodyNode);
    var dr = state.diffReport;
    if (!dr || !dr.summary) {
      var emptyMsg = state.mode === "static-simulator"
        ? "Offline static snapshot: live scan-over-scan diff requires a local vpp gui or MCP server."
        : "Select base and target runs and click 'Run Diff' (or call vpp_diff_and_drift) to view scan drift and waiver invalidations.";
      bodyNode.appendChild(el("div", "vpp-empty", emptyMsg));
      return;
    }
    var sm = dr.summary;
    var cards = [
      ["New High-Risk", sm.newly_introduced_high_risk || 0],
      ["Intel Escalations", sm.threat_intel_escalated || 0],
      ["Verified Remediated", sm.verified_remediated || 0],
      ["Invalidated Waivers", sm.invalidated_assumptions || 0],
      ["New Shadow Assets", sm.shadow_assets_new || 0]
    ];
    for (var i = 0; i < cards.length; i += 1) {
      var kc = el("div", "vpp-kpi");
      kc.appendChild(el("div", "vpp-kpi-label", cards[i][0]));
      kc.appendChild(el("div", "vpp-kpi-val", cards[i][1]));
      kpiNode.appendChild(kc);
    }
    renderDiffSectionTable(bodyNode, "Newly Introduced High-Risk Findings", dr.newly_introduced_high_risk || [], [
      ["Finding / CVE", function (r) { return r.primary_cve || r.finding_id; }],
      ["Title", "title"],
      ["Tier", "priority_tier"],
      ["Score", "operational_score"]
    ]);
    renderDiffSectionTable(bodyNode, "Threat Intel Escalations", dr.threat_intel_escalated || [], [
      ["Finding / CVE", function (r) { return r.primary_cve || r.finding_id; }],
      ["Reasons", function (r) { return Array.isArray(r.reasons) ? r.reasons.join(", ") : (r.reason || ""); }],
      ["Delta", function (r) { return String(r.base_priority_tier || "?") + " -> " + String(r.target_priority_tier || "?"); }]
    ]);
    renderDiffSectionTable(bodyNode, "Verified Remediations", dr.verified_remediated || [], [
      ["Finding / CVE", function (r) { return r.primary_cve || r.finding_id; }],
      ["Title", "title"],
      ["Asset Present", "asset_still_present"]
    ]);
    renderDiffSectionTable(bodyNode, "Invalidated Waiver Assumptions", dr.invalidated_assumptions || [], [
      ["Decision ID", "decision_id"],
      ["Finding / CVE", function (r) { return r.primary_cve || r.finding_id; }],
      ["Violated", function (r) { return Array.isArray(r.violated_predicates) ? r.violated_predicates.join(", ") : (r.reason || ""); }]
    ]);
  }

  function renderExports() {
    var btnsWrap = document.getElementById("vpp-export-actions");
    var proofNode = document.getElementById("vpp-manifest-proof");
    var msgNode = document.getElementById("vpp-export-msg");
    clearNode(proofNode);
    if (btnsWrap) {
      if (state.mode === "loopback") { btnsWrap.classList.remove("vpp-hidden"); }
      else { btnsWrap.classList.add("vpp-hidden"); }
    }
    if (msgNode) { msgNode.textContent = state.exportMsg || ""; }
    var rm = state.overview && state.overview.run_meta ? state.overview.run_meta : null;
    if (!rm) {
      proofNode.appendChild(el("div", "vpp-empty", "No run metadata loaded yet."));
    } else {
      var fields = [
        ["Run ID", rm.run_id || state.runId || "n/a"],
        ["VPP Version", rm.vpp_version || "__VPP_VERSION__"],
        ["Profile", rm.profile || "default"],
        ["Created (UTC)", rm.created_at_utc || "n/a"],
        ["Manifest Digest", rm.manifest_digest || "(not signed / modified since manifest)"],
        ["Config SHA-256", rm.config_sha256 || "n/a"],
        ["Assets SHA-256", rm.assets_sha256 || "n/a"],
        ["Decisions SHA-256", rm.decisions_sha256 || "n/a"]
      ];
      for (var i = 0; i < fields.length; i += 1) {
        var r = el("div", "vpp-detail-item");
        r.appendChild(el("strong", "vpp-kv-key", fields[i][0]));
        r.appendChild(el("span", "vpp-kv-val vpp-mono", String(fields[i][1])));
        proofNode.appendChild(r);
      }
    }
    if (state.manifestVerify) {
      var mv = state.manifestVerify;
      proofNode.appendChild(el("div", "vpp-callout vpp-callout-ok",
        "Verified RunManifest: run=" + String(mv.run_id || "n/a") +
        " | ledger_entries=" + String(mv.ledger_entry_count || 0) +
        " | digest=" + String(mv.manifest_digest || "n/a")
      ));
    }
    if (state.mode === "static-simulator") {
      proofNode.appendChild(el("div", "vpp-empty",
        "Offline static snapshot: live exports and manifest verification are unavailable in standalone HTML. Launch vpp gui or MCP mode for live verification."
      ));
    }
  }

  function renderAll() {
    applyStaticModeControls();
    renderStatus();
    renderRunSwitcher();
    renderOverview();
    renderTriageReadiness();
    renderPreKev();
    renderRemediation();
    renderFindings();
    renderFindingDetail();
    renderAssets();
    renderDeferrals();
    renderDiff();
    renderExports();
    renderTriageTab();
    postRpcNotification("ui/notifications/size-changed", {
      height: document.documentElement.scrollHeight || 640
    });
  }

  function triggerClientDownload(filename, mimeType, content) {
    var blob = new Blob([content], { type: mimeType || "application/octet-stream" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = filename || "vpp_export.txt";
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  }

  function wireEvents() {
    var tabs = document.querySelectorAll(".vpp-tab");
    for (var i = 0; i < tabs.length; i += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          switchTab(btn.getAttribute("data-tab"));
        });
      })(tabs[i]);
    }
    var themeBtn = document.getElementById("vpp-theme-btn");
    if (themeBtn) {
      themeBtn.addEventListener("click", function () {
        var cur = document.documentElement.getAttribute("data-theme");
        document.documentElement.setAttribute("data-theme", cur === "light" ? "dark" : "light");
      });
    }
    var refreshBtn = document.getElementById("vpp-refresh-btn");
    if (refreshBtn) {
      refreshBtn.addEventListener("click", function () {
        if (state.mode === "static-simulator") { return; }
        if (state.mode === "loopback") { loadLoopbackRunData(state.runId); }
        else if (state.mode === "mcp") { callServerTool("vpp_run_overview", state.runId ? { run_id: state.runId } : {}); }
      });
    }
    var runSel = document.getElementById("vpp-run-select");
    if (runSel) {
      runSel.addEventListener("change", function () {
        loadLoopbackRunData(runSel.value);
      });
    }
    var openSimBtn = document.getElementById("vpp-open-sim-btn");
    if (openSimBtn) {
      openSimBtn.addEventListener("click", function () { switchTab("simulator"); });
    }
    var openTrgBtn = document.getElementById("vpp-open-triage-btn");
    if (openTrgBtn) {
      openTrgBtn.addEventListener("click", function () { switchTab("triage"); });
    }
    var presetBtns = document.querySelectorAll("[data-preset]");
    for (var p = 0; p < presetBtns.length; p += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          applySimPreset(btn.getAttribute("data-preset"));
        });
      })(presetBtns[p]);
    }
    var actTypeSel = document.getElementById("vpp-action-type-filter");
    if (actTypeSel) {
      actTypeSel.addEventListener("change", function () {
        state.actionTypeFilter = actTypeSel.value || "all";
        renderRemediation();
      });
    }
    var fFilterBtns = document.querySelectorAll("[data-ffilter]");
    for (var f = 0; f < fFilterBtns.length; f += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          state.findingsFilter = btn.getAttribute("data-ffilter");
          state.findingsOffset = 0;
          for (var z = 0; z < fFilterBtns.length; z += 1) {
            fFilterBtns[z].classList.toggle("vpp-btn-active", fFilterBtns[z] === btn);
          }
          loadFindings();
        });
      })(fFilterBtns[f]);
    }
    var fSearchBtn = document.getElementById("vpp-findings-search-btn");
    var fSearchIn = document.getElementById("vpp-findings-search");
    if (fSearchBtn && fSearchIn) {
      var runSearch = function () {
        state.findingsSearch = fSearchIn.value || "";
        state.findingsOffset = 0;
        loadFindings();
      };
      fSearchBtn.addEventListener("click", runSearch);
      fSearchIn.addEventListener("keydown", function (ev) {
        if (ev.key === "Enter") { ev.preventDefault(); runSearch(); }
      });
    }
    var fPrevBtn = document.getElementById("vpp-findings-prev");
    if (fPrevBtn) {
      fPrevBtn.addEventListener("click", function () {
        if (state.findingsOffset > 0) {
          state.findingsOffset = Math.max(0, state.findingsOffset - state.findingsPageSize);
          loadFindings();
        }
      });
    }
    var fNextBtn = document.getElementById("vpp-findings-next");
    if (fNextBtn) {
      fNextBtn.addEventListener("click", function () {
        if (state.findingsOffset + state.findingsPageSize < safeNum(state.findingsTotal, 0)) {
          state.findingsOffset += state.findingsPageSize;
          loadFindings();
        }
      });
    }
    var aFilterBtns = document.querySelectorAll("[data-afilter]");
    for (var a = 0; a < aFilterBtns.length; a += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          state.assetsFilter = btn.getAttribute("data-afilter");
          for (var z = 0; z < aFilterBtns.length; z += 1) {
            aFilterBtns[z].classList.toggle("vpp-btn-active", aFilterBtns[z] === btn);
          }
          renderAssets();
        });
      })(aFilterBtns[a]);
    }
    var dFilterBtns = document.querySelectorAll("[data-dfilter]");
    for (var df = 0; df < dFilterBtns.length; df += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          setDeferralsFilter(btn.getAttribute("data-dfilter"));
        });
      })(dFilterBtns[df]);
    }
    var defNewBtn = document.getElementById("vpp-deferrals-new-btn");
    if (defNewBtn) {
      defNewBtn.addEventListener("click", function () { switchTab("findings"); });
    }
    var defGotoBtn = document.getElementById("vpp-def-goto-tab");
    if (defGotoBtn) {
      defGotoBtn.addEventListener("click", function () { switchTab("deferrals"); });
    }
    var diffBtn = document.getElementById("vpp-run-diff-btn");
    if (diffBtn) {
      diffBtn.addEventListener("click", function () {
        if (state.mode === "static-simulator") { return; }
        var bSel = document.getElementById("vpp-diff-base");
        var tSel = document.getElementById("vpp-diff-target");
        callServerTool("vpp_diff_and_drift", {
          base_run_id: bSel && bSel.value ? bSel.value : undefined,
          target_run_id: tSel && tSel.value ? tSel.value : (state.runId || undefined)
        });
      });
    }
    var expBtns = document.querySelectorAll("[data-export-fmt]");
    for (var e = 0; e < expBtns.length; e += 1) {
      (function (btn) {
        btn.addEventListener("click", function () {
          var fmt = btn.getAttribute("data-export-fmt");
          state.exportMsg = "Rendering " + fmt + "...";
          renderExports();
          callLoopbackRpc("gui_render_export", { format: fmt, run_id: state.runId || undefined }).then(function (res) {
            triggerClientDownload(res.filename, res.mime_type, res.content);
            state.exportMsg = "Downloaded " + String(res.filename) + " (" + String((res.content || "").length) + " chars)";
            renderExports();
          }).catch(function (err) {
            state.exportMsg = "Export failed: " + String(err.message || err);
            renderExports();
          });
        });
      })(expBtns[e]);
    }
    var verifyBtn = document.getElementById("vpp-verify-manifest-btn");
    if (verifyBtn) {
      verifyBtn.addEventListener("click", function () {
        if (state.mode === "static-simulator") { return; }
        var inp = document.getElementById("vpp-manifest-path-in");
        if (inp && inp.value.trim()) {
          callServerTool("vpp_verify_manifest", { manifest_path: inp.value.trim(), verify_outputs: false });
        }
      });
    }
    var collectDeferralPayload = function (msgEl) {
      var assumptions = {};
      if (document.getElementById("vpp-def-asm-nokev").checked) { assumptions.in_kev = false; }
      var ifVal = document.getElementById("vpp-def-asm-facing").value;
      if (ifVal === "false") { assumptions.internet_facing = false; }
      else if (ifVal === "true") { assumptions.internet_facing = true; }
      var epssVal = document.getElementById("vpp-def-asm-epss").value.trim();
      if (epssVal) {
        var parsedEpss = Number(epssVal);
        if (!Number.isFinite(parsedEpss) || parsedEpss < 0 || parsedEpss > 1) {
          if (msgEl) { msgEl.textContent = "Max EPSS must be a finite number between 0.0 and 1.0."; }
          return null;
        }
        assumptions.max_epss = parsedEpss;
      }
      if (Object.keys(assumptions).length === 0) {
        if (msgEl) {
          msgEl.textContent = "Set at least one falsifiable assumption (Assume in_kev=false, Max EPSS, or Internet Facing).";
        }
        return null;
      }
      var defObj = {
        run_id: state.runId || undefined,
        asset_pattern: document.getElementById("vpp-def-asset").value.trim(),
        cve_or_rule_id: document.getElementById("vpp-def-cve").value.trim(),
        status: document.getElementById("vpp-def-status").value,
        owner: document.getElementById("vpp-def-owner").value.trim(),
        expires_at: document.getElementById("vpp-def-expires").value.trim(),
        rationale: document.getElementById("vpp-def-rationale").value.trim(),
        assumptions: assumptions
      };
      if (state.triageWaiverEvidence) {
        defObj.forensic_evidence = state.triageWaiverEvidence;
      }
      return defObj;
    };
    var defSubmit = document.getElementById("vpp-def-submit");
    if (defSubmit) {
      defSubmit.addEventListener("click", function () {
        if (state.mode !== "loopback" || !state.allowWrite) { return; }
        var msgEl = document.getElementById("vpp-def-msg");
        var payload = collectDeferralPayload(msgEl);
        if (!payload) { return; }
        if (state.decisionsSha256) { payload.expected_decisions_sha256 = state.decisionsSha256; }
        var defHdrs = state.decisionsSha256 ? { "If-Match": '"' + state.decisionsSha256 + '"' } : undefined;
        if (msgEl) { msgEl.textContent = "Saving deferral..."; }
        var gotoBtn = document.getElementById("vpp-def-goto-tab");
        if (gotoBtn) { gotoBtn.classList.add("vpp-hidden"); }
        var prevSelectedFid = state.selectedFindingId;
        callLoopbackRpc("gui_propose_deferral", payload, defHdrs).then(function (res) {
          if (res && res.decisions_sha256) { state.decisionsSha256 = String(res.decisions_sha256); }
          var decId = res && res.decision && res.decision.id ? String(res.decision.id) : "deferral";
          var mCnt = safeNum(res && res.matched_findings_count, 0);
          var eff = (res && res.effective_statuses && typeof res.effective_statuses === "object") ? res.effective_statuses : {};
          var effKeys = Object.keys(eff);
          var statusSummary = effKeys.length > 0 ? (" [" + effKeys.map(function (k) { return k + "=" + String(eff[k]); }).join(", ") + "]") : "";
          if (msgEl) {
            msgEl.textContent = "Recorded " + decId + " — " + String(mCnt) + " matching finding(s)" + statusSummary + " (ledger chained).";
          }
          if (gotoBtn) { gotoBtn.classList.remove("vpp-hidden"); }
          loadLoopbackRunData(state.runId).then(function () {
            if (prevSelectedFid) {
              state.selectedFindingId = prevSelectedFid;
              callServerTool("vpp_explain_finding", { finding_id: prevSelectedFid, run_id: state.runId || undefined });
            }
          });
        }).catch(function (err) {
          if (err && err.status === 409) {
            if (msgEl) { msgEl.textContent = "Conflict (409): decisions changed on disk — refreshing overview."; }
            callServerTool("gui_deferrals_overview", { run_id: state.runId || undefined });
            return;
          }
          if (msgEl) { msgEl.textContent = "Error: " + String(err.message || err); }
        });
      });
    }
    var defFragBtn = document.getElementById("vpp-def-fragment-btn");
    if (defFragBtn) {
      defFragBtn.addEventListener("click", function () {
        if (state.mode !== "loopback") { return; }
        var msgEl = document.getElementById("vpp-def-msg");
        var payload = collectDeferralPayload(msgEl);
        if (!payload) { return; }
        if (msgEl) { msgEl.textContent = "Rendering GitOps decisions.d/ fragment..."; }
        callLoopbackRpc("gui_render_decision_fragment", payload).then(function (res) {
          state.decisionFragment = res;
          var fname = String(res.filename || res.suggested_filename || "decisions.d/decision.yaml");
          var baseMsg = "Rendered " + fname + " (read-only, 0 disk writes).";
          state.decisionFragmentMsg = baseMsg;
          if (msgEl) { msgEl.textContent = baseMsg; }
          if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function" && res.fragment_yaml) {
            navigator.clipboard.writeText(String(res.fragment_yaml)).then(function () {
              state.decisionFragmentMsg = "Copied " + fname + " YAML to clipboard (0 disk writes).";
              if (msgEl) { msgEl.textContent = state.decisionFragmentMsg; }
              renderDecisionFragmentBox();
            }).catch(function () {
              renderDecisionFragmentBox();
            });
          } else {
            renderDecisionFragmentBox();
          }
        }).catch(function (err) {
          state.decisionFragment = null;
          var errTxt = "Fragment error: " + String(err.message || err);
          state.decisionFragmentMsg = errTxt;
          if (msgEl) { msgEl.textContent = errTxt; }
          renderDecisionFragmentBox();
        });
      });
    }
    var defFragCopy = document.getElementById("vpp-def-fragment-copy");
    if (defFragCopy) {
      defFragCopy.addEventListener("click", function () {
        if (!state.decisionFragment || !state.decisionFragment.fragment_yaml) { return; }
        if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(String(state.decisionFragment.fragment_yaml)).then(function () {
            state.decisionFragmentMsg = "Copied decision fragment YAML to clipboard.";
            renderDecisionFragmentBox();
          }).catch(function () {
            state.decisionFragmentMsg = "Clipboard copy unavailable; use Download YAML instead.";
            renderDecisionFragmentBox();
          });
        } else {
          state.decisionFragmentMsg = "Clipboard API unavailable; select YAML text or click Download YAML.";
          renderDecisionFragmentBox();
        }
      });
    }
    var defFragDl = document.getElementById("vpp-def-fragment-dl");
    if (defFragDl) {
      defFragDl.addEventListener("click", function () {
        if (!state.decisionFragment || !state.decisionFragment.fragment_yaml) { return; }
        var baseName = String(state.decisionFragment.suggested_filename || "decision.yaml").split("/").pop() || "decision.yaml";
        triggerClientDownload(baseName, "application/yaml; charset=utf-8", String(state.decisionFragment.fragment_yaml));
        state.decisionFragmentMsg = "Downloaded " + baseName + " (save under decisions.d/" + baseName + ").";
        renderDecisionFragmentBox();
      });
    }
    var promoSubmit = document.getElementById("vpp-promo-submit");
    if (promoSubmit) {
      promoSubmit.addEventListener("click", function () {
        var msgEl = document.getElementById("vpp-promo-msg");
        var envRaw = document.getElementById("vpp-promo-env").value.trim();
        var envList = envRaw ? envRaw.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : [];
        var payload = {
          run_id: state.runId || undefined,
          rule_id: document.getElementById("vpp-promo-id").value.trim() || undefined,
          asset_id: document.getElementById("vpp-promo-asset-id").value.trim() || undefined,
          ip_address: document.getElementById("vpp-promo-cidr").value.trim() || undefined,
          hostname: document.getElementById("vpp-promo-host").value.trim() || undefined,
          criticality: document.getElementById("vpp-promo-crit").value,
          internet_facing: document.getElementById("vpp-promo-facing").value === "true",
          owner: document.getElementById("vpp-promo-owner").value.trim() || undefined,
          env: envList.length ? envList : undefined
        };
        if (state.assetsSha256) { payload.expected_assets_sha256 = state.assetsSha256; }
        var promoHdrs = state.assetsSha256 ? { "If-Match": '"' + state.assetsSha256 + '"' } : undefined;
        if (msgEl) { msgEl.textContent = "Promoting shadow asset rule..."; }
        callLoopbackRpc("gui_promote_shadow_asset", payload, promoHdrs).then(function (res) {
          if (res && res.assets_sha256) { state.assetsSha256 = String(res.assets_sha256); }
          if (msgEl) { msgEl.textContent = "Promoted rule '" + String(res.rule_id || payload.rule_id || "auto") + "' to assets.yaml (ledger chained)."; }
          loadLoopbackRunData(state.runId);
        }).catch(function (err) {
          if (err && err.status === 409) {
            if (msgEl) { msgEl.textContent = "Conflict (409): assets.yaml changed on disk — refreshing overview."; }
            callServerTool("gui_assets_overview", { run_id: state.runId || undefined });
            return;
          }
          if (msgEl) { msgEl.textContent = "Error: " + String(err.message || err); }
        });
      });
    }
    var promoExportYaml = document.getElementById("vpp-promo-export-yaml");
    if (promoExportYaml) {
      promoExportYaml.addEventListener("click", function () {
        if (state.mode !== "loopback") { return; }
        var envRaw = document.getElementById("vpp-promo-env").value.trim();
        var envList = envRaw ? envRaw.split(",").map(function (s) { return s.trim(); }).filter(Boolean) : [];
        var payload = {
          run_id: state.runId || undefined,
          rule_id: document.getElementById("vpp-promo-id").value.trim() || undefined,
          asset_id: document.getElementById("vpp-promo-asset-id").value.trim() || undefined,
          ip: document.getElementById("vpp-promo-cidr").value.trim() || undefined,
          hostname: document.getElementById("vpp-promo-host").value.trim() || undefined,
          criticality: document.getElementById("vpp-promo-crit").value,
          internet_facing: document.getElementById("vpp-promo-facing").value === "true",
          owner: document.getElementById("vpp-promo-owner").value.trim() || undefined,
          env_tags: envList.length ? envList : undefined
        };
        state.fragmentMsg = "Rendering GitOps assets.d/ YAML...";
        renderAssetFragmentBox();
        callLoopbackRpc("gui_render_asset_fragment", payload).then(function (res) {
          state.assetFragment = res;
          state.fragmentMsg = "Rendered " + String(res.filename || "assets.d/asset.yaml") + " (read-only, 0 disk writes).";
          renderAssetFragmentBox();
        }).catch(function (err) {
          state.fragmentMsg = "Fragment error: " + String(err.message || err);
          renderAssetFragmentBox();
        });
      });
    }
    var fragCopyBtn = document.getElementById("vpp-fragment-copy");
    if (fragCopyBtn) {
      fragCopyBtn.addEventListener("click", function () {
        if (!state.assetFragment || !state.assetFragment.yaml) { return; }
        if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(String(state.assetFragment.yaml)).then(function () {
            state.fragmentMsg = "Copied YAML snippet to clipboard.";
            renderAssetFragmentBox();
          }).catch(function () {
            state.fragmentMsg = "Clipboard copy unavailable; use Download YAML instead.";
            renderAssetFragmentBox();
          });
        } else {
          state.fragmentMsg = "Clipboard API unavailable; select YAML text or click Download YAML.";
          renderAssetFragmentBox();
        }
      });
    }
    var fragDlBtn = document.getElementById("vpp-fragment-dl");
    if (fragDlBtn) {
      fragDlBtn.addEventListener("click", function () {
        if (!state.assetFragment || !state.assetFragment.yaml) { return; }
        var rawPath = String(state.assetFragment.filename || "assets.d/asset.yaml");
        var baseName = rawPath.split("/").pop() || "asset.yaml";
        triggerClientDownload(baseName, "application/yaml; charset=utf-8", String(state.assetFragment.yaml));
        state.fragmentMsg = "Downloaded " + baseName + " (save under " + rawPath + ").";
        renderAssetFragmentBox();
      });
    }
    var hofGoalSel = document.getElementById("vpp-handoff-goal");
    if (hofGoalSel) {
      hofGoalSel.addEventListener("change", function () {
        state.handoffPreview = null;
        state.handoffPreviewKey = null;
        state.handoffMsg = "";
        renderHandoffBuilder();
      });
    }
    var hofPreviewBtn = document.getElementById("vpp-handoff-preview-btn");
    if (hofPreviewBtn) {
      hofPreviewBtn.addEventListener("click", function () {
        if (state.mode !== "loopback") { return; }
        var reqParams = buildHandoffRequestParams();
        var reqKey = JSON.stringify(cleanParams(reqParams));
        state.handoffMsg = "Building read-only RemediationHandoff@1.0 preview...";
        renderHandoffBuilder();
        callLoopbackRpc("gui_preview_handoff", reqParams).then(function (res) {
          state.handoffPreview = res;
          state.handoffPreviewKey = reqKey;
          state.handoffMsg = "Preview ready: " + String(res.handoff_id || "handoff") + " (read-only, 0 DB writes).";
          renderHandoffBuilder();
        }).catch(function (err) {
          state.handoffMsg = "Preview failed: " + String(err.message || err);
          renderHandoffBuilder();
        });
      });
    }
    var ensureHandoffThenDownload = function (kind) {
      if (state.mode !== "loopback") { return; }
      var reqParams = buildHandoffRequestParams();
      var reqKey = JSON.stringify(cleanParams(reqParams));
      var doDownload = function (res) {
        if (kind === "json") {
          triggerClientDownload("handoff.json", "application/json; charset=utf-8", String(res.handoff_json || JSON.stringify(res.handoff || {}, null, 2)));
          state.handoffMsg = "Downloaded handoff.json (" + String(res.handoff_id || "handoff") + ").";
        } else {
          triggerClientDownload("PR_BRIEF.md", "text/markdown; charset=utf-8", String(res.pr_brief || ""));
          state.handoffMsg = "Downloaded PR_BRIEF.md (" + String(res.handoff_id || "handoff") + ").";
        }
        renderHandoffBuilder();
      };
      if (state.handoffPreview && state.handoffPreview.handoff && state.handoffPreviewKey === reqKey) {
        doDownload(state.handoffPreview);
        return;
      }
      state.handoffMsg = "Building read-only handoff for download...";
      renderHandoffBuilder();
      callLoopbackRpc("gui_preview_handoff", reqParams).then(function (res) {
        state.handoffPreview = res;
        state.handoffPreviewKey = reqKey;
        doDownload(res);
      }).catch(function (err) {
        state.handoffMsg = "Download failed: " + String(err.message || err);
        renderHandoffBuilder();
      });
    };
    var hofDlJsonBtn = document.getElementById("vpp-handoff-dl-json");
    if (hofDlJsonBtn) {
      hofDlJsonBtn.addEventListener("click", function () { ensureHandoffThenDownload("json"); });
    }
    var hofDlBriefBtn = document.getElementById("vpp-handoff-dl-brief");
    if (hofDlBriefBtn) {
      hofDlBriefBtn.addEventListener("click", function () { ensureHandoffThenDownload("brief"); });
    }
    var hofSaveBtn = document.getElementById("vpp-handoff-save-btn");
    if (hofSaveBtn) {
      hofSaveBtn.addEventListener("click", function () {
        if (state.mode !== "loopback" || !state.allowWrite) { return; }
        var reqParams = buildHandoffRequestParams();
        var reqKey = JSON.stringify(cleanParams(reqParams));
        state.handoffMsg = "Saving and chaining RemediationHandoff@1.0...";
        renderHandoffBuilder();
        callLoopbackRpc("gui_create_handoff", reqParams).then(function (res) {
          state.handoffPreview = res;
          state.handoffPreviewKey = reqKey;
          state.handoffMsg = "Saved handoff " + String(res.handoff_id || "handoff") + " (ledger chained).";
          renderHandoffBuilder();
        }).catch(function (err) {
          state.handoffMsg = "Save failed: " + String(err.message || err);
          renderHandoffBuilder();
        });
      });
    }
    var trgCliMode = document.getElementById("vpp-trg-cli-mode");
    if (trgCliMode) {
      trgCliMode.addEventListener("change", function () {
        state.triageCliMode = trgCliMode.value || "plan";
        renderTriageCliBar();
      });
    }
    var trgCliCopy = document.getElementById("vpp-trg-cli-copy");
    if (trgCliCopy) {
      trgCliCopy.addEventListener("click", function () {
        var txt = buildTriageCliText();
        if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(txt).then(function () {
            trgCliCopy.textContent = "Copied CLI";
            window.setTimeout(function () { trgCliCopy.textContent = "Copy CLI"; }, 1400);
          }).catch(function () {});
        }
      });
    }
    var bindCliInputs = function (ids, modeName) {
      for (var bi = 0; bi < ids.length; bi += 1) {
        var inp = document.getElementById(ids[bi]);
        if (inp) {
          inp.addEventListener("input", function () { state.triageCliMode = modeName; renderTriageCliBar(); });
          inp.addEventListener("change", function () { state.triageCliMode = modeName; renderTriageCliBar(); });
        }
      }
    };
    bindCliInputs(["vpp-trg-strict", "vpp-trg-inc14", "vpp-trg-handoff", "vpp-trg-cves", "vpp-trg-assets", "vpp-trg-ws", "vpp-trg-outdir", "vpp-trg-ml"], "plan");
    bindCliInputs(["vpp-trg-pack-plan", "vpp-trg-pack-artifacts", "vpp-trg-pack-out", "vpp-trg-pack-archive", "vpp-trg-pack-frag", "vpp-trg-pack-owner", "vpp-trg-pack-exp", "vpp-trg-pack-hashonly", "vpp-trg-pack-prepatch"], "pack");
    bindCliInputs(["vpp-trg-ver-target", "vpp-trg-ver-failon", "vpp-trg-ver-hmac"], "verify");
    var buildPlanParams = function (includeOut) {
      return cleanParams({
        run_id: state.runId || undefined,
        strict_4factor: elChk("vpp-trg-strict", true),
        include_14day: elChk("vpp-trg-inc14", false),
        handoff_id: elVal("vpp-trg-handoff") || undefined,
        cves: elVal("vpp-trg-cves") || undefined,
        asset_ids: elVal("vpp-trg-assets") || undefined,
        collection_workspace: elVal("vpp-trg-ws") || undefined,
        ml_mode: elVal("vpp-trg-ml") || "active",
        output_dir: includeOut ? (elVal("vpp-trg-outdir") || "triage_kits/latest") : undefined
      });
    };
    var trgPreviewBtn = document.getElementById("vpp-trg-preview-btn");
    if (trgPreviewBtn) {
      trgPreviewBtn.addEventListener("click", function () {
        if (state.mode !== "loopback") { return; }
        var msg = document.getElementById("vpp-trg-plan-msg");
        if (msg) { msg.textContent = "Previewing triage plan (read-only)..."; }
        callLoopbackRpc("gui_preview_triage_plan", buildPlanParams(false)).then(function (res) {
          var sm = res.summary || {};
          state.triageBanner = {
            kind: "accent",
            title: "Preview " + String(res.triage_id || ""),
            meta: "Read-only (0 disk/DB writes)",
            detail: "Targets: " + String(safeNum(sm.target_count, 0)) + " | Findings: " + String(safeNum(sm.finding_count, 0)) + " | Playbooks: " + (Array.isArray(res.playbook_ids) ? res.playbook_ids.join(", ") : "none")
          };
          setTriagePreviewFiles(res.files || [], null, "PLAYBOOK.md");
          if (msg) { msg.textContent = "Preview ready: " + String(res.triage_id || "") + " (" + String((res.files || []).length) + " file(s))."; }
          renderTriageTab();
        }).catch(function (err) {
          if (msg) { msg.textContent = "Preview error: " + String(err.message || err); }
        });
      });
    }
    var trgCreateBtn = document.getElementById("vpp-trg-create-btn");
    if (trgCreateBtn) {
      trgCreateBtn.addEventListener("click", function () {
        if (state.mode !== "loopback" || !state.allowWrite) { return; }
        var msg = document.getElementById("vpp-trg-plan-msg");
        if (msg) { msg.textContent = "Compiling & recording triage kit..."; }
        callLoopbackRpc("gui_create_triage_plan", buildPlanParams(true)).then(function (res) {
          var sm = res.summary || {};
          state.triageBanner = {
            kind: "ok",
            title: "Compiled " + String(res.triage_id || ""),
            meta: "Recorded in DB + ledger",
            detail: "Targets: " + String(safeNum(sm.target_count, 0)) + " | Findings: " + String(safeNum(sm.finding_count, 0)) + " | Written: " + String(Object.keys(res.written_paths || {}).length) + " file(s)"
          };
          var pi = document.getElementById("vpp-trg-pack-plan");
          if (pi && res.triage_id) { pi.value = String(res.triage_id); }
          setTriagePreviewFiles(res.files || [], { triage_id: res.triage_id }, "PLAYBOOK.md");
          if (msg) { msg.textContent = "Saved kit " + String(res.triage_id || "") + " (ledger chained)."; }
          loadLoopbackRunData(state.runId);
        }).catch(function (err) {
          if (msg) { msg.textContent = "Compile error: " + String(err.message || err); }
        });
      });
    }
    var trgMcpBtn = document.getElementById("vpp-trg-mcp-create-btn");
    if (trgMcpBtn) {
      trgMcpBtn.addEventListener("click", function () {
        if (state.mode !== "mcp") { return; }
        var msg = document.getElementById("vpp-trg-plan-msg");
        if (msg) { msg.textContent = "Invoking MCP vpp_create_triage_plan..."; }
        var p = buildPlanParams(true);
        if (typeof p.cves === "string") { p.cves = p.cves.split(",").map(function (x) { return x.trim(); }).filter(Boolean); }
        if (typeof p.asset_ids === "string") { p.asset_ids = p.asset_ids.split(",").map(function (x) { return x.trim(); }).filter(Boolean); }
        callServerTool("vpp_create_triage_plan", p).then(function () {
          if (msg) { msg.textContent = "MCP triage plan request completed."; }
          return callServerTool("vpp_list_triage_runs", { run_id: state.runId || undefined, limit: 50 });
        });
      });
    }
    var trgPackBtn = document.getElementById("vpp-trg-pack-btn");
    if (trgPackBtn) {
      trgPackBtn.addEventListener("click", function () {
        if (state.mode !== "loopback" || !state.allowWrite) { return; }
        var msg = document.getElementById("vpp-trg-pack-msg");
        if (msg) { msg.textContent = "Packing & analyzing collected artifacts..."; }
        var req = cleanParams({
          run_id: state.runId || undefined,
          plan: elVal("vpp-trg-pack-plan"),
          artifacts_dir: elVal("vpp-trg-pack-artifacts"),
          output_dir: elVal("vpp-trg-pack-out") || undefined,
          archive_path: elVal("vpp-trg-pack-archive") || undefined,
          hash_only_artifacts: elChk("vpp-trg-pack-hashonly", false),
          collected_before_patch: elChk("vpp-trg-pack-prepatch", true),
          emit_decision_fragment: elVal("vpp-trg-pack-frag") || undefined,
          decision_owner: elVal("vpp-trg-pack-owner") || undefined,
          decision_expires: elVal("vpp-trg-pack-exp") || undefined
        });
        callLoopbackRpc("gui_pack_triage_evidence", req).then(function (res) {
          var verd = String(res.verdict || "UNKNOWN");
          state.triageBanner = {
            kind: verd === "CLEAN_NO_IOC_DETECTED" ? "ok" : (verd === "SUSPICIOUS_ESCALATE_IR" ? "danger" : "warn"),
            title: "Packed: " + verd,
            meta: String(res.signature_alg || "sha256-only") + " | " + String(res.manifest_sha256 || "").slice(0, 16),
            detail: "Bundle: " + String(res.bundle_path || "") + (Array.isArray(res.emitted_fragments) && res.emitted_fragments.length ? (" | Emitted fragments: " + res.emitted_fragments.join(", ")) : ""),
            hits: res.hits || []
          };
          var vi = document.getElementById("vpp-trg-ver-target");
          if (vi && res.bundle_path) { vi.value = String(res.bundle_path); }
          if (res.report_markdown) {
            var fl = (res.available_files || ["TRIAGE_REPORT.md"]).map(function (rp) {
              return rp === "TRIAGE_REPORT.md"
                ? { rel_path: rp, kind: "markdown", size_bytes: res.report_markdown.length, content: res.report_markdown }
                : { rel_path: rp, kind: rp.endsWith(".md") ? "markdown" : (rp.endsWith(".json") ? "json" : "code"), size_bytes: null, content: null };
            });
            setTriagePreviewFiles(fl, { bundle_dir: res.output_dir || res.bundle_path }, "TRIAGE_REPORT.md");
          }
          if (msg) { msg.textContent = "Packed " + String(res.triage_id || "") + " (" + verd + ")."; }
          loadLoopbackRunData(state.runId);
        }).catch(function (err) {
          state.triageBanner = { kind: "danger", title: "Pack Failed / Blocked", detail: String(err.message || err) };
          if (msg) { msg.textContent = "Pack error: " + String(err.message || err); }
          renderTriageTab();
        });
      });
    }
    var runVerifyBundle = function (recordDb) {
      if (state.mode !== "loopback") { return; }
      if (recordDb && !state.allowWrite) { return; }
      var msg = document.getElementById("vpp-trg-ver-msg");
      if (msg) { msg.textContent = recordDb ? "Verifying & attesting in DuckDB..." : "Verifying bundle (read-only)..."; }
      var req = cleanParams({
        run_id: state.runId || undefined,
        target: elVal("vpp-trg-ver-target"),
        require_hmac: elChk("vpp-trg-ver-hmac", false),
        fail_on: elVal("vpp-trg-ver-failon") || "tamper",
        record_in_db: Boolean(recordDb)
      });
      callLoopbackRpc("gui_verify_triage_bundle", req).then(function (res) {
        var ok = Boolean(res.verified);
        state.triageBanner = {
          kind: ok ? "ok" : "danger",
          title: (ok ? "VERIFIED: " : "VERIFY FAILED: ") + String(res.verdict || res.failure_reason || "ERROR"),
          meta: "integrity=" + String(Boolean(res.integrity_ok)) + " hmac=" + String(Boolean(res.hmac_verified)) + (res.recorded_in_db ? " [DB ATTESTED]" : " [READ-ONLY]"),
          detail: "Files verified: " + String(safeNum(res.files_verified, 0)) + " | SHA-256: " + String(res.manifest_sha256 || "n/a").slice(0, 16),
          hits: res.hits || [],
          errors: res.errors || []
        };
        if (res.report_markdown) {
          var fl = (res.available_files || ["TRIAGE_REPORT.md"]).map(function (rp) {
            return rp === "TRIAGE_REPORT.md"
              ? { rel_path: rp, kind: "markdown", size_bytes: res.report_markdown.length, content: res.report_markdown }
              : { rel_path: rp, kind: rp.endsWith(".md") ? "markdown" : (rp.endsWith(".json") ? "json" : "code"), size_bytes: null, content: null };
          });
          setTriagePreviewFiles(fl, { bundle_dir: res.bundle_path }, "TRIAGE_REPORT.md");
        }
        if (msg) { msg.textContent = ok ? ("Verified (" + String(res.verdict || "OK") + ").") : ("Failed: " + (res.errors || []).join("; ")); }
        if (recordDb) { loadLoopbackRunData(state.runId); } else { renderTriageTab(); }
      }).catch(function (err) {
        state.triageBanner = { kind: "danger", title: "Verify Error", detail: String(err.message || err) };
        if (msg) { msg.textContent = "Verify error: " + String(err.message || err); }
        renderTriageTab();
      });
    };
    var trgVerRo = document.getElementById("vpp-trg-ver-ro-btn");
    if (trgVerRo) { trgVerRo.addEventListener("click", function () { runVerifyBundle(false); }); }
    var trgVerRw = document.getElementById("vpp-trg-ver-rw-btn");
    if (trgVerRw) { trgVerRw.addEventListener("click", function () { runVerifyBundle(true); }); }
    var trgFileSel = document.getElementById("vpp-trg-file-sel");
    if (trgFileSel) {
      trgFileSel.addEventListener("change", function () {
        selectTriageInspectorFile(trgFileSel.value);
      });
    }
    var trgRawBtn = document.getElementById("vpp-trg-raw-btn");
    if (trgRawBtn) {
      trgRawBtn.addEventListener("click", function () {
        state.triageRawMode = !state.triageRawMode;
        renderTriageInspector();
      });
    }
    var trgCopyBtn = document.getElementById("vpp-trg-copy-btn");
    if (trgCopyBtn) {
      trgCopyBtn.addEventListener("click", function () {
        if (!state.triageActiveFile || !state.triageActiveFile.content) { return; }
        if (navigator && navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
          navigator.clipboard.writeText(String(state.triageActiveFile.content)).then(function () {
            trgCopyBtn.textContent = "Copied";
            window.setTimeout(function () { trgCopyBtn.textContent = "Copy"; }, 1200);
          }).catch(function () {});
        }
      });
    }
    var trgDlBtn = document.getElementById("vpp-trg-dl-btn");
    if (trgDlBtn) {
      trgDlBtn.addEventListener("click", function () {
        if (!state.triageActiveFile || !state.triageActiveFile.content) { return; }
        var rp = String(state.triageActiveFile.rel_path || "triage_artifact.txt");
        var fname = rp.split("/").pop() || "triage_artifact.txt";
        triggerClientDownload(fname, "text/plain; charset=utf-8", String(state.triageActiveFile.content));
      });
    }
  }

  document.addEventListener("DOMContentLoaded", function () {
    wireEvents();
    applyStaticModeControls();
    switchTab(state.activeTab);
    if (state.mode === "static-simulator") {
      loadStaticSnapshot();
      return;
    }
    if (state.mode === "loopback") {
      state.statusText = "Connecting to local vpp gui server...";
      renderStatus();
      callServerTool("gui_list_runs", {}).then(function () {
        return loadLoopbackRunData(state.runId);
      });
      return;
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


def _escape_json_for_script_tag(raw_json: str) -> str:
    """Defensively escape characters that could break out of a <script type='application/json'> block."""
    return (
        str(raw_json)
        .replace("&", "\\u0026")
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def render_workbench_html(
    *,
    mode: str = "mcp",
    csrf_token: Optional[str] = None,
    embedded_snapshot_json: Optional[str] = None,
    allow_write: bool = False,
    initial_run_id: Optional[str] = None,
) -> str:
    """Return self-contained zero-CDN 8-tab HTML workbench document (< 200 KB in default MCP mode)."""
    norm_mode = str(mode or "mcp").strip().lower()
    if norm_mode not in _ALLOWED_MODES:
        raise ValueError(f"Unsupported workbench mode {mode!r}; expected one of: {', '.join(sorted(_ALLOWED_MODES))}.")

    safe_ver = html.escape(__version__, quote=True)
    csp_policy = _CSP_LOOPBACK if norm_mode == "loopback" else _CSP_STRICT_OFFLINE

    meta_lines = [
        '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        f'<meta http-equiv="Content-Security-Policy" content="{csp_policy}">',
    ]
    if norm_mode == "loopback":
        safe_csrf = html.escape(str(csrf_token or ""), quote=True)
        meta_lines.append('<meta name="vpp-gui-mode" content="loopback">')
        meta_lines.append(f'<meta name="vpp-csrf" content="{safe_csrf}">')
        meta_lines.append(f'<meta name="vpp-allow-write" content="{"true" if allow_write else "false"}">')
        if initial_run_id is not None and str(initial_run_id).strip():
            meta_lines.append(
                f'<meta name="vpp-initial-run" content="{html.escape(str(initial_run_id).strip(), quote=True)}">'
            )
    elif norm_mode == "static-simulator":
        meta_lines.append('<meta name="vpp-gui-mode" content="static-simulator">')
        if initial_run_id is not None and str(initial_run_id).strip():
            meta_lines.append(
                f'<meta name="vpp-initial-run" content="{html.escape(str(initial_run_id).strip(), quote=True)}">'
            )

    snapshot_block = ""
    if norm_mode == "static-simulator":
        raw_snap = embedded_snapshot_json if embedded_snapshot_json is not None else "{}"
        safe_snap = _escape_json_for_script_tag(raw_snap)
        snapshot_block = f'<script id="vpp-sim-snapshot" type="application/json">{safe_snap}</script>\n'

    css_body = re.sub(r"\s+", " ", _WORKBENCH_CSS).strip()
    script_body = "\n".join(
        ln.lstrip(" ")
        for ln in _WORKBENCH_JS.replace("__VPP_VERSION__", safe_ver).splitlines()
        if ln.strip()
    )
    meta_html = "\n".join(meta_lines)
    is_static_mode = norm_mode == "static-simulator"
    static_hidden_cls = " vpp-hidden" if is_static_mode else ""
    static_disabled_attr = " disabled" if is_static_mode else ""
    non_loopback_hidden_cls = " vpp-hidden" if norm_mode != "loopback" else ""
    non_loopback_disabled_attr = " disabled" if norm_mode != "loopback" else ""
    handoff_save_hidden_cls = "" if (norm_mode == "loopback" and allow_write) else " vpp-hidden"
    handoff_save_disabled_attr = "" if (norm_mode == "loopback" and allow_write) else " disabled"
    mcp_only_hidden_cls = "" if norm_mode == "mcp" else " vpp-hidden"
    mcp_only_disabled_attr = "" if norm_mode == "mcp" else " disabled"

    body_html = "\n".join(
        ln.lstrip(" ")
        for ln in (
            '<main class="vpp-shell">\n'
            '  <header class="vpp-header">\n'
        '    <div class="vpp-brand">\n'
        f"      {WORKBENCH_BRAND_SVG}\n"
        "      <div>\n"
        f'        <div class="vpp-title">VulnParse-Pin v{safe_ver} Triage &amp; Remediation Workbench</div>\n'
        '        <div id="vpp-run-meta" class="vpp-sub">Loading run context...</div>\n'
        "      </div>\n"
        "    </div>\n"
        '    <div class="vpp-toolbar">\n'
        '      <select id="vpp-run-select" class="vpp-select vpp-hidden" aria-label="Select run"></select>\n'
        '      <span id="vpp-status" class="vpp-sub">Booting...</span>\n'
        '      <button id="vpp-theme-btn" class="vpp-btn" type="button">Theme</button>\n'
        f'      <button id="vpp-refresh-btn" class="vpp-btn{static_hidden_cls}" type="button"{static_disabled_attr}>Refresh</button>\n'
        "    </div>\n"
        "  </header>\n"
        '  <nav class="vpp-tabs" role="tablist" aria-label="Workbench sections">\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="overview" aria-selected="true">1. Overview</button>\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="simulator" aria-selected="false">2. What-If Simulator</button>\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="findings" aria-selected="false">3. Findings &amp; Trace</button>\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="assets" aria-selected="false">4. Assets &amp; Shadow IT</button>\n'
        '    <button id="vpp-tab-deferrals" class="vpp-tab" role="tab" type="button" data-tab="deferrals" aria-selected="false">5. Deferrals &amp; Waivers</button>\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="diff" aria-selected="false">6. Diff &amp; Drift</button>\n'
        '    <button class="vpp-tab" role="tab" type="button" data-tab="exports" aria-selected="false">7. Exports &amp; Proof</button>\n'
        '    <button id="vpp-tab-triage" class="vpp-tab" role="tab" type="button" data-tab="triage" aria-selected="false">8. Forensic Triage</button>\n'
        "  </nav>\n"
        '  <section class="vpp-panel is-active" data-panel="overview">\n'
        '    <div id="vpp-kpis" class="vpp-kpis"></div>\n'
        '    <div class="vpp-grid">\n'
        '      <div class="vpp-card">\n'
        '        <div class="vpp-card-head"><span>SLA Distribution</span></div>\n'
        '        <div id="vpp-sla-bars" class="vpp-list"></div>\n'
        "      </div>\n"
        '      <div class="vpp-card">\n'
        '        <div class="vpp-card-head"><span>Top Risk Burn-Down Preview</span><button id="vpp-open-sim-btn" class="vpp-btn vpp-btn-primary" type="button">Open Simulator</button></div>\n'
        '        <div id="vpp-overview-burndown" class="vpp-list"></div>\n'
        "      </div>\n"
        "    </div>\n"
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head"><span>3-Day Forensic Triage Readiness (BOD 26-04)</span><button id="vpp-open-triage-btn" class="vpp-btn vpp-btn-primary" type="button">Open Forensic Triage</button></div>\n'
        '      <div id="vpp-triage-readiness" class="vpp-list"></div>\n'
        "    </div>\n"
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head"><span>Pre-KEV Emerging Threat Breakouts</span></div>\n'
        '      <div id="vpp-prekev-list" class="vpp-list"></div>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="simulator">\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head">\n'
        "        <span>Counterfactual What-If Remediation Simulator</span>\n"
        '        <div class="vpp-toolbar">\n'
        '          <button class="vpp-btn vpp-btn-primary" type="button" data-preset="top3">Top 3</button>\n'
        '          <button class="vpp-btn" type="button" data-preset="clear_kev">Clear KEVs</button>\n'
        '          <button class="vpp-btn" type="button" data-preset="clear_3d">Clear 3-Day</button>\n'
        '          <button class="vpp-btn" type="button" data-preset="cut80">80% Risk Cut</button>\n'
        '          <button class="vpp-btn" type="button" data-preset="reset">Reset</button>\n'
        '          <select id="vpp-action-type-filter" class="vpp-select" aria-label="Action type filter">\n'
        '            <option value="all">All Types</option>\n'
        '            <option value="upgrade_package">upgrade_package</option>\n'
        '            <option value="rebuild_image">rebuild_image</option>\n'
        '            <option value="remediate_service">remediate_service</option>\n'
        '            <option value="fix_code_location">fix_code_location</option>\n'
        "          </select>\n"
        "        </div>\n"
        "      </div>\n"
        '      <div id="vpp-sim-kev-warn" class="vpp-hidden"></div>\n'
        '      <div id="vpp-sim-summary" class="vpp-sim-box" style="display:none"></div>\n'
        '      <div id="vpp-sim-burndown" class="vpp-list"></div>\n'
        f'      <div id="vpp-handoff-bar" class="vpp-handoff-box{non_loopback_hidden_cls}">\n'
        '        <div class="vpp-row-top">\n'
        '          <strong class="vpp-kv-key">Remediation Handoff@1.0 Builder</strong>\n'
        '          <div class="vpp-toolbar">\n'
        f'            <select id="vpp-handoff-goal" class="vpp-select{non_loopback_hidden_cls}" aria-label="Handoff goal"{non_loopback_disabled_attr}>\n'
        '              <option value="">Selected Actions / Top 3</option>\n'
        '              <option value="clear-kev">Goal: Clear KEV</option>\n'
        '              <option value="clear-p1">Goal: Clear P1</option>\n'
        '              <option value="clear-3day">Goal: Clear 3-Day SLA</option>\n'
        '              <option value="clear-pre-kev">Goal: Clear Pre-KEV</option>\n'
        '              <option value="risk-pct">Goal: 80% Risk Cut</option>\n'
        "            </select>\n"
        f'            <button id="vpp-handoff-preview-btn" class="vpp-btn vpp-btn-primary{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Preview Signed Handoff</button>\n'
        f'            <button id="vpp-handoff-dl-json" class="vpp-btn{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Download handoff.json</button>\n'
        f'            <button id="vpp-handoff-dl-brief" class="vpp-btn{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Download PR_BRIEF.md</button>\n'
        f'            <button id="vpp-handoff-save-btn" class="vpp-btn vpp-btn-primary{handoff_save_hidden_cls}" type="button"{handoff_save_disabled_attr}>Save &amp; Record Handoff</button>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div id="vpp-handoff-msg" class="vpp-sub"></div>\n'
        '        <div id="vpp-handoff-preview" class="vpp-list vpp-hidden"></div>\n'
        "      </div>\n"
        '      <div id="vpp-remediation-list" class="vpp-list"></div>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="findings">\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-toolbar">\n'
        '        <input id="vpp-findings-search" class="vpp-input" type="text" placeholder="Search CVE, title, asset...">\n'
        '        <button id="vpp-findings-search-btn" class="vpp-btn" type="button">Search</button>\n'
        '        <button class="vpp-btn vpp-btn-active" type="button" data-ffilter="all">All</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="active">Active Only</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="deferred">Deferred / Waived</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="invalidated">Invalidated</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="p1">P1</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="kev">KEV</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="prekev">Pre-KEV</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="shadow">Shadow IT</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="track_a">Track A</button>\n'
        '        <button class="vpp-btn" type="button" data-ffilter="track_b">Track B</button>\n'
        '        <span id="vpp-findings-count" class="vpp-sub"></span>\n'
        '        <button id="vpp-findings-prev" class="vpp-btn" type="button" disabled>Prev</button>\n'
        '        <button id="vpp-findings-next" class="vpp-btn" type="button" disabled>Next</button>\n'
        "      </div>\n"
        "    </div>\n"
        '    <div class="vpp-split">\n'
        '      <div class="vpp-card">\n'
        '        <div class="vpp-card-head"><span>Findings Queue</span></div>\n'
        '        <div id="vpp-findings-list" class="vpp-list vpp-scroll"></div>\n'
        "      </div>\n"
        '      <div class="vpp-card">\n'
        '        <div class="vpp-card-head"><span>Finding Inspector &amp; Score Trace</span></div>\n'
        '        <div id="vpp-finding-detail" class="vpp-list"></div>\n'
        '        <div id="vpp-deferral-box" class="vpp-card vpp-hidden">\n'
        '          <div class="vpp-card-head"><span id="vpp-def-box-title">Propose Deferral / GitOps Fragment</span></div>\n'
        '          <div class="vpp-form-grid">\n'
        '            <label class="vpp-field">Asset Pattern<input id="vpp-def-asset" class="vpp-input" type="text" placeholder="edge-api.acme.test"></label>\n'
        '            <label class="vpp-field">CVE or Rule ID<input id="vpp-def-cve" class="vpp-input" type="text" placeholder="CVE-2024-0001"></label>\n'
        '            <label class="vpp-field">Status<select id="vpp-def-status" class="vpp-select"><option value="deferred">deferred</option><option value="accepted">accepted</option><option value="mitigated">mitigated</option></select></label>\n'
        '            <label class="vpp-field">Owner<input id="vpp-def-owner" class="vpp-input" type="text" placeholder="secops@acme.test"></label>\n'
        '            <label class="vpp-field">Expires At (UTC YYYY-MM-DD)<input id="vpp-def-expires" class="vpp-input" type="text" placeholder="2027-06-01"></label>\n'
        '            <label class="vpp-field">Max EPSS (0..1)<input id="vpp-def-asm-epss" class="vpp-input" type="text" placeholder="0.25"></label>\n'
        '            <label class="vpp-field">Internet Facing<select id="vpp-def-asm-facing" class="vpp-select"><option value="">(unset)</option><option value="false">false</option><option value="true">true</option></select></label>\n'
        '            <label class="vpp-row-label"><input id="vpp-def-asm-nokev" type="checkbox" checked><span>Assume in_kev=false</span></label>\n'
        "          </div>\n"
        '          <div id="vpp-def-kev-hint" class="vpp-sub"></div>\n'
        '          <label class="vpp-field">Rationale<textarea id="vpp-def-rationale" class="vpp-textarea" placeholder="Document compensating controls and review plan..."></textarea></label>\n'
        '          <div class="vpp-toolbar">\n'
        f'            <button id="vpp-def-submit" class="vpp-btn vpp-btn-primary{handoff_save_hidden_cls}" type="button"{handoff_save_disabled_attr}>Record Deferral</button>\n'
        f'            <button id="vpp-def-fragment-btn" class="vpp-btn{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Copy GitOps Fragment YAML</button>\n'
        '            <button id="vpp-def-goto-tab" class="vpp-btn vpp-hidden" type="button">View in Deferrals &amp; Waivers</button>\n'
        '            <span id="vpp-def-msg" class="vpp-sub"></span>\n'
        "          </div>\n"
        '          <div id="vpp-def-fragment-box" class="vpp-handoff-box vpp-hidden">\n'
        '            <div class="vpp-row-top">\n'
        '              <span id="vpp-def-fragment-filename" class="vpp-badge vpp-badge-accent vpp-mono">decisions.d/decision.yaml</span>\n'
        '              <div class="vpp-toolbar">\n'
        '                <button id="vpp-def-fragment-copy" class="vpp-btn" type="button">Copy YAML</button>\n'
        '                <button id="vpp-def-fragment-dl" class="vpp-btn vpp-btn-primary" type="button">Download YAML</button>\n'
        "              </div>\n"
        "            </div>\n"
        '            <div id="vpp-def-fragment-msg" class="vpp-sub"></div>\n'
        '            <pre id="vpp-def-fragment-yaml" class="vpp-pre vpp-mono"></pre>\n'
        "          </div>\n"
        "        </div>\n"
        "      </div>\n"
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="assets">\n'
        '    <div id="vpp-assets-kpis" class="vpp-kpis"></div>\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head">\n'
        "        <span>Asset Inventory &amp; Shadow IT Discovery</span>\n"
        '        <div class="vpp-toolbar">\n'
        '          <button class="vpp-btn vpp-btn-active" type="button" data-afilter="all">All</button>\n'
        '          <button class="vpp-btn" type="button" data-afilter="shadow">Shadow IT</button>\n'
        '          <button class="vpp-btn" type="button" data-afilter="matched">Matched</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="vpp-assets-list" class="vpp-table-wrap"></div>\n'
        "    </div>\n"
        '    <div id="vpp-fragment-box" class="vpp-card vpp-hidden">\n'
        '      <div class="vpp-card-head">\n'
        '        <span>GitOps assets.d/ YAML Fragment (Read-Only Preview)</span>\n'
        '        <div class="vpp-toolbar">\n'
        '          <span id="vpp-fragment-filename" class="vpp-badge vpp-badge-accent vpp-mono">assets.d/asset.yaml</span>\n'
        '          <button id="vpp-fragment-copy" class="vpp-btn" type="button">Copy YAML</button>\n'
        '          <button id="vpp-fragment-dl" class="vpp-btn vpp-btn-primary" type="button">Download YAML</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="vpp-fragment-msg" class="vpp-sub"></div>\n'
        '      <pre id="vpp-fragment-yaml" class="vpp-pre vpp-mono"></pre>\n'
        "    </div>\n"
        '    <div id="vpp-promote-box" class="vpp-card vpp-hidden">\n'
        '      <div class="vpp-card-head"><span>Promote Shadow Asset to assets.yaml (Write-Gated)</span></div>\n'
        '      <div class="vpp-form-grid">\n'
        '        <label class="vpp-field">Rule ID<input id="vpp-promo-id" class="vpp-input" type="text" placeholder="shadow-host-1"></label>\n'
        '        <label class="vpp-field">Asset ID (optional)<input id="vpp-promo-asset-id" class="vpp-input" type="text" placeholder="ast_..."></label>\n'
        '        <label class="vpp-field">IP or CIDR<input id="vpp-promo-cidr" class="vpp-input" type="text" placeholder="10.20.0.15/32"></label>\n'
        '        <label class="vpp-field">Hostname<input id="vpp-promo-host" class="vpp-input" type="text" placeholder="svc.internal.test"></label>\n'
        '        <label class="vpp-field">Criticality<select id="vpp-promo-crit" class="vpp-select"><option value="critical">critical</option><option value="high">high</option><option value="medium" selected>medium</option><option value="low">low</option></select></label>\n'
        '        <label class="vpp-field">Internet Facing<select id="vpp-promo-facing" class="vpp-select"><option value="false" selected>false</option><option value="true">true</option></select></label>\n'
        '        <label class="vpp-field">Owner<input id="vpp-promo-owner" class="vpp-input" type="text" placeholder="infra@acme.test"></label>\n'
        '        <label class="vpp-field">Env Tags (comma-sep)<input id="vpp-promo-env" class="vpp-input" type="text" placeholder="prod, dmz"></label>\n'
        "      </div>\n"
        '      <div class="vpp-toolbar">\n'
        f'        <button id="vpp-promo-submit" class="vpp-btn vpp-btn-primary{static_hidden_cls}" type="button"{static_disabled_attr}>Promote Shadow Asset</button>\n'
        f'        <button id="vpp-promo-export-yaml" class="vpp-btn{static_hidden_cls}" type="button"{static_disabled_attr}>Export GitOps assets.d/ YAML</button>\n'
        '        <span id="vpp-promo-msg" class="vpp-sub"></span>\n'
        "      </div>\n"
        "    </div>\n"
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head"><span>Stale assets.yaml Rules (0 Matches in Run)</span></div>\n'
        '      <div id="vpp-stale-rules-list" class="vpp-list"></div>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="deferrals">\n'
        '    <div id="vpp-deferrals-kpis" class="vpp-kpis"></div>\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head">\n'
        "        <span>Deferred, Accepted, Mitigated &amp; Invalidated Findings in Run</span>\n"
        '        <div class="vpp-toolbar">\n'
        '          <button class="vpp-btn vpp-btn-active" type="button" data-dfilter="all">All Tagged</button>\n'
        '          <button class="vpp-btn" type="button" data-dfilter="deferred">Deferred</button>\n'
        '          <button class="vpp-btn" type="button" data-dfilter="accepted">Accepted</button>\n'
        '          <button class="vpp-btn" type="button" data-dfilter="mitigated">Mitigated</button>\n'
        '          <button class="vpp-btn" type="button" data-dfilter="invalidated">Invalidated</button>\n'
        '          <button id="vpp-deferrals-new-btn" class="vpp-btn vpp-btn-primary vpp-hidden" type="button">Propose Deferral</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="vpp-deferrals-findings-list" class="vpp-table-wrap"></div>\n'
        "    </div>\n"
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head"><span>Governance Decision Registry (decisions.yaml &amp; inline assets.yaml)</span></div>\n'
        '      <div id="vpp-deferrals-rules-list" class="vpp-table-wrap"></div>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="diff">\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head">\n'
        "        <span>Scan-over-Scan Diff &amp; Waiver Drift</span>\n"
        f'        <div id="vpp-diff-controls" class="vpp-toolbar{static_hidden_cls}">\n'
        f'          <select id="vpp-diff-base" class="vpp-select{static_hidden_cls}" aria-label="Base run"{static_disabled_attr}></select>\n'
        f'          <select id="vpp-diff-target" class="vpp-select{static_hidden_cls}" aria-label="Target run"{static_disabled_attr}></select>\n'
        f'          <button id="vpp-run-diff-btn" class="vpp-btn vpp-btn-primary{static_hidden_cls}" type="button"{static_disabled_attr}>Run Diff</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div id="vpp-diff-kpis" class="vpp-kpis"></div>\n'
        '      <div id="vpp-diff-tables" class="vpp-list"></div>\n'
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="exports">\n'
        '    <div id="vpp-export-actions" class="vpp-card vpp-hidden">\n'
        '      <div class="vpp-card-head"><span>Client-Side In-Memory Exports (Zero Server Disk Writes)</span></div>\n'
        '      <div class="vpp-toolbar">\n'
        '        <button class="vpp-btn vpp-btn-primary" type="button" data-export-fmt="dossier-html">Dossier HTML</button>\n'
        '        <button class="vpp-btn" type="button" data-export-fmt="dossier-md">Dossier Markdown</button>\n'
        '        <button class="vpp-btn" type="button" data-export-fmt="roadmap-html">Roadmap HTML</button>\n'
        '        <button class="vpp-btn" type="button" data-export-fmt="remediation-md">Remediation MD</button>\n'
        '        <button class="vpp-btn" type="button" data-export-fmt="handoff-json">Handoff JSON</button>\n'
        '        <button class="vpp-btn" type="button" data-export-fmt="handoff-pr-brief">Handoff PR Brief MD</button>\n'
        '        <button class="vpp-btn vpp-btn-primary" type="button" data-export-fmt="simulator-html">What-If Simulator HTML</button>\n'
        "      </div>\n"
        '      <div id="vpp-export-msg" class="vpp-sub"></div>\n'
        "    </div>\n"
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head"><span>RunManifest &amp; Cryptographic Provenance</span></div>\n'
        '      <div id="vpp-manifest-proof" class="vpp-list"></div>\n'
        f'      <div id="vpp-manifest-verify-controls" class="vpp-toolbar{static_hidden_cls}">\n'
        f'        <input id="vpp-manifest-path-in" class="vpp-input{static_hidden_cls}" type="text" placeholder="Path to runmanifest.json"{static_disabled_attr}>\n'
        f'        <button id="vpp-verify-manifest-btn" class="vpp-btn{static_hidden_cls}" type="button"{static_disabled_attr}>Verify Manifest</button>\n'
        "      </div>\n"
        "    </div>\n"
        "  </section>\n"
        '  <section class="vpp-panel" data-panel="triage">\n'
        '    <div class="vpp-callout"><span><strong>Assistive Guide Disclaimer — Independent Validation Required:</strong> VulnParse-Pin scores, ML routing, collector scripts, and forensic verdicts (including <code>CLEAN_NO_IOC_DETECTED</code>) are assistive operational guides—not guarantees of non-compromise or compliance. Always validate findings independently and tune playbooks, asset rules, and scoring configs to your organization&#39;s priorities.</span></div>\n'
        '    <div id="vpp-triage-tab-kpis" class="vpp-kpis"></div>\n'
        '    <div class="vpp-card">\n'
        '      <div class="vpp-card-head">\n'
        "        <span>Live Reproducible CLI Command</span>\n"
        '        <div class="vpp-toolbar">\n'
        '          <select id="vpp-trg-cli-mode" class="vpp-select" aria-label="CLI command mode"><option value="plan">vpp triage plan</option><option value="pack">vpp triage pack</option><option value="verify">vpp triage verify</option></select>\n'
        '          <button id="vpp-trg-cli-copy" class="vpp-btn" type="button">Copy CLI</button>\n'
        "        </div>\n"
        "      </div>\n"
        '      <pre id="vpp-trg-cli-out" class="vpp-pre vpp-mono"></pre>\n'
        "    </div>\n"
        '    <div class="vpp-split">\n'
        '      <div class="vpp-list">\n'
        '        <div class="vpp-card">\n'
        '          <div class="vpp-card-head"><span>1. Plan &amp; Collection Kit Builder</span></div>\n'
        '          <div class="vpp-toolbar">\n'
        '            <label class="vpp-row-label"><input id="vpp-trg-strict" type="checkbox" checked><span>Strict 4-Factor 3-Day Gate</span></label>\n'
        '            <label class="vpp-row-label"><input id="vpp-trg-inc14" type="checkbox"><span>Include 14-Day Tier</span></label>\n'
        "          </div>\n"
        '          <div class="vpp-form-grid">\n'
        '            <label class="vpp-field">Handoff ID (optional)<input id="vpp-trg-handoff" class="vpp-input" type="text" list="vpp-trg-handoff-list" placeholder="hof_v1_..."><datalist id="vpp-trg-handoff-list"></datalist></label>\n'
        '            <label class="vpp-field">CVE Filter (comma-sep)<input id="vpp-trg-cves" class="vpp-input" type="text" placeholder="CVE-2024-21626"></label>\n'
        '            <label class="vpp-field">Asset IDs (comma-sep)<input id="vpp-trg-assets" class="vpp-input" type="text" placeholder="ast_..."></label>\n'
        '            <label class="vpp-field">Host Collection Workspace<input id="vpp-trg-ws" class="vpp-input" type="text" placeholder="custom_triage_workspace"></label>\n'
        '            <label class="vpp-field">Kit Output Dir<input id="vpp-trg-outdir" class="vpp-input" type="text" placeholder="triage_kits/latest"></label>\n'
        '            <label class="vpp-field">ML Routing Mode<select id="vpp-trg-ml" class="vpp-select"><option value="active">active</option><option value="shadow">shadow</option><option value="off">off</option></select></label>\n'
        "          </div>\n"
        '          <div class="vpp-toolbar">\n'
        f'            <button id="vpp-trg-preview-btn" class="vpp-btn{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Preview Plan &amp; Playbooks (Read-Only)</button>\n'
        f'            <button id="vpp-trg-create-btn" class="vpp-btn vpp-btn-primary{handoff_save_hidden_cls}" type="button"{handoff_save_disabled_attr}>Compile &amp; Record Triage Kit</button>\n'
        f'            <button id="vpp-trg-mcp-create-btn" class="vpp-btn vpp-btn-primary{mcp_only_hidden_cls}" type="button"{mcp_only_disabled_attr}>Compile Triage Plan (MCP)</button>\n'
        '            <span id="vpp-trg-plan-msg" class="vpp-sub"></span>\n'
        "          </div>\n"
        "        </div>\n"
        f'        <div class="vpp-card{non_loopback_hidden_cls}">\n'
        '          <div class="vpp-card-head"><span>2. Pack &amp; Analyze Collected Artifacts</span></div>\n'
        '          <div class="vpp-form-grid">\n'
        '            <label class="vpp-field">Plan Triage ID or Path<input id="vpp-trg-pack-plan" class="vpp-input" type="text" placeholder="trg_v1_... or triage_plan.json"></label>\n'
        '            <label class="vpp-field">Collected Artifacts Dir<input id="vpp-trg-pack-artifacts" class="vpp-input" type="text" placeholder="collected_artifacts"></label>\n'
        '            <label class="vpp-field">Evidence Output Dir<input id="vpp-trg-pack-out" class="vpp-input" type="text" placeholder="triage_evidence/run1"></label>\n'
        '            <label class="vpp-field">.tar.gz Archive (optional)<input id="vpp-trg-pack-archive" class="vpp-input" type="text" placeholder="triage_evidence/bundle.tar.gz"></label>\n'
        '            <label class="vpp-field">Emit decisions.d/ (CLEAN only)<input id="vpp-trg-pack-frag" class="vpp-input" type="text" placeholder="decisions.d"></label>\n'
        '            <label class="vpp-field">Waiver Owner<input id="vpp-trg-pack-owner" class="vpp-input" type="text" placeholder="secops@local"></label>\n'
        '            <label class="vpp-field">Waiver Expires (YYYY-MM-DD)<input id="vpp-trg-pack-exp" class="vpp-input" type="text" placeholder="2027-01-15"></label>\n'
        "          </div>\n"
        '          <div class="vpp-toolbar">\n'
        '            <label class="vpp-row-label"><input id="vpp-trg-pack-hashonly" type="checkbox"><span>Hash-Only Artifacts</span></label>\n'
        '            <label class="vpp-row-label"><input id="vpp-trg-pack-prepatch" type="checkbox" checked><span>Collected Before Patch</span></label>\n'
        f'            <button id="vpp-trg-pack-btn" class="vpp-btn vpp-btn-primary{handoff_save_hidden_cls}" type="button"{handoff_save_disabled_attr}>Pack &amp; Analyze Evidence</button>\n'
        '            <span id="vpp-trg-pack-msg" class="vpp-sub"></span>\n'
        "          </div>\n"
        "        </div>\n"
        f'        <div class="vpp-card{non_loopback_hidden_cls}">\n'
        '          <div class="vpp-card-head"><span>3. Verify Sealed Evidence Bundle</span></div>\n'
        '          <div class="vpp-form-grid">\n'
        '            <label class="vpp-field">Bundle Dir, Manifest, or .tar.gz<input id="vpp-trg-ver-target" class="vpp-input" type="text" placeholder="triage_evidence/bundle.tar.gz"></label>\n'
        '            <label class="vpp-field">Policy Gate<select id="vpp-trg-ver-failon" class="vpp-select"><option value="tamper">tamper</option><option value="suspicious">suspicious</option><option value="inconclusive">inconclusive</option></select></label>\n'
        "          </div>\n"
        '          <div class="vpp-toolbar">\n'
        '            <label class="vpp-row-label"><input id="vpp-trg-ver-hmac" type="checkbox"><span>Require HMAC (VP_TRIAGE_HMAC_KEY)</span></label>\n'
        f'            <button id="vpp-trg-ver-ro-btn" class="vpp-btn{non_loopback_hidden_cls}" type="button"{non_loopback_disabled_attr}>Verify Bundle (Read-Only)</button>\n'
        f'            <button id="vpp-trg-ver-rw-btn" class="vpp-btn vpp-btn-primary{handoff_save_hidden_cls}" type="button"{handoff_save_disabled_attr}>Verify &amp; Attest in DB</button>\n'
        '            <span id="vpp-trg-ver-msg" class="vpp-sub"></span>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div class="vpp-card">\n'
        '          <div class="vpp-card-head"><span>Recorded Forensic Triage Runs</span></div>\n'
        '          <div id="vpp-trg-runs-box" class="vpp-table-wrap"></div>\n'
        "        </div>\n"
        "      </div>\n"
        '      <div class="vpp-card">\n'
        '        <div class="vpp-card-head">\n'
        "          <span>Markdown, Playbook &amp; Script Inspector</span>\n"
        '          <div class="vpp-toolbar">\n'
        '            <select id="vpp-trg-file-sel" class="vpp-select" aria-label="Triage artifact file"></select>\n'
        '            <button id="vpp-trg-raw-btn" class="vpp-btn" type="button">Raw Source</button>\n'
        '            <button id="vpp-trg-copy-btn" class="vpp-btn" type="button">Copy</button>\n'
        '            <button id="vpp-trg-dl-btn" class="vpp-btn vpp-btn-primary" type="button">Download</button>\n'
        "          </div>\n"
        "        </div>\n"
        '        <div id="vpp-trg-res-banner"></div>\n'
        '        <div id="vpp-trg-viewer"></div>\n'
        "      </div>\n"
            "    </div>\n"
            "  </section>\n"
            "</main>\n"
        ).splitlines()
    )
    return (
        "<!DOCTYPE html>\n"
        '<html lang="en">\n'
        "<head>\n"
        f"{meta_html}\n"
        f"<title>VulnParse-Pin v{safe_ver} Workbench</title>\n"
        f"<style>{css_body}</style>\n"
        "</head>\n"
        "<body>\n"
        f"{body_html}\n"
        f"{snapshot_block}"
        f"<script>{script_body}</script>\n"
        "</body>\n"
        "</html>\n"
    )
