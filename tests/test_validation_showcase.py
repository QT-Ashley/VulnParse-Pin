# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley
"""Four-pillar test suite for the sanitized 6-scanner validation showcase."""

from __future__ import annotations

import importlib.util
import json
import re
import shlex
import shutil
import subprocess
import sys
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Set, Tuple

import pytest

from vulnparse_pin.cli.args import SUBCOMMANDS, build_parser

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / "scripts" / "generate_validation_showcase.py"
SHOWCASE_DIR = REPO_ROOT / "examples" / "validation-reports"


def _load_generator_module() -> Any:
    spec = importlib.util.spec_from_file_location("generate_validation_showcase", SCRIPT_PATH)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["generate_validation_showcase"] = module
    spec.loader.exec_module(module)
    return module


GEN = _load_generator_module()

_FENCED_BLOCK_RE = re.compile(r"```[^\n]*\n([\s\S]*?)```")
_MD_LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>([\s\S]*?)</script>", re.IGNORECASE)


def _reject_non_finite(constant: str) -> Any:
    raise ValueError(f"Non-finite JSON constant rejected: {constant!r}")


def _parser_flag_catalog() -> Dict[str, Set[str]]:
    _, subparsers_map = build_parser()
    catalog: Dict[str, Set[str]] = {}
    for subcommand, subparser in subparsers_map.items():
        opts: Set[str] = set()
        for action in subparser._actions:
            opts.update(action.option_strings)
        catalog[subcommand] = opts
    return catalog


def _extract_vpp_commands(snippet: str) -> List[Tuple[str, List[str]]]:
    extracted: List[Tuple[str, List[str]]] = []
    joined = re.sub(r"\\\r?\n", " ", snippet)
    for raw_line in joined.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        for seg in re.split(r"\s*(?:&&|\|\||;|\|)\s*", line):
            seg = seg.strip()
            if not seg:
                continue
            try:
                toks = shlex.split(seg, comments=True)
            except ValueError:
                continue
            if not toks or toks[0] not in ("vpp", "vulnparse-pin"):
                continue
            if len(toks) < 2:
                continue
            first = toks[1]
            if first in ("--version", "-v", "--help", "-h"):
                continue
            extracted.append((first, toks[2:]))
    return extracted


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Fail-Closed Input/Output Boundary Validation
# ---------------------------------------------------------------------------


def test_pillar1_generate_showcase_to_temp_dir_and_fail_closed_paths(tmp_path: Path) -> None:
    """Running generate_validation_showcase emits all 10 verified files and fails closed on bad paths."""
    missing_corpus = tmp_path / "does-not-exist"
    with pytest.raises(ValueError, match="does not exist"):
        GEN.generate_validation_showcase(corpus_dir=missing_corpus, output_dir=tmp_path / "out1")

    real_corpus = tmp_path / "real_corpus"
    real_corpus.mkdir()
    symlink_corpus = tmp_path / "symlink_corpus"
    symlink_corpus.symlink_to(real_corpus)
    with pytest.raises(ValueError, match="symlink"):
        GEN.generate_validation_showcase(corpus_dir=symlink_corpus, output_dir=tmp_path / "out2")

    real_out = tmp_path / "real_out"
    real_out.mkdir()
    symlink_out = tmp_path / "symlink_out"
    symlink_out.symlink_to(real_out)
    with pytest.raises(ValueError, match="symlink"):
        GEN.generate_validation_showcase(output_dir=symlink_out)

    nested_under_symlink = symlink_out / "nested"
    with pytest.raises(ValueError, match="symlink"):
        GEN.generate_validation_showcase(output_dir=nested_under_symlink)

    file_as_out = tmp_path / "not_a_dir"
    file_as_out.write_text("occupied", encoding="utf-8")
    with pytest.raises(ValueError, match="not a directory"):
        GEN.generate_validation_showcase(output_dir=file_as_out)

    fresh_out = tmp_path / "generated_showcase"
    metrics = GEN.generate_validation_showcase(output_dir=fresh_out)
    for fname in GEN.SHOWCASE_FILENAMES:
        produced = fresh_out / fname
        assert produced.is_file(), f"Missing generated artifact: {fname}"
        assert produced.stat().st_size > 0, f"Empty generated artifact: {fname}"

    assert metrics["wave1_summary"]["total_findings"] == 242
    assert metrics["wave1_summary"]["pre_kev_findings"] == 0
    assert metrics["wave2_summary"]["total_findings"] == 243
    assert metrics["wave2_summary"]["pre_kev_findings"] == 2
    assert metrics["wave1_to_wave2_diff"]["summary"]["new_pre_kev_count"] == 2
    assert metrics["remediation_action_count"] == 14

    # Clean-env regeneration must match committed sanitized_metrics_summary.json identically
    # across all deterministic empirical metrics (runmanifest.manifest_digest hashes per-run timestamps/paths)
    committed = json.loads(
        (SHOWCASE_DIR / "sanitized_metrics_summary.json").read_text(encoding="utf-8"),
        parse_constant=_reject_non_finite,
    )
    regen_cmp = dict(metrics)
    committed_cmp = dict(committed)
    regen_cmp.pop("runmanifest", None)
    committed_cmp.pop("runmanifest", None)
    assert regen_cmp == committed_cmp, "Fresh isolated showcase regeneration diverged from committed metrics JSON"
    assert metrics["runmanifest"]["verify_status"] == "PASS"
    assert str(metrics["runmanifest"]["manifest_digest"]).startswith("sha256:")


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases & Empirical Metrics Integrity
# ---------------------------------------------------------------------------


def test_pillar2_committed_showcase_files_metrics_fences_links_and_js() -> None:
    """All 10 committed files exist, parse strictly, match empirical counts, and have valid fences/links/JS."""
    assert SHOWCASE_DIR.is_dir(), f"Missing showcase directory: {SHOWCASE_DIR}"

    for fname in GEN.SHOWCASE_FILENAMES:
        path = SHOWCASE_DIR / fname
        assert path.is_file(), f"Missing committed showcase file: {path}"
        assert path.stat().st_size > 0, f"Committed showcase file is empty: {path}"

    # Strict UTF-8 JSON parse rejecting NaN/Infinity
    metrics_raw = (SHOWCASE_DIR / "sanitized_metrics_summary.json").read_text(encoding="utf-8")
    metrics = json.loads(metrics_raw, parse_constant=_reject_non_finite)
    assert metrics["schema_version"] == "vpp.validation_showcase.v1"

    w1 = metrics["wave1_summary"]
    w2 = metrics["wave2_summary"]
    assert w2["total_assets"] == 5
    assert w2["matched_assets"] == 3
    assert w2["shadow_assets"] == 2
    assert len(metrics["assets"]) == 5
    assert sum(1 for a in metrics["assets"] if a["inventory_status"] == "matched") == 3
    assert sum(1 for a in metrics["assets"] if a["inventory_status"] == "unmatched_shadow") == 2

    assert w1["total_findings"] == 242
    assert w1["pre_kev_findings"] == 0
    assert w2["total_findings"] == 243
    assert w2["cve_findings"] == 161
    assert w2["exposure_findings"] == 82
    assert w2["kev_findings"] == 4
    assert w2["pre_kev_findings"] == 2
    assert metrics["wave1_to_wave2_diff"]["summary"]["new_pre_kev_count"] == 2
    assert w2["deferred_invalidated"] == 2
    assert w2["by_decision_status"]["deferred_invalidated"] == 2
    assert metrics["remediation_action_count"] == 14
    assert len(metrics["remediation_actions"]) == 14
    assert metrics["wave1_to_wave2_diff"]["exit_code"] == 2
    assert metrics["simulations"]["clear_kev"]["goal_summary"]["goal_met"] is True
    assert metrics["simulations"]["clear_kev"]["selected_action_count"] == 2
    assert metrics["simulations"]["top_3"]["risk_reduction_pct"] > 95.0
    assert metrics["runmanifest"]["verify_status"] == "PASS"
    assert str(metrics["runmanifest"]["manifest_digest"]).startswith("sha256:")

    # Verify fence parity and relative links across every committed Markdown file
    for md_path in sorted(SHOWCASE_DIR.glob("*.md")):
        text = md_path.read_text(encoding="utf-8")
        fence_lines = [
            ln.strip() for ln in text.splitlines() if ln.strip().startswith("```")
        ]
        assert len(fence_lines) % 2 == 0, f"Unbalanced code fences in {md_path.name}"
        assert not re.search(r"^\s*~~~", text, re.MULTILINE), f"Tilde fence found in {md_path.name}"

        stripped = re.sub(r"`[^`]+`", "", _FENCED_BLOCK_RE.sub("", text))
        for match in _MD_LINK_RE.finditer(stripped):
            target = match.group(1).strip()
            if not target or target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_no_frag = urllib.parse.unquote(target.split("#", 1)[0])
            resolved = (md_path.parent / target_no_frag).resolve()
            assert resolved.exists(), f"Broken relative link {target!r} in {md_path.name}"

    # Verify embedded JavaScript in wave2_remediation_simulator.html
    sim_html = (SHOWCASE_DIR / "wave2_remediation_simulator.html").read_text(encoding="utf-8")
    scripts = _SCRIPT_TAG_RE.findall(sim_html)
    assert len(scripts) == 2, f"Expected 2 <script> blocks in simulator HTML, got {len(scripts)}"
    js_body = scripts[1][1]
    assert js_body.strip(), "Empty inline JavaScript in simulator HTML"
    assert "vpp-sim-snapshot" in js_body
    node_bin = shutil.which("node")
    if node_bin is not None:
        proc = subprocess.run(
            [node_bin, "--check"],
            input=js_body,
            text=True,
            capture_output=True,
            check=False,
        )
        assert proc.returncode == 0, f"node --check failed for simulator HTML JS: {proc.stderr}"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Simulator Snapshot, CLI Parser, Digest)
# ---------------------------------------------------------------------------


def test_pillar3_simulator_snapshot_and_fenced_cli_truthfulness() -> None:
    """Simulator HTML embeds exact vpp.simulator.v1 JSON offline, and all fenced vpp commands parse cleanly."""
    sim_html = (SHOWCASE_DIR / "wave2_remediation_simulator.html").read_text(encoding="utf-8")

    # Strict zero external URLs and zero DOM HTML injection sinks
    assert not re.search(r"https?://", sim_html, re.IGNORECASE), (
        "Found http(s):// inside offline wave2_remediation_simulator.html"
    )
    for forbidden_sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"):
        assert forbidden_sink not in sim_html, (
            f"Found disallowed DOM sink {forbidden_sink!r} in simulator HTML"
        )

    snap_match = re.search(
        r"<script\b[^>]*\bid=[\"']vpp-sim-snapshot[\"'][^>]*>([\s\S]*?)</script>",
        sim_html,
        re.IGNORECASE,
    )
    assert snap_match is not None, "Missing vpp-sim-snapshot script tag"
    snapshot = json.loads(snap_match.group(1), parse_constant=_reject_non_finite)
    assert snapshot["schema_version"] == "vpp.simulator.v1"
    assert snapshot["run_id"] == "lab-wave-2"
    assert snapshot["summary"]["cve_findings"] == 161
    assert snapshot["summary"]["exposure_findings"] == 82
    assert len(snapshot["findings"]) == 243
    assert len(snapshot["actions"]) == 14

    # Cross-check sealed RunManifest digest across metrics JSON and exported Markdown artifacts
    metrics = json.loads(
        (SHOWCASE_DIR / "sanitized_metrics_summary.json").read_text(encoding="utf-8"),
        parse_constant=_reject_non_finite,
    )
    digest = metrics["runmanifest"]["manifest_digest"]
    assert digest.startswith("sha256:")
    for md_name in (
        "executive_validation_report.md",
        "wave2_executive_roadmap.md",
        "wave2_decision_dossier.md",
    ):
        md_text = (SHOWCASE_DIR / md_name).read_text(encoding="utf-8")
        assert digest in md_text, f"Sealed RunManifest digest missing from {md_name}"

    # Verify every fenced vpp command across examples/validation-reports/*.md matches build_parser()
    flag_catalog = _parser_flag_catalog()
    unknown_items: List[Tuple[str, str, str]] = []
    for md_path in sorted(SHOWCASE_DIR.glob("*.md")):
        content = md_path.read_text(encoding="utf-8")
        for block in _FENCED_BLOCK_RE.findall(content):
            for subcommand, rest_tokens in _extract_vpp_commands(block):
                if subcommand not in SUBCOMMANDS:
                    unknown_items.append((md_path.name, f"unknown subcommand {subcommand!r}", " ".join(rest_tokens)))
                    continue
                valid_flags = flag_catalog[subcommand]
                for token in rest_tokens:
                    if not token.startswith("--") or token == "--":
                        continue
                    flag_name = token.split("=", 1)[0]
                    if flag_name not in valid_flags:
                        unknown_items.append((md_path.name, f"unknown flag {flag_name!r} on {subcommand!r}", token))

    assert not unknown_items, f"Invalid fenced vpp commands in showcase Markdown: {unknown_items}"


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Sanitization Gates (VAL-02, VAL-04 .. VAL-10)
# ---------------------------------------------------------------------------


_HOSTILE_MARKERS: Tuple[str, ...] = (
    "lab-runner@10.0.0.3",
    "172.28.99.99",
    "192.168.1.5",
    "127.0.0.1",
    "localhost:3000",
    "penguin.termina.linux.test",
    "/home/shade/secret",
    "/targets-ro/edge-api",
    "/tmp/vpp-lab/x",
    "opt.scanner-cache.opengrep-rules.x",
    "UGREEN DXP6800",
    "ssh://10.0.0.3",
    "vpp-lab-capture-openvas-12345",
    "foo@vpp.lab",
    "vpp-lab-demo-insecure-secret-998877",
    "1005568560502-xxx.apps.googleusercontent.com",
    "4f619c4c-478e-49f3-b518-6ad79d470e0b",
    "<SvG/onload=alert(1)>",
    "<textarea>",
    "javascript:alert(1)",
)


def _html_entity_encode_first_char(text: str) -> str:
    return f"&#{ord(text[0])};" + text[1:]


@pytest.mark.parametrize("payload", _HOSTILE_MARKERS)
def test_pillar4_assert_zero_sensitive_markers_rejects_raw_entity_url_and_json_layers(
    payload: str,
) -> None:
    """Hostile markers fail closed across raw, HTML-entity, URL-encoded, and simulator JSON layers."""
    # 1. Raw markdown
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(f"Finding note: {payload}", kind="markdown", source_label="raw.md")

    # 2. HTML-entity-encoded layer
    entity_payload = _html_entity_encode_first_char(payload)
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(
            f"Finding note: {entity_payload}",
            kind="markdown",
            source_label="entity.md",
        )

    # 3. URL-encoded layer
    url_payload = urllib.parse.quote(payload, safe="")
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(
            f"Finding note: {url_payload}",
            kind="markdown",
            source_label="url.md",
        )

    # 4. Embedded simulator JSON script layer
    embed_json = json.dumps({"schema_version": "vpp.simulator.v1", "note": payload})
    sim_doc = (
        "<!doctype html><html><body>"
        f'<script id="vpp-sim-snapshot" type="application/json">{embed_json}</script>'
        "<script>const ok = true;</script>"
        "</body></html>"
    )
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(sim_doc, kind="simulator_html", source_label="sim.html")


def test_pillar4_unbalanced_fences_double_encoding_and_semver_safety() -> None:
    """Reject unbalanced fences, double-encoded HTML, and external sinks while allowing clean SemVer."""
    with pytest.raises(ValueError, match="Unbalanced Markdown code fences"):
        GEN.assert_zero_sensitive_markers(
            "```bash\necho hello\n",
            kind="markdown",
            source_label="broken_fence.md",
        )

    with pytest.raises(ValueError, match="double_encoded_entity"):
        GEN.assert_zero_sensitive_markers(
            "<html><body>&amp;lt;svg&amp;gt;</body></html>",
            kind="html",
            source_label="double_encoded.html",
        )

    with pytest.raises(ValueError, match="unsafe_dom_sink"):
        GEN.assert_zero_sensitive_markers(
            "<html><body>el.innerHTML = 'x';</body></html>",
            kind="html",
            source_label="inner_html.html",
        )

    with pytest.raises(ValueError, match="external_script_src"):
        GEN.assert_zero_sensitive_markers(
            '<html><body><script src="https://cdn.example.invalid/app.js"></script></body></html>',
            kind="html",
            source_label="cdn.html",
        )

    # Clean SemVer versions (10.0.0, 10.2.0) and RFC 5737 TEST-NET-2 must NOT be falsely rejected
    GEN.assert_zero_sensitive_markers(
        "Affected Node.js version 10.0.0 and 10.2.0 on 198.51.100.10 (edge-api.example.invalid).",
        kind="markdown",
        source_label="clean_semver.md",
    )

    # Verify sanitize_showcase_text cleans every hostile marker while preserving SemVer
    dirty = (
        "Host vpp-lab-capture-openvas-123-edge-api-1.vpp-lab-capture-123_vpp-isolated "
        "172.28.10.10 /targets-ro/edge-api/app.py opt.scanner-cache.opengrep-rules.r1 "
        "platform-sec@vpp.lab vpp-lab-demo-insecure-secret-998877 "
        "4f619c4c-478e-49f3-b518-6ad79d470e0b <SvG/onload=alert(1)> <textarea> "
        "javascript:alert(1) ```fence``` version 10.2.0"
    )
    cleaned = GEN.sanitize_showcase_text(dirty, mode="untrusted_prose")
    assert "edge-api.example.invalid" in cleaned
    assert "198.51.100.10" in cleaned
    assert "app/edge-api/app.py" in cleaned
    assert "sast.rules.r1" in cleaned
    assert "platform-sec@secops.example.invalid" in cleaned
    assert "REDACTED_DEMO_SECRET" in cleaned
    assert "version 10.2.0" in cleaned
    GEN.assert_zero_sensitive_markers(cleaned, kind="markdown", source_label="sanitized_sample.md")


def test_pillar4_every_committed_showcase_file_passes_fail_closed_gate() -> None:
    """Run assert_zero_sensitive_markers across all 10 committed showcase artifacts."""
    kind_by_file = {
        "README.md": "markdown",
        "executive_validation_report.md": "markdown",
        "wave2_executive_roadmap.md": "markdown",
        "wave2_executive_roadmap.html": "html",
        "wave2_decision_dossier.md": "markdown",
        "wave2_decision_dossier.html": "html",
        "wave1_to_wave2_diff.md": "markdown",
        "qbr_simulation_clear_kev.md": "markdown",
        "wave2_remediation_simulator.html": "simulator_html",
        "sanitized_metrics_summary.json": "json",
    }
    assert tuple(kind_by_file.keys()) == GEN.SHOWCASE_FILENAMES

    for fname, kind in kind_by_file.items():
        path = SHOWCASE_DIR / fname
        content = path.read_text(encoding="utf-8")
        GEN.assert_zero_sensitive_markers(content, kind=kind, source_label=fname)


def test_pillar4_loop2_xxe_dtd_double_encoded_and_html_exec_summaries(tmp_path: Path) -> None:
    """Loop 2 hardening: reject XML DTD/ENTITY, double-encoded markers, and verify HTML reader summaries."""
    xxe_src = tmp_path / "hostile.xml"
    xxe_src.write_text(
        '<?xml version="1.0"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><r>&xxe;</r>',
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="DTD/ENTITY"):
        GEN._sanitize_xml_file(xxe_src, tmp_path / "out.xml")

    # Double-URL-encoded private IP (172.28.99.99 -> %31%37%32... -> %2531%2537%2532...)
    double_url = urllib.parse.quote(urllib.parse.quote("172.28.99.99", safe=""), safe="")
    with pytest.raises(ValueError, match="private_ipv4_172"):
        GEN.assert_zero_sensitive_markers(
            f"Encoded target: {double_url}",
            kind="markdown",
            source_label="double_url.md",
        )

    # Double-encoded HTML tag inside HTML report
    double_svg = urllib.parse.quote(urllib.parse.quote("<svg/onload=alert(1)>", safe=""), safe="")
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(
            f"<html><body>{double_svg}</body></html>",
            kind="html",
            source_label="double_svg.html",
        )

    # Verify plain-English Executive Reader Summaries exist in both printable HTML reports
    for html_name in ("wave2_executive_roadmap.html", "wave2_decision_dossier.html"):
        html_text = (SHOWCASE_DIR / html_name).read_text(encoding="utf-8")
        assert 'aria-label="Executive Reader Summary"' in html_text, (
            f"Missing plain-English Executive Reader Summary card in {html_name}"
        )

    exec_md = (SHOWCASE_DIR / "executive_validation_report.md").read_text(encoding="utf-8")
    assert "### What Each of the 6 Scanners Contributed" in exec_md
    for scanner_name in ("Trivy", "Grype", "OpenGrep SAST", "Nuclei", "Nmap", "Greenbone / OpenVAS"):
        assert scanner_name in exec_md, f"Missing {scanner_name} in 6-scanner role table"


def test_pillar4_symlink_subdir_anchor_href_and_transactional_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Reject symlinked corpus subdirectories, static HTML <a href>, and roll back partial output writes."""
    # 1. Symlinked subdirectory inside corpus_dir must fail closed in both validation and staging
    corpus_copy = tmp_path / "corpus_with_symlink_dir"
    shutil.copytree(GEN.DEFAULT_CORPUS_DIR, corpus_copy)
    real_intel = tmp_path / "external_intel"
    shutil.move(str(corpus_copy / "intel_wave1"), str(real_intel))
    (corpus_copy / "intel_wave1").symlink_to(real_intel, target_is_directory=True)

    with pytest.raises(ValueError, match="symlinked corpus subdirectory"):
        GEN._validate_corpus_dir(corpus_copy)
    with pytest.raises(ValueError, match="symlinked directory"):
        GEN._stage_sanitized_corpus(corpus_copy, tmp_path / "staged_bad")

    # 2. Static HTML must reject external <a href=...>
    with pytest.raises(ValueError, match="external_anchor_href"):
        GEN.assert_zero_sensitive_markers(
            '<html><body><a href="https://evil.example.invalid">click</a></body></html>',
            kind="html",
            source_label="anchor.html",
        )

    # 3. Mid-batch write error must roll back all previously written files atomically
    out_dir = tmp_path / "atomic_out"
    out_dir.mkdir()
    sentinel_file = out_dir / GEN.SHOWCASE_FILENAMES[0]
    sentinel_file.write_text("ORIGINAL_SENTINEL_V1", encoding="utf-8")

    fake_deliverables = {name: ("markdown", f"NEW_CONTENT_{idx}") for idx, name in enumerate(GEN.SHOWCASE_FILENAMES)}
    orig_write = GEN._atomic_write_text
    calls = {"count": 0}

    def _fail_on_fifth(target: Path, content: str) -> None:
        calls["count"] += 1
        if calls["count"] == 5:
            raise OSError("Simulated disk full at file #5")
        orig_write(target, content)

    monkeypatch.setattr(GEN, "_atomic_write_text", _fail_on_fifth)
    with pytest.raises(OSError, match="Simulated disk full"):
        GEN._write_deliverables_transactional(out_dir, fake_deliverables)

    # Original pre-existing file restored verbatim; newly created files #2..#4 deleted cleanly
    assert sentinel_file.read_text(encoding="utf-8") == "ORIGINAL_SENTINEL_V1"
    for fname in GEN.SHOWCASE_FILENAMES[1:]:
        assert not (out_dir / fname).exists(), f"Partial write leaked after rollback: {fname}"

    # 4. Operational_Validation_Case_Study.md digest parity with committed sanitized_metrics_summary.json
    committed = json.loads(
        (SHOWCASE_DIR / "sanitized_metrics_summary.json").read_text(encoding="utf-8"),
        parse_constant=_reject_non_finite,
    )
    case_study_text = (
        REPO_ROOT / "documentation" / "docs" / "Operational_Validation_Case_Study.md"
    ).read_text(encoding="utf-8")
    assert committed["runmanifest"]["manifest_digest"] in case_study_text


def test_pillar4_trusted_brand_svg_count1_and_fail_closed_mutation_gates() -> None:
    """Trusted brand inline SVG passes exactly once; duplicate, mutated, and encoded <svg> fail closed."""
    from vulnparse_pin.mcp.ui_app import WORKBENCH_BRAND_SVG, render_workbench_html

    # Zero URLs & zero legacy cyan borders in rendered workbench/simulator HTML
    raw_sim_html = render_workbench_html(
        mode="static-simulator",
        embedded_snapshot_json='{"schema_version":"vpp.simulator.v1","run_id":"r1","summary":{},"actions":[],"findings":[],"assets":[]}',
        initial_run_id="r1",
    )
    assert "http://" not in raw_sim_html.lower()
    assert "https://" not in raw_sim_html.lower()
    assert "rgba(88, 196, 246" not in raw_sim_html
    assert WORKBENCH_BRAND_SVG in raw_sim_html
    sim_html = GEN._prepare_offline_simulator_html(raw_sim_html)

    # 1 verbatim trusted brand SVG passes in both static HTML and simulator_html
    clean_report = f"<!DOCTYPE html><html><body><header>{GEN._REPORT_BRAND_SVG}<h1>Report</h1></header></body></html>"
    GEN.assert_zero_sensitive_markers(clean_report, kind="html", source_label="clean_report.html")
    GEN.assert_zero_sensitive_markers(sim_html, kind="simulator_html", source_label="clean_sim.html")

    # (a) A second copy of the trusted brand SVG MUST fail closed (count=1 enforcement)
    dup_report = f"<!DOCTYPE html><html><body>{GEN._REPORT_BRAND_SVG}{GEN._REPORT_BRAND_SVG}</body></html>"
    with pytest.raises(ValueError, match="Disallowed embedded HTML tag"):
        GEN.assert_zero_sensitive_markers(dup_report, kind="html", source_label="dup_report.html")

    dup_sim = sim_html.replace("</body>", f"{WORKBENCH_BRAND_SVG}</body>", 1)
    with pytest.raises(ValueError, match="Disallowed embedded HTML tag"):
        GEN.assert_zero_sensitive_markers(dup_sim, kind="simulator_html", source_label="dup_sim.html")

    # (b) Single-character / event-handler mutation of the brand SVG MUST fail closed (both html and simulator_html)
    mutated_report = clean_report.replace('<svg viewBox=', '<svg onload="alert(1)" viewBox=', 1)
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(mutated_report, kind="html", source_label="mut_report.html")

    mutated_attr_report = clean_report.replace('width="38"', 'width="39"', 1)
    with pytest.raises(ValueError, match="Disallowed embedded HTML tag"):
        GEN.assert_zero_sensitive_markers(mutated_attr_report, kind="html", source_label="mut_attr.html")

    mutated_sim = sim_html.replace('width="34"', 'width="35"', 1)
    with pytest.raises(ValueError, match="Disallowed embedded HTML tag"):
        GEN.assert_zero_sensitive_markers(mutated_sim, kind="simulator_html", source_label="mut_sim.html")

    # (c) Double-URL-encoded <svg/onload=alert(1)> alongside a valid brand SVG MUST fail closed
    double_svg = urllib.parse.quote(urllib.parse.quote("<svg/onload=alert(1)>", safe=""), safe="")
    encoded_report = clean_report.replace("</h1>", f"</h1><p>{double_svg}</p>", 1)
    with pytest.raises(ValueError):
        GEN.assert_zero_sensitive_markers(encoded_report, kind="html", source_label="enc_report.html")

