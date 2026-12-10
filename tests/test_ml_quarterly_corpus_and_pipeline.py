# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar unit & adversarial tests for quarterly ML corpus harvesting, shipped corpora, retraining, and CI pipelines."""

from __future__ import annotations

import ast
from copy import deepcopy
import gzip
import hashlib
import inspect
import io
import json
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import stat
import subprocess
import sys
import textwrap
import tomllib
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple
import urllib.error
import urllib.request

import pytest

from benchmarks.ml import harvest_corpus, train_models
from scripts.check_release_drift import check_gitlab_ci_supply_chain, check_workflow_permissions
from vulnparse_pin.ml import (
    ACI_ML_LABELS,
    ACIModel,
    CORPUS_SCHEMA_VERSION,
    MAX_SHIPPED_CORPUS_BYTES,
    PreKEVModel,
    SHIPPED_CORPUS_FILES,
    SHIPPED_CORPUS_MANIFEST_NAME,
    compute_epss_velocity,
    get_ml_status,
    get_shipped_corpus_manifest,
    get_shipped_corpus_status,
    load_shipped_corpus,
    load_signed_model,
    normalize_corpus_task,
    resolve_corpus_records,
    validate_corpus_record,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
BENCH_ML_DIR = REPO_ROOT / "benchmarks" / "ml"
FULL_CORPUS_DIR = BENCH_ML_DIR / "corpus"
MODELS_DIR = REPO_ROOT / "src" / "vulnparse_pin" / "resources" / "models"
SHIPPED_CORPUS_DIR = MODELS_DIR / "corpus"
SCORECARD_PATH = BENCH_ML_DIR / "scorecard.json"
GH_WORKFLOW_PATH = REPO_ROOT / ".github" / "workflows" / "ml-quarterly-retrain.yml"
GITLAB_CI_PATH = REPO_ROOT / ".gitlab-ci.yml"
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"

_SHA_PIN_RE = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
_INLINE_EXPR_RE = re.compile(r"\$\{\{.*?\}\}", re.DOTALL)
_ALLOWED_ML_FEATURE_PREFIXES = ("num:", "tag:", "neg:", "bg:", "neg_bg:")


def _load_yaml_safe(raw_text: str) -> Any:
    """Parse YAML safely using ruamel.yaml (runtime dep) with PyYAML fallback for stdlib test runs."""
    try:
        from ruamel.yaml import YAML

        return YAML(typ="safe", pure=True).load(raw_text)
    except ImportError:
        import yaml

        return yaml.safe_load(raw_text)


def _get_workflow_triggers(wf: Mapping[str, Any]) -> Any:
    """Handle YAML 1.2 ('on') and YAML 1.1 (True) parsing of GitHub Actions trigger blocks."""
    if "on" in wf:
        return wf["on"]
    if True in wf:
        return wf[True]
    raise AssertionError("Workflow is missing top-level 'on' trigger block.")


def _write_file_0644(path: Path, data: str | bytes) -> Path:
    """Write text or bytes and enforce explicit 0o644 POSIX permissions (resilient to umask 0000)."""
    if isinstance(data, bytes):
        path.write_bytes(data)
    else:
        path.write_text(data, encoding="utf-8")
    if os.name != "nt" and not path.is_symlink():
        os.chmod(path, 0o644)
    return path


def _copy_shipped_corpus(dst_dir: Path) -> Path:
    """Copy the packaged shipped reference corpus into dst_dir with 0o644 file modes."""
    dst_dir.mkdir(parents=True, exist_ok=True)
    for fname in (
        SHIPPED_CORPUS_MANIFEST_NAME,
        SHIPPED_CORPUS_FILES["aci"],
        SHIPPED_CORPUS_FILES["pre_kev"],
    ):
        src = SHIPPED_CORPUS_DIR / fname
        dst = dst_dir / fname
        shutil.copyfile(src, dst)
        if os.name != "nt":
            os.chmod(dst, 0o644)
    return dst_dir


def _make_dns_resolver(
    mapping: Mapping[str, Sequence[str]] | Sequence[str],
) -> Callable[..., List[Tuple[Any, ...]]]:
    """Build a socket.getaddrinfo-compatible resolver returning deterministic IP records."""

    def _resolve(host: str, port: Any, *args: Any, **kwargs: Any) -> List[Tuple[Any, ...]]:
        if isinstance(mapping, Mapping):
            ips = mapping.get(host.lower(), ())
        else:
            ips = mapping
        out: List[Tuple[Any, ...]] = []
        for ip in ips:
            fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
            sockaddr = (ip, int(port or 443), 0, 0) if fam == socket.AF_INET6 else (ip, int(port or 443))
            out.append((fam, socket.SOCK_STREAM, 0, "", sockaddr))
        return out

    return _resolve


class _FakeHTTPResponse:
    """Minimal streaming HTTP response double for urllib opener tests."""

    def __init__(
        self,
        body: bytes = b"",
        *,
        status: int = 200,
        headers: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.code = status
        self.headers = dict(headers or {})
        self.closed = False

    def read(self, size: int = -1) -> bytes:
        return self._buf.read(size)

    def close(self) -> None:
        self.closed = True


class _RecordingOpener:
    """OpenerDirector test double that records every outgoing Request and replays scripted responses."""

    def __init__(self, handler: Callable[[urllib.request.Request], Any]) -> None:
        self._handler = handler
        self.requests: List[urllib.request.Request] = []

    def open(self, req: urllib.request.Request, timeout: float = 30.0) -> Any:
        self.requests.append(req)
        return self._handler(req)


def _assert_no_auth_or_cookie_headers(requests_seen: Sequence[urllib.request.Request]) -> None:
    for req in requests_seen:
        header_names = {str(k).strip().lower() for k, _ in req.header_items()}
        assert "authorization" not in header_names, f"Unexpected Authorization header on {req.full_url}"
        assert "cookie" not in header_names, f"Unexpected Cookie header on {req.full_url}"


def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
    records: List[Dict[str, Any]] = []
    for raw_ln in path.read_text(encoding="utf-8").splitlines():
        stripped = raw_ln.strip()
        if stripped:
            records.append(json.loads(stripped))
    return records


def _dir_regular_bytes(directory: Path) -> int:
    total = 0
    for entry in sorted(directory.iterdir()):
        if entry.name == "__pycache__" or entry.name.endswith((".pyc", ".pyo")):
            continue
        st = os.lstat(entry)
        assert not stat.S_ISLNK(st.st_mode), f"Unexpected symlink in {directory}: {entry}"
        if stat.S_ISREG(st.st_mode):
            total += int(st.st_size)
    return total


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics (ML Status Telemetry, Shipped Corpus Loaders & CLI)
# ---------------------------------------------------------------------------


def test_pillar1_get_ml_status_and_shipped_corpus_loaders(tmp_path: Path) -> None:
    """get_ml_status(), load_shipped_corpus(), and resolve_corpus_records() expose verified corpus telemetry."""
    status = get_ml_status(provider="core", strict=True)
    assert "shipped_corpus" in status
    sc = status["shipped_corpus"]
    assert sc["verified"] is True
    assert sc["schema_version"] == CORPUS_SCHEMA_VERSION == 1
    assert sc["budget_bytes"] == MAX_SHIPPED_CORPUS_BYTES == 250 * 1024
    assert 0 < sc["total_bytes"] <= sc["budget_bytes"]

    expected_manifest_sha = hashlib.sha256(
        (SHIPPED_CORPUS_DIR / SHIPPED_CORPUS_MANIFEST_NAME).read_bytes()
    ).hexdigest()
    assert sc["manifest_sha256"] == expected_manifest_sha
    assert set(sc["tasks"].keys()) == {"aci", "pre_kev"}

    for task_key, fname in SHIPPED_CORPUS_FILES.items():
        tinfo = sc["tasks"][task_key]
        disk_bytes = (SHIPPED_CORPUS_DIR / fname).read_bytes()
        assert tinfo["filename"] == fname
        assert tinfo["record_count"] > 0
        assert tinfo["size_bytes"] == len(disk_bytes)
        assert tinfo["sha256"] == hashlib.sha256(disk_bytes).hexdigest()

    # Loaders & task alias resolution
    aci_records = load_shipped_corpus("aci")
    pk_records = load_shipped_corpus("pre_kev")
    assert len(aci_records) == sc["tasks"]["aci"]["record_count"]
    assert len(pk_records) == sc["tasks"]["pre_kev"]["record_count"]

    assert load_shipped_corpus("aci_v3_core") == aci_records
    assert load_shipped_corpus("aci_capabilities") == aci_records
    assert load_shipped_corpus("pre-kev") == pk_records
    assert load_shipped_corpus("pre_kev_breakout") == pk_records

    # Balanced class coverage across every shipped label
    for lbl in ACI_ML_LABELS:
        pos = sum(1 for r in aci_records if r["labels"].get(lbl))
        neg = len(aci_records) - pos
        assert pos >= 1 and neg >= 1, f"Shipped ACI corpus degenerate for label '{lbl}'"
    pk_pos = sum(1 for r in pk_records if r["labels"].get("pre_kev"))
    assert pk_pos >= 1 and (len(pk_records) - pk_pos) >= 1

    # resolve_corpus_records handles 'shipped' (case-insensitive) and external JSONL paths
    assert resolve_corpus_records("shipped", task="aci") == aci_records
    assert resolve_corpus_records("SHIPPED", task="pre_kev") == pk_records

    ext_path = _write_file_0644(
        tmp_path / "external_sample.jsonl",
        json.dumps(aci_records[0]) + "\n" + json.dumps(aci_records[1]) + "\n",
    )
    ext_loaded = resolve_corpus_records(ext_path, task="aci")
    assert len(ext_loaded) == 2
    assert ext_loaded[0]["title"] == aci_records[0]["title"]


def test_pillar1_cli_ml_status_and_eval_shipped_corpus(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """vpp ml status and vpp ml eval --corpus shipped succeed while omitting --corpus still exits 2."""
    from vulnparse_pin.main import main as cli_main

    monkeypatch.chdir(tmp_path)

    # 1. `vpp ml status --json` includes verified shipped_corpus telemetry
    rc_status_json = cli_main(["ml", "status", "--portable", "--provider", "core", "--json"])
    assert rc_status_json == 0
    status_payload = json.loads(capsys.readouterr().out)
    sc = status_payload["shipped_corpus"]
    assert sc["verified"] is True
    assert sc["schema_version"] == CORPUS_SCHEMA_VERSION
    assert 0 < sc["total_bytes"] <= sc["budget_bytes"] == MAX_SHIPPED_CORPUS_BYTES
    assert set(sc["tasks"].keys()) == {"aci", "pre_kev"}

    # 2. Human-readable `vpp ml status` prints concise verified shipped_corpus summary
    rc_status_txt = cli_main(["ml", "status", "--portable", "--provider", "core"])
    assert rc_status_txt == 0
    txt_out = capsys.readouterr().out
    assert "shipped_corpus: verified=True" in txt_out
    assert f"bytes={sc['total_bytes']}/{sc['budget_bytes']}" in txt_out
    assert "schema=v1" in txt_out
    assert f"* aci: records={sc['tasks']['aci']['record_count']}" in txt_out
    assert f"sha256={sc['tasks']['aci']['sha256'][:16]}..." in txt_out
    assert f"* pre_kev: records={sc['tasks']['pre_kev']['record_count']}" in txt_out

    # 3. `vpp ml eval --model aci --corpus shipped` succeeds cleanly
    rc_eval_aci = cli_main(
        ["ml", "eval", "--portable", "--model", "aci", "--corpus", "shipped", "--provider", "core", "--json"]
    )
    assert rc_eval_aci == 0
    aci_eval_out = json.loads(capsys.readouterr().out)
    assert aci_eval_out["model_id"] == "aci_v3_core"
    assert aci_eval_out["sample_count"] == sc["tasks"]["aci"]["record_count"]
    assert aci_eval_out["macro_roc_auc"] >= 0.90

    # 4. `vpp ml eval --model pre_kev --corpus shipped` succeeds cleanly
    rc_eval_pk = cli_main(
        ["ml", "eval", "--portable", "--model", "pre_kev", "--corpus", "shipped", "--provider", "core", "--json"]
    )
    assert rc_eval_pk == 0
    pk_eval_out = json.loads(capsys.readouterr().out)
    assert pk_eval_out["model_id"] == "pre_kev_v1_core"
    assert pk_eval_out["sample_count"] == sc["tasks"]["pre_kev"]["record_count"]
    assert pk_eval_out["roc_auc"] >= 0.90

    # 5. Omitting `--corpus` still fails closed with exit code 2
    assert cli_main(["ml", "eval", "--portable", "--model", "aci"]) == 2
    eval_err = capsys.readouterr().err
    assert "--corpus" in eval_err
    assert cli_main(["ml", "calibrate", "--portable", "--model", "aci"]) == 2
    assert cli_main(["ml", "train", "--portable", "--task", "aci_capabilities"]) == 2
    capsys.readouterr()


def test_pillar1_shipped_corpus_diagnostic_errors(tmp_path: Path) -> None:
    """Unknown tasks, missing/corrupt manifests, and SHA-256 or count mismatches fail closed with clear diagnostics."""
    # 1. Unknown or empty task name
    with pytest.raises(ValueError, match="Unsupported ML corpus task"):
        normalize_corpus_task("nonexistent_ml_task")
    with pytest.raises(ValueError, match="Invalid ML corpus task"):
        normalize_corpus_task("   ")
    with pytest.raises(ValueError, match="Unsupported ML corpus task"):
        load_shipped_corpus("unknown_task")

    # 2. Missing manifest in empty directory
    empty_dir = tmp_path / "empty_corpus"
    empty_dir.mkdir()
    with pytest.raises(FileNotFoundError, match="does not exist"):
        get_shipped_corpus_manifest(corpus_dir=empty_dir)
    unverified_status = get_shipped_corpus_status(corpus_dir=empty_dir, strict=False)
    assert unverified_status["verified"] is False
    assert "error" in unverified_status and unverified_status["error"]

    # 3. Corrupt JSON, non-object, NaN constant, wrong schema_version, missing files map
    corrupt_dir = _copy_shipped_corpus(tmp_path / "corrupt_manifest")
    manifest_p = corrupt_dir / SHIPPED_CORPUS_MANIFEST_NAME

    _write_file_0644(manifest_p, "{not valid json")
    with pytest.raises(ValueError, match="Invalid shipped ML corpus manifest JSON"):
        get_shipped_corpus_manifest(corpus_dir=corrupt_dir)

    _write_file_0644(manifest_p, "[]")
    with pytest.raises(ValueError, match="must be a JSON object"):
        get_shipped_corpus_manifest(corpus_dir=corrupt_dir)

    _write_file_0644(manifest_p, '{"schema_version": NaN, "files": {}}')
    with pytest.raises(ValueError, match="non-finite|Invalid shipped ML corpus manifest"):
        get_shipped_corpus_manifest(corpus_dir=corrupt_dir)

    _write_file_0644(manifest_p, '{"schema_version": 99, "files": {}}')
    with pytest.raises(ValueError, match="Unsupported shipped ML corpus manifest schema_version"):
        get_shipped_corpus_manifest(corpus_dir=corrupt_dir)

    _write_file_0644(manifest_p, '{"schema_version": 1, "files": {}}')
    with pytest.raises(ValueError, match="non-empty 'files' mapping"):
        get_shipped_corpus_manifest(corpus_dir=corrupt_dir)

    # 4. Missing required file entry in manifest
    missing_entry_dir = _copy_shipped_corpus(tmp_path / "missing_entry")
    m_obj = json.loads((missing_entry_dir / SHIPPED_CORPUS_MANIFEST_NAME).read_text(encoding="utf-8"))
    del m_obj["files"][SHIPPED_CORPUS_FILES["pre_kev"]]
    _write_file_0644(missing_entry_dir / SHIPPED_CORPUS_MANIFEST_NAME, json.dumps(m_obj))
    with pytest.raises(ValueError, match="missing required entry"):
        get_shipped_corpus_manifest(corpus_dir=missing_entry_dir)

    # 5. SHA-256 mismatch when corpus data is tampered
    tampered_dir = _copy_shipped_corpus(tmp_path / "tampered_sha")
    aci_p = tampered_dir / SHIPPED_CORPUS_FILES["aci"]
    _write_file_0644(aci_p, aci_p.read_bytes() + b"\n")
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        get_shipped_corpus_manifest(corpus_dir=tampered_dir)
    with pytest.raises(ValueError, match="SHA-256 mismatch"):
        load_shipped_corpus("aci", corpus_dir=tampered_dir)

    # 6. Size mismatch & record count mismatch with valid SHA-256
    bad_size_dir = _copy_shipped_corpus(tmp_path / "bad_size")
    bs_manifest_p = bad_size_dir / SHIPPED_CORPUS_MANIFEST_NAME
    bs_manifest = json.loads(bs_manifest_p.read_text(encoding="utf-8"))
    bs_manifest["files"][SHIPPED_CORPUS_FILES["aci"]]["size_bytes"] += 1
    _write_file_0644(bs_manifest_p, json.dumps(bs_manifest))
    with pytest.raises(ValueError, match="size mismatch"):
        get_shipped_corpus_manifest(corpus_dir=bad_size_dir)

    bad_count_dir = _copy_shipped_corpus(tmp_path / "bad_count")
    bc_manifest_p = bad_count_dir / SHIPPED_CORPUS_MANIFEST_NAME
    bc_manifest = json.loads(bc_manifest_p.read_text(encoding="utf-8"))
    bc_manifest["files"][SHIPPED_CORPUS_FILES["aci"]]["record_count"] = 99999
    _write_file_0644(bc_manifest_p, json.dumps(bc_manifest))
    with pytest.raises(ValueError, match="record count mismatch"):
        load_shipped_corpus("aci", corpus_dir=bad_count_dir)

    # 7. Symlinked or world-writable corpus file rejected fail-closed on POSIX
    if os.name != "nt":
        sym_dir = _copy_shipped_corpus(tmp_path / "symlink_corpus")
        sym_target = tmp_path / "outside_aci.jsonl"
        shutil.copyfile(sym_dir / SHIPPED_CORPUS_FILES["aci"], sym_target)
        os.chmod(sym_target, 0o644)
        (sym_dir / SHIPPED_CORPUS_FILES["aci"]).unlink()
        (sym_dir / SHIPPED_CORPUS_FILES["aci"]).symlink_to(sym_target)
        with pytest.raises(ValueError, match="symlink"):
            get_shipped_corpus_manifest(corpus_dir=sym_dir)

        ww_dir = _copy_shipped_corpus(tmp_path / "world_writable_corpus")
        os.chmod(ww_dir / SHIPPED_CORPUS_FILES["aci"], 0o666)
        with pytest.raises(ValueError, match="world-writable"):
            get_shipped_corpus_manifest(corpus_dir=ww_dir)


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Determinism, Budgets, 0o644, Snapshots)
# ---------------------------------------------------------------------------


def test_pillar2_offline_harvest_determinism_and_zero_split_leakage(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """harvest_corpus.py --offline run twice into separate temp dirs is byte-identical with zero split leakage."""
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)

    out1, ship1, sum1 = tmp_path / "out1", tmp_path / "ship1", tmp_path / "sum1.json"
    out2, ship2, sum2 = tmp_path / "out2", tmp_path / "ship2", tmp_path / "sum2.json"

    rc1 = harvest_corpus.main(
        [
            "--offline",
            "--output-corpus-dir",
            str(out1),
            "--shipped-corpus-dir",
            str(ship1),
            "--summary-out",
            str(sum1),
        ]
    )
    rc2 = harvest_corpus.main(
        [
            "--offline",
            "--output-corpus-dir",
            str(out2),
            "--shipped-corpus-dir",
            str(ship2),
            "--summary-out",
            str(sum2),
        ]
    )
    assert rc1 == 0 and rc2 == 0

    for fname in (
        "aci_train.jsonl",
        "aci_eval.jsonl",
        "pre_kev_train.jsonl",
        "pre_kev_eval.jsonl",
        "dataset_manifest.json",
    ):
        b1 = (out1 / fname).read_bytes()
        b2 = (out2 / fname).read_bytes()
        assert b1 == b2, f"Offline harvest non-deterministic for {fname}"
        assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest()

    for fname in (
        SHIPPED_CORPUS_FILES["aci"],
        SHIPPED_CORPUS_FILES["pre_kev"],
        SHIPPED_CORPUS_MANIFEST_NAME,
    ):
        b1 = (ship1 / fname).read_bytes()
        b2 = (ship2 / fname).read_bytes()
        assert b1 == b2, f"Offline shipped corpus non-deterministic for {fname}"
        assert hashlib.sha256(b1).hexdigest() == hashlib.sha256(b2).hexdigest()

    s1 = json.loads(sum1.read_text(encoding="utf-8"))
    s2 = json.loads(sum2.read_text(encoding="utf-8"))
    assert s1["dataset_manifest_sha256"] == s2["dataset_manifest_sha256"]
    assert s1["corpus_manifest_sha256"] == s2["corpus_manifest_sha256"]
    assert s1["mode"] == "offline"
    assert s1["generated_at"] == harvest_corpus.OFFLINE_CANONICAL_TIMESTAMP

    # Verify zero deduplication leakage across train and eval splits
    for prefix in ("aci", "pre_kev"):
        train_keys = {
            harvest_corpus._norm_dedup_key(str(r.get("cve_id") or ""), str(r.get("text") or ""))
            for r in _read_jsonl(out1 / f"{prefix}_train.jsonl")
        }
        eval_keys = {
            harvest_corpus._norm_dedup_key(str(r.get("cve_id") or ""), str(r.get("text") or ""))
            for r in _read_jsonl(out1 / f"{prefix}_eval.jsonl")
        }
        assert train_keys.isdisjoint(eval_keys), f"Train/eval deduplication leakage detected for {prefix}"


def test_pillar2_size_budgets_0644_permissions_and_pyproject_package_data(tmp_path: Path) -> None:
    """Hard size budgets, 0o644 non-symlink permissions, and setuptools package-data inclusion hold."""
    # 1. Hard size budgets on committed shipped corpus & core models
    shipped_total = _dir_regular_bytes(SHIPPED_CORPUS_DIR)
    assert 0 < shipped_total <= 250 * 1024, f"Shipped corpus dir exceeds 250 KB: {shipped_total}"

    manifest = get_shipped_corpus_manifest()
    assert manifest["total_bytes"] == shipped_total
    assert manifest["total_bytes"] <= MAX_SHIPPED_CORPUS_BYTES

    aci_model_path = MODELS_DIR / "aci_v3_core.json"
    pk_model_path = MODELS_DIR / "pre_kev_v1_core.json"
    assert 0 < aci_model_path.stat().st_size < 200 * 1024
    assert 0 < pk_model_path.stat().st_size < 200 * 1024

    # 2. All static shipped corpus, full corpus, model, and scorecard assets have exact 0o644 non-symlink perms
    static_assets = (
        SHIPPED_CORPUS_DIR / "corpus_manifest.json",
        SHIPPED_CORPUS_DIR / "aci_reference.jsonl",
        SHIPPED_CORPUS_DIR / "pre_kev_reference.jsonl",
        FULL_CORPUS_DIR / "dataset_manifest.json",
        FULL_CORPUS_DIR / "aci_train.jsonl",
        FULL_CORPUS_DIR / "aci_eval.jsonl",
        FULL_CORPUS_DIR / "pre_kev_train.jsonl",
        FULL_CORPUS_DIR / "pre_kev_eval.jsonl",
        MODELS_DIR / "aci_v3_core.json",
        MODELS_DIR / "aci_v3_core.json.sig.json",
        MODELS_DIR / "pre_kev_v1_core.json",
        MODELS_DIR / "pre_kev_v1_core.json.sig.json",
        SCORECARD_PATH,
    )
    for asset in static_assets:
        assert asset.exists(), f"Missing static ML asset: {asset}"
        st = os.lstat(asset)
        assert not stat.S_ISLNK(st.st_mode), f"Static ML asset must not be a symlink: {asset}"
        assert stat.S_ISREG(st.st_mode), f"Static ML asset must be a regular file: {asset}"
        if os.name != "nt":
            mode = stat.S_IMODE(st.st_mode)
            assert mode == 0o644, f"Static ML asset {asset} has mode {oct(mode)}, expected 0o644"

    # 3. pyproject.toml package-data includes packaged corpus & model assets
    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    pkg_data = pyproject["tool"]["setuptools"]["package-data"]["vulnparse_pin"]
    assert "resources/models/*.json" in pkg_data
    assert "resources/models/corpus/*.json" in pkg_data
    assert "resources/models/corpus/*.jsonl" in pkg_data

    # 4. Oversized corpus bundle rejected fail-closed before promotion & by manifest loader
    over_dir = tmp_path / "oversized_bundle"
    with pytest.raises(ValueError, match="exceeds hard byte budget"):
        harvest_corpus._atomic_write_dir_bundle(
            over_dir,
            {"blob.jsonl": b"x" * (MAX_SHIPPED_CORPUS_BYTES + 1)},
            max_total_bytes=MAX_SHIPPED_CORPUS_BYTES,
        )
    assert not (over_dir / "blob.jsonl").exists()

    bloated_dir = _copy_shipped_corpus(tmp_path / "bloated_shipped")
    _write_file_0644(bloated_dir / "extra_bloat.bin", b"Z" * MAX_SHIPPED_CORPUS_BYTES)
    with pytest.raises(ValueError, match="exceeds hard budget"):
        get_shipped_corpus_manifest(corpus_dir=bloated_dir)


def test_pillar2_offline_snapshot_dir_and_summary_out_zero_network(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--offline-snapshot-dir and --summary-out execute end-to-end in temp dirs with zero network access."""
    snap_dir = tmp_path / "snapshots"
    snap_dir.mkdir()

    # Create synthetic local snapshots covering KEV, NVD (.json.gz + .meta), 2-date EPSS (.csv & .csv.gz), Exploit-DB
    marker_cve = "CVE-2026-99421"
    _write_file_0644(
        snap_dir / "custom_kev.json",
        json.dumps(
            {
                "vulnerabilities": [
                    {
                        "cveID": marker_cve,
                        "vendorProject": "ExampleCorp",
                        "product": "EdgeGateway",
                        "vulnerabilityName": "EdgeGateway Unauthenticated Remote Code Execution",
                        "shortDescription": "Unauthenticated remote code execution via crafted HTTP header.",
                        "dateAdded": "2026-11-28",
                        "cwes": ["CWE-94"],
                        "knownRansomwareCampaignUse": "Known",
                    }
                ]
            }
        ),
    )

    nvd_payload = json.dumps(
        {
            "vulnerabilities": [
                {
                    "cve": {
                        "id": marker_cve,
                        "published": "2026-11-01T00:00:00.000",
                        "descriptions": [
                            {
                                "lang": "en",
                                "value": "ExampleCorp EdgeGateway allows unauthenticated remote code execution.",
                            }
                        ],
                        "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.8}}]},
                        "weaknesses": [{"description": [{"value": "CWE-94"}]}],
                        "references": [{"tags": ["Exploit", "Vendor Advisory"]}],
                    }
                }
            ]
        }
    ).encode("utf-8")
    nvd_gz = gzip.compress(nvd_payload)
    _write_file_0644(snap_dir / "custom_nvd.json.gz", nvd_gz)
    _write_file_0644(
        snap_dir / "custom_nvd.meta",
        f"lastModifiedDate:2026-11-29T00:00:00Z\nsha256:{hashlib.sha256(nvd_gz).hexdigest()}\n",
    )

    _write_file_0644(
        snap_dir / "epss_2026-11-01.csv",
        f"#model_version:v2025.03.14,score_date:2026-11-01\ncve,epss,percentile\n{marker_cve},0.012,0.45\n",
    )
    epss_t1_csv = (
        f"#model_version:v2025.03.14,score_date:2026-11-25\ncve,epss,percentile\n{marker_cve},0.742,0.992\n"
    ).encode("utf-8")
    _write_file_0644(snap_dir / "epss_2026-11-25.csv.gz", gzip.compress(epss_t1_csv))

    _write_file_0644(
        snap_dir / "custom_exploitdb.csv",
        f"id,file,description,date_published,author,type,platform,port,codes\n"
        f"99421,exploits/multiple/remote/99421.py,EdgeGateway RCE PoC,2026-11-20,tester,remote,multiple,443,{marker_cve}\n",
    )

    # Hard-block any network attempt to prove strictly zero network access in --offline mode
    def _forbid_network(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("Network access is strictly forbidden during --offline harvest.")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_network)
    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _forbid_network)
    monkeypatch.setattr(harvest_corpus, "fetch_https_bytes", _forbid_network)
    monkeypatch.setattr(harvest_corpus, "harvest_online_feeds", _forbid_network)

    out_dir = tmp_path / "full_corpus"
    ship_dir = tmp_path / "shipped_corpus"
    summary_path = tmp_path / "harvest_summary.json"

    rc = harvest_corpus.main(
        [
            "--offline",
            "--offline-snapshot-dir",
            str(snap_dir),
            "--output-corpus-dir",
            str(out_dir),
            "--shipped-corpus-dir",
            str(ship_dir),
            "--summary-out",
            str(summary_path),
        ]
    )
    assert rc == 0
    assert summary_path.is_file()
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(summary_path).st_mode) == 0o644

    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    assert summary["mode"] == "offline"
    assert summary["shipped_corpus"]["total_bytes"] <= MAX_SHIPPED_CORPUS_BYTES
    for expected_src in (
        "local_kev:custom_kev.json",
        "local_nvd:custom_nvd.json.gz",
        "local_epss:epss_2026-11-01.csv",
        "local_epss:epss_2026-11-25.csv.gz",
        "local_exploitdb:custom_exploitdb.csv",
    ):
        assert expected_src in summary["sources"]

    # Confirm marker CVE flowed into both ACI and Pre-KEV generated datasets
    aci_cves = {
        r.get("cve_id")
        for fname in ("aci_train.jsonl", "aci_eval.jsonl")
        for r in _read_jsonl(out_dir / fname)
    }
    pk_cves = {
        r.get("cve_id")
        for fname in ("pre_kev_train.jsonl", "pre_kev_eval.jsonl")
        for r in _read_jsonl(out_dir / fname)
    }
    assert marker_cve in aci_cves
    assert marker_cve in pk_cves

    # Generated shipped reference corpus validates cleanly through runtime loader
    assert len(load_shipped_corpus("aci", corpus_dir=ship_dir)) == summary["shipped_corpus"]["aci_reference"]
    assert len(load_shipped_corpus("pre_kev", corpus_dir=ship_dir)) == summary["shipped_corpus"]["pre_kev_reference"]


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Harvest -> Train -> Inference -> CI)
# ---------------------------------------------------------------------------


def test_pillar3_offline_harvest_train_inference_and_scorecard_manifest_parity(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Full offline harvest -> train -> signed load -> inference pipeline and committed manifest/scorecard parity."""
    monkeypatch.delenv("SOURCE_DATE_EPOCH", raising=False)

    tmp_corpus = tmp_path / "corpus"
    tmp_shipped = tmp_path / "shipped"
    tmp_models = tmp_path / "models"
    tmp_scorecard = tmp_path / "scorecard.json"

    harvest_summary = harvest_corpus.harvest_and_build_corpora(
        online=False,
        output_corpus_dir=tmp_corpus,
        shipped_corpus_dir=tmp_shipped,
    )
    scorecard = train_models.train_and_export_all(
        models_dir=tmp_models,
        scorecard_path=tmp_scorecard,
        backend="pure_python",
        corpus_dir=tmp_corpus,
        shipped_corpus_dir=tmp_shipped,
    )

    assert tmp_scorecard.is_file()
    assert scorecard["training_backend"] == "pure_python"
    assert scorecard["corpus_mode"] == "offline"
    assert scorecard["corpus_manifest_sha256"] == harvest_summary["dataset_manifest_sha256"]
    assert scorecard["shipped_corpus_manifest_sha256"] == harvest_summary["corpus_manifest_sha256"]
    assert scorecard["shipped_corpus_bytes"] <= MAX_SHIPPED_CORPUS_BYTES

    # Verify exported model signatures, 0o644 modes, and inference behavior
    aci_path = tmp_models / "aci_v3_core.json"
    pk_path = tmp_models / "pre_kev_v1_core.json"
    if os.name != "nt":
        for p in (
            aci_path,
            Path(f"{aci_path}.sig.json"),
            pk_path,
            Path(f"{pk_path}.sig.json"),
            tmp_scorecard,
        ):
            assert stat.S_IMODE(os.lstat(p).st_mode) == 0o644

    aci_art = load_signed_model(aci_path, provider="core", expected_task="aci_capabilities")
    pk_art = load_signed_model(pk_path, provider="core", expected_task="pre_kev_breakout")
    assert aci_art.sha256 == scorecard["models"]["aci_v3_core"]["sha256"]
    assert pk_art.sha256 == scorecard["models"]["pre_kev_v1_core"]["sha256"]

    aci_model = ACIModel(aci_art)
    rce_pred = aci_model.predict_finding(
        title="Unauthenticated Remote Code Execution",
        description="Remote attacker executes arbitrary code via crafted network request.",
        cwes=("CWE-94",),
        tags=("rce",),
        affected_port=443,
        has_exploit=True,
    )
    assert rce_pred.capabilities["remote_execution"] >= 0.75
    assert rce_pred.capabilities["negated_false_positive"] <= 0.25

    neg_pred = aci_model.predict_finding(
        title="RCE Check (Not Vulnerable)",
        description="Service is patched and not vulnerable to remote code execution; exploit blocked.",
        affected_port=443,
    )
    assert neg_pred.capabilities["negated_false_positive"] >= 0.75
    assert neg_pred.capabilities["remote_execution"] <= 0.25

    pk_model = PreKEVModel(pk_art)
    surge_vel = compute_epss_velocity(
        [("2026-10-01", 0.01, 0.40), ("2026-10-24", 0.26, 0.90)],
        current_score=0.78,
        current_percentile=0.992,
        current_date="2026-10-31",
    )
    surge_pred = pk_model.predict_cve(
        velocity=surge_vel,
        in_kev=False,
        cvss_score=9.8,
        verified_exploit=True,
        cwes=("CWE-94",),
        text="Remote code execution exploit poc surging in threat feeds",
    )
    assert surge_pred.pre_kev_score is not None and surge_pred.pre_kev_score >= 0.75
    assert surge_pred.pre_kev_flag is True

    flat_vel = compute_epss_velocity(
        [("2026-10-01", 0.003, 0.18), ("2026-10-24", 0.003, 0.19)],
        current_score=0.0035,
        current_percentile=0.20,
        current_date="2026-10-31",
    )
    flat_pred = pk_model.predict_cve(
        velocity=flat_vel,
        in_kev=False,
        cvss_score=5.3,
        verified_exploit=False,
        cwes=("CWE-200",),
        text="Low severity information disclosure no active exploitation",
    )
    assert flat_pred.pre_kev_score is not None and flat_pred.pre_kev_score <= 0.25
    assert flat_pred.pre_kev_flag is False

    # Committed scorecard.json MUST match committed dataset_manifest.json, corpus_manifest.json, and models
    committed_sc = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    committed_ds_sha = hashlib.sha256((FULL_CORPUS_DIR / "dataset_manifest.json").read_bytes()).hexdigest()
    committed_ship_sha = hashlib.sha256(
        (SHIPPED_CORPUS_DIR / SHIPPED_CORPUS_MANIFEST_NAME).read_bytes()
    ).hexdigest()
    committed_ship_manifest = json.loads(
        (SHIPPED_CORPUS_DIR / SHIPPED_CORPUS_MANIFEST_NAME).read_text(encoding="utf-8")
    )

    assert committed_sc["corpus_manifest_sha256"] == committed_ds_sha
    assert committed_sc["shipped_corpus_manifest_sha256"] == committed_ship_sha
    assert committed_sc["shipped_corpus_bytes"] == committed_ship_manifest["total_bytes"]
    assert committed_sc["models"]["aci_v3_core"]["sha256"] == load_signed_model("aci_v3_core", provider="core").sha256
    assert (
        committed_sc["models"]["pre_kev_v1_core"]["sha256"]
        == load_signed_model("pre_kev_v1_core", provider="core").sha256
    )


def test_pillar3_github_and_gitlab_ml_quarterly_pipeline_contracts() -> None:
    """Validate structural contracts for both GitHub Actions and GitLab CI quarterly ML refresh pipelines."""
    # --- 1. GitHub Actions (.github/workflows/ml-quarterly-retrain.yml) ---
    gh_raw = GH_WORKFLOW_PATH.read_text(encoding="utf-8")
    gh_wf = _load_yaml_safe(gh_raw)
    assert isinstance(gh_wf, dict)

    triggers = _get_workflow_triggers(gh_wf)
    assert isinstance(triggers, dict)
    assert triggers["schedule"] == [{"cron": "0 7 1 1,4,7,10 *"}]
    assert triggers["workflow_dispatch"] == {}
    assert gh_wf["concurrency"] == {"group": "ml-quarterly-retrain", "cancel-in-progress": False}

    jobs = gh_wf["jobs"]
    assert list(jobs.keys()) == ["harvest-train-and-verify", "open-quarterly-refresh-pr"]

    job1 = jobs["harvest-train-and-verify"]
    job1_runs = "\n".join(str(s.get("run") or "") for s in job1["steps"])
    assert "--require-hashes --only-binary=:all: -r packaging/requirements-ci.txt" in job1_runs
    assert "-m build --no-isolation --wheel" in job1_runs
    assert "--no-index --no-deps --require-hashes -r /tmp/ci-self-wheel.txt" in job1_runs
    assert "benchmarks/ml/harvest_corpus.py --online --summary-out" in job1_runs
    assert "benchmarks/ml/train_models.py" in job1_runs

    # Verify wheel rebuild + force-reinstall happens AFTER train_models.py and BEFORE showcase/drift/pytest
    idx_train = job1_runs.index("benchmarks/ml/train_models.py")
    idx_rebuild = job1_runs.index("-m build --no-isolation --wheel", idx_train)
    idx_reinstall = job1_runs.index("--force-reinstall --require-hashes -r /tmp/ci-self-wheel.txt", idx_rebuild)
    idx_showcase = job1_runs.index("scripts/generate_validation_showcase.py", idx_reinstall)
    idx_drift = job1_runs.index("scripts/check_release_drift.py", idx_reinstall)
    idx_pytest = job1_runs.index("/tmp/ci-venv/bin/pytest -q", idx_reinstall)
    assert idx_train < idx_rebuild < idx_reinstall < idx_showcase < idx_drift < idx_pytest

    upload_steps = [s for s in job1["steps"] if str(s.get("uses") or "").startswith("actions/upload-artifact@")]
    assert len(upload_steps) == 1
    assert upload_steps[0]["with"]["name"] == "ml-quarterly-refresh-bundle"
    assert upload_steps[0]["with"]["if-no-files-found"] == "error"

    job2 = jobs["open-quarterly-refresh-pr"]
    assert job2["needs"] == "harvest-train-and-verify"
    job2_runs = "\n".join(str(s.get("run") or "") for s in job2["steps"])
    assert "scripts/check_release_drift.py" in job2_runs
    assert "os.chmod(tmp_path, 0o644)" in job2_runs
    assert "os.replace(tmp_path, dst)" in job2_runs
    assert "gh pr list" in job2_runs
    assert "gh pr edit" in job2_runs
    assert "gh pr create" in job2_runs
    assert "--body-file" in job2_runs

    # --- 2. GitLab CI (.gitlab-ci.yml `ml:quarterly-harvest-train`) ---
    gl_raw = GITLAB_CI_PATH.read_text(encoding="utf-8")
    gl_cfg = _load_yaml_safe(gl_raw)
    assert isinstance(gl_cfg, dict)
    assert "ml-refresh" in gl_cfg["stages"]
    assert "@sha256:" in str(gl_cfg["variables"]["PYTHON_312_SLIM_IMAGE"])

    gl_job = gl_cfg["ml:quarterly-harvest-train"]
    assert gl_job["stage"] == "ml-refresh"
    assert gl_job["resource_group"] == "ml-quarterly-refresh"
    assert gl_job["needs"] == []
    assert gl_job["image"] == "${PYTHON_312_SLIM_IMAGE}"
    assert gl_job["variables"]["GIT_TERMINAL_PROMPT"] == "0"

    rules = gl_job["rules"]
    assert any(
        '$CI_PIPELINE_SOURCE == "schedule"' in str(r.get("if") or "")
        and '$VPP_QUARTERLY_ML_REFRESH == "true"' in str(r.get("if") or "")
        and r.get("when") == "on_success"
        for r in rules
    )
    assert any(
        '$CI_COMMIT_BRANCH == "main"' in str(r.get("if") or "")
        and r.get("when") == "manual"
        and r.get("allow_failure") is True
        for r in rules
    )

    gl_script = "\n".join(str(line) for line in gl_job["script"])
    assert "--require-hashes --only-binary=:all: -r packaging/requirements-ci.txt" in gl_script
    assert "-m build --no-isolation --wheel" in gl_script
    assert "--no-index --no-deps --require-hashes -r /tmp/ci-self-wheel.txt" in gl_script
    assert "benchmarks/ml/harvest_corpus.py --online --summary-out" in gl_script
    assert "benchmarks/ml/train_models.py" in gl_script

    gl_train = gl_script.index("benchmarks/ml/train_models.py")
    gl_rebuild = gl_script.index("-m build --no-isolation --wheel", gl_train)
    gl_reinstall = gl_script.index("--force-reinstall --require-hashes -r /tmp/ci-self-wheel.txt", gl_rebuild)
    gl_showcase = gl_script.index("scripts/generate_validation_showcase.py", gl_reinstall)
    gl_drift = gl_script.index("scripts/check_release_drift.py", gl_reinstall)
    gl_pytest = gl_script.index("/tmp/ci-venv/bin/pytest -q", gl_reinstall)
    assert gl_train < gl_rebuild < gl_reinstall < gl_showcase < gl_drift < gl_pytest

    # Verify automated GitLab MR API handling (list/update/create with PRIVATE-TOKEN and TLS verification)
    assert "GITLAB_ML_MR_TOKEN" in gl_script
    assert "/merge_requests" in gl_script
    assert '"PRIVATE-TOKEN"' in gl_script
    assert 'method="GET"' in gl_script
    assert 'method="PUT"' in gl_script
    assert 'method="POST"' in gl_script
    assert 'chmod 0600 "${git_cfg}"' in gl_script

    gl_art_paths = set(gl_job["artifacts"]["paths"])
    assert {
        "benchmarks/ml/corpus/",
        "benchmarks/ml/scorecard.json",
        "src/vulnparse_pin/resources/models/",
        "examples/validation-reports/",
        "ml-refresh-out/refresh_summary.json",
    }.issubset(gl_art_paths)


# ---------------------------------------------------------------------------
# Pillar 4: Required Adversarial Gate Tests (PHASE2-01 through PHASE2-05)
# ---------------------------------------------------------------------------


def test_phase2_harvester_enforces_domain_allowlist_and_blocks_private_dns_redirects() -> None:
    """PHASE2-01: Enforce strict HTTPS domain allowlist, private/CGNAT/loopback/IPv6 DNS blocks, and safe redirects."""
    public_resolver = _make_dns_resolver(["93.184.216.34"])

    # 1. Disallowed private, loopback, link-local, IPv6, IPv4-mapped IPv6, CGNAT, and NAT64 DNS resolutions
    disallowed_ips = (
        "127.0.0.1",
        "169.254.169.254",
        "10.0.0.5",
        "::1",
        "::ffff:127.0.0.1",
        "100.64.0.1",
        "192.168.1.50",
        "172.16.0.1",
        "64:ff9b::127.0.0.1",
    )
    for bad_ip in disallowed_ips:
        with pytest.raises(ValueError, match="disallowed IP"):
            harvest_corpus.validate_https_feed_url(
                harvest_corpus.CISA_KEV_URL,
                resolver=_make_dns_resolver([bad_ip]),
            )

    # Multi-A record mixing one public IP and one private IP must still fail closed
    with pytest.raises(ValueError, match="disallowed IP"):
        harvest_corpus.validate_https_feed_url(
            harvest_corpus.CISA_KEV_URL,
            resolver=_make_dns_resolver(["93.184.216.34", "10.0.0.5"]),
        )

    # Literal non-public IP host fails closed even if placed in allowed_hosts
    with pytest.raises(ValueError, match="disallowed non-public address"):
        harvest_corpus.validate_https_feed_url(
            "https://127.0.0.1/feed.json",
            allowed_hosts=("127.0.0.1",),
            resolver=public_resolver,
        )

    # 2. Disallowed domains, non-HTTPS schemes, embedded credentials, and control chars
    bad_urls = (
        "https://evil.example/feed.json",
        "https://www.cisa.gov.evil.example/feed.json",
        "http://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "file:///etc/passwd",
        "https://user@www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://user:pass@www.cisa.gov/feed.json",
        "https://www.cisa.gov/feed.json\r\nX-Injected: 1",
    )
    for bad_url in bad_urls:
        with pytest.raises(ValueError):
            harvest_corpus.validate_https_feed_url(bad_url, resolver=public_resolver)

    # Embedded credentials rejected by fetch_https_bytes before any outbound request
    opener_never = _RecordingOpener(lambda req: _FakeHTTPResponse(b"should-not-run", status=200))
    with pytest.raises(ValueError, match="embed credentials"):
        harvest_corpus.fetch_https_bytes(
            "https://user:pass@www.cisa.gov/feed.json",
            resolver=public_resolver,
            opener=opener_never,
        )
    assert len(opener_never.requests) == 0

    # 3. Redirect hop targeting disallowed domain (absolute or protocol-relative) fails closed BEFORE hop 2
    for evil_location in ("https://evil.example/exfiltrate.json", "//evil.example/exfiltrate.json"):
        opener_evil_redir = _RecordingOpener(
            lambda req, _loc=evil_location: _FakeHTTPResponse(
                status=302,
                headers={"Location": _loc},
            )
        )
        with pytest.raises(ValueError, match="ALLOWED_FEED_HOSTS"):
            harvest_corpus.fetch_https_bytes(
                "https://www.cisa.gov/start",
                resolver=public_resolver,
                opener=opener_evil_redir,
            )
        assert len(opener_evil_redir.requests) == 1
        _assert_no_auth_or_cookie_headers(opener_evil_redir.requests)

    # 4. Redirect hop targeting allowlisted host that resolves to IMDS/private IP fails closed BEFORE hop 2
    split_resolver = _make_dns_resolver(
        {
            "www.cisa.gov": ["93.184.216.34"],
            "nvd.nist.gov": ["169.254.169.254"],
        }
    )

    def _http_error_redirect(req: urllib.request.Request) -> Any:
        raise urllib.error.HTTPError(
            req.full_url,
            302,
            "Found",
            hdrs={"Location": "https://nvd.nist.gov/rebound"},  # type: ignore[arg-type]
            fp=io.BytesIO(b""),
        )

    opener_priv_redir = _RecordingOpener(_http_error_redirect)
    with pytest.raises(ValueError, match="disallowed IP"):
        harvest_corpus.fetch_https_bytes(
            "https://www.cisa.gov/start",
            resolver=split_resolver,
            opener=opener_priv_redir,
        )
    assert len(opener_priv_redir.requests) == 1
    _assert_no_auth_or_cookie_headers(opener_priv_redir.requests)

    # 5. Redirect downgrade to http:// fails closed
    opener_http_downgrade = _RecordingOpener(
        lambda req: _FakeHTTPResponse(
            status=301,
            headers={"Location": "http://www.cisa.gov/insecure"},
        )
    )
    with pytest.raises(ValueError, match="https scheme"):
        harvest_corpus.fetch_https_bytes(
            "https://www.cisa.gov/start",
            resolver=public_resolver,
            opener=opener_http_downgrade,
        )
    assert len(opener_http_downgrade.requests) == 1
    _assert_no_auth_or_cookie_headers(opener_http_downgrade.requests)

    # 6. Redirect missing Location header or exceeding max_redirects fails closed
    opener_no_loc = _RecordingOpener(lambda req: _FakeHTTPResponse(status=302, headers={}))
    with pytest.raises(ValueError, match="missing Location header"):
        harvest_corpus.fetch_https_bytes(
            "https://www.cisa.gov/start",
            resolver=public_resolver,
            opener=opener_no_loc,
        )
    _assert_no_auth_or_cookie_headers(opener_no_loc.requests)

    opener_loop = _RecordingOpener(
        lambda req: _FakeHTTPResponse(
            status=302,
            headers={"Location": "https://www.cisa.gov/loop"},
        )
    )
    with pytest.raises(ValueError, match="maximum redirect hops"):
        harvest_corpus.fetch_https_bytes(
            "https://www.cisa.gov/loop",
            resolver=public_resolver,
            max_redirects=2,
            opener=opener_loop,
        )
    assert len(opener_loop.requests) == 3
    _assert_no_auth_or_cookie_headers(opener_loop.requests)

    # 7. Valid redirect between allowlisted public hosts succeeds with zero Authorization/Cookie headers
    def _valid_redir_handler(req: urllib.request.Request) -> _FakeHTTPResponse:
        if req.full_url == "https://www.cisa.gov/start":
            return _FakeHTTPResponse(status=302, headers={"Location": "https://api.first.org/ok"})
        return _FakeHTTPResponse(b'{"status":"ok"}', status=200, headers={"Content-Length": "15"})

    opener_ok = _RecordingOpener(_valid_redir_handler)
    body = harvest_corpus.fetch_https_bytes(
        "https://www.cisa.gov/start",
        resolver=public_resolver,
        opener=opener_ok,
    )
    assert body == b'{"status":"ok"}'
    assert len(opener_ok.requests) == 2
    _assert_no_auth_or_cookie_headers(opener_ok.requests)
    for req in opener_ok.requests:
        hdrs_ci = {str(k).lower(): str(v) for k, v in req.header_items()}
        assert hdrs_ci.get("accept-encoding") == "identity"


def test_phase2_harvester_enforces_bounded_gunzip_and_mandatory_nvd_meta_sha(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PHASE2-02: Fail closed on empty/missing/malformed/mismatched NVD .meta sha256 and gzip bombs."""
    sample_plain = b'{"vulnerabilities":[]}'
    sample_gz = gzip.compress(sample_plain)
    good_gz_sha = hashlib.sha256(sample_gz).hexdigest()
    good_plain_sha = hashlib.sha256(sample_plain).hexdigest()
    wrong_sha = hashlib.sha256(b"different-bytes").hexdigest()

    # 1. NVD .meta fail-closed SHA-256 checks
    for bad_meta in (
        "",
        "lastModifiedDate:2026-12-01T00:00:00Z\nsha256:\n",
        "lastModifiedDate:2026-12-01T00:00:00Z\nsize:1234\n",
        "sha256:not-valid-hex\n",
        f"sha256:{'a' * 63}\n",
        f"sha256:{'g' * 64}\n",
        f"sha256:{wrong_sha}\n",
        f"sha256:{good_gz_sha}\nsha256:{wrong_sha}\n",
    ):
        with pytest.raises(ValueError):
            harvest_corpus.parse_and_verify_nvd_meta_sha256(
                bad_meta,
                sample_gz,
                decompressed_bytes=sample_plain,
            )

    # Positive controls: matches either compressed .gz digest or decompressed payload digest
    assert (
        harvest_corpus.parse_and_verify_nvd_meta_sha256(f"sha256:{good_gz_sha.upper()}\n", sample_gz)
        == good_gz_sha
    )
    assert (
        harvest_corpus.parse_and_verify_nvd_meta_sha256(
            f"sha256:{good_plain_sha}\n",
            sample_gz,
            decompressed_bytes=sample_plain,
        )
        == good_plain_sha
    )

    # 2. Compressed byte cap enforced both via Content-Length and streaming body reads
    public_resolver = _make_dns_resolver(["93.184.216.34"])
    opener_cl = _RecordingOpener(
        lambda req: _FakeHTTPResponse(b"abc", status=200, headers={"Content-Length": "4096"})
    )
    with pytest.raises(ValueError, match="Content-Length"):
        harvest_corpus.fetch_https_bytes(
            harvest_corpus.NVD_MODIFIED_GZ_URL,
            resolver=public_resolver,
            max_compressed_bytes=1024,
            opener=opener_cl,
        )

    opener_stream = _RecordingOpener(lambda req: _FakeHTTPResponse(b"A" * 2048, status=200))
    with pytest.raises(ValueError, match="compressed byte cap"):
        harvest_corpus.fetch_https_bytes(
            harvest_corpus.NVD_MODIFIED_GZ_URL,
            resolver=public_resolver,
            max_compressed_bytes=1024,
            opener=opener_stream,
        )

    # 3. Gzip bomb rejected on both max_decompressed_bytes and max_expansion_ratio
    bomb_plain = b"\x00" * (2 * 1024 * 1024)
    bomb_gz = gzip.compress(bomb_plain, compresslevel=9)
    assert len(bomb_gz) < 8 * 1024  # >250x compression ratio

    with pytest.raises(ValueError, match="Decompressed payload exceeds byte cap"):
        harvest_corpus.safe_gunzip_bytes(
            bomb_gz,
            max_decompressed_bytes=64 * 1024,
            max_expansion_ratio=10000.0,
        )

    with pytest.raises(ValueError, match="expansion ratio cap"):
        harvest_corpus.safe_gunzip_bytes(
            bomb_gz,
            max_decompressed_bytes=10 * 1024 * 1024,
            max_expansion_ratio=100.0,
        )

    with pytest.raises(ValueError, match="Invalid gzip magic header"):
        harvest_corpus.safe_gunzip_bytes(b"NOT_A_GZIP_STREAM")

    with pytest.raises(ValueError, match="Corrupted or invalid gzip stream"):
        harvest_corpus.safe_gunzip_bytes(b"\x1f\x8b\x08\x00corrupted_payload")

    # 3b. Offline snapshot directory with bad NVD .meta or gzip bomb fails closed BEFORE writing outputs
    bad_snap_meta = tmp_path / "bad_snap_meta"
    bad_snap_meta.mkdir()
    _write_file_0644(bad_snap_meta / "bad_nvd.json.gz", sample_gz)
    _write_file_0644(bad_snap_meta / "bad_nvd.meta", f"sha256:{wrong_sha}\n")
    out_snap_meta = tmp_path / "out_snap_meta"
    ship_snap_meta = tmp_path / "ship_snap_meta"
    with pytest.raises(ValueError, match="sha256 verification failed"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            offline_snapshot_dir=bad_snap_meta,
            output_corpus_dir=out_snap_meta,
            shipped_corpus_dir=ship_snap_meta,
        )
    assert not out_snap_meta.exists()
    assert not ship_snap_meta.exists()

    bad_snap_bomb = tmp_path / "bad_snap_bomb"
    bad_snap_bomb.mkdir()
    _write_file_0644(bad_snap_bomb / "bomb_nvd.json.gz", bomb_gz)
    out_snap_bomb = tmp_path / "out_snap_bomb"
    ship_snap_bomb = tmp_path / "ship_snap_bomb"
    with pytest.raises(ValueError, match="expansion ratio cap"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            offline_snapshot_dir=bad_snap_bomb,
            output_corpus_dir=out_snap_bomb,
            shipped_corpus_dir=ship_snap_bomb,
        )
    assert not out_snap_bomb.exists()
    assert not ship_snap_bomb.exists()

    # 4. End-to-end online harvest fails closed BEFORE writing any corpus files on empty .meta or gzip bomb
    orig_online = harvest_corpus.harvest_online_feeds

    for scenario in ("empty_meta_sha", "gzip_bomb"):
        out_dir = tmp_path / f"out_{scenario}"
        ship_dir = tmp_path / f"ship_{scenario}"

        def _make_hostile_handler(mode: str) -> Callable[[urllib.request.Request], _FakeHTTPResponse]:
            def _handle(req: urllib.request.Request) -> _FakeHTTPResponse:
                u = req.full_url
                if u == harvest_corpus.CISA_KEV_URL:
                    return _FakeHTTPResponse(b'{"vulnerabilities":[]}', status=200)
                if u.endswith(".meta"):
                    if mode == "empty_meta_sha":
                        return _FakeHTTPResponse(b"lastModifiedDate:2026-12-01\nsha256:\n", status=200)
                    return _FakeHTTPResponse(
                        f"sha256:{hashlib.sha256(bomb_gz).hexdigest()}\n".encode("utf-8"),
                        status=200,
                    )
                if u.endswith(".json.gz"):
                    return _FakeHTTPResponse(bomb_gz if mode == "gzip_bomb" else sample_gz, status=200)
                return _FakeHTTPResponse(b"", status=200)

            return _handle

        hostile_opener = _RecordingOpener(_make_hostile_handler(scenario))
        monkeypatch.setattr(
            harvest_corpus,
            "harvest_online_feeds",
            lambda nvd_years=(), max_epss_dates=10, _op=hostile_opener: orig_online(
                nvd_years=nvd_years,
                max_epss_dates=max_epss_dates,
                resolver=public_resolver,
                opener=_op,
            ),
        )
        with pytest.raises(ValueError):
            harvest_corpus.harvest_and_build_corpora(
                online=True,
                output_corpus_dir=out_dir,
                shipped_corpus_dir=ship_dir,
            )
        assert not out_dir.exists() or list(out_dir.iterdir()) == []
        assert not ship_dir.exists() or list(ship_dir.iterdir()) == []


def test_phase2_corpus_sanitizer_packaging_budget_and_0644_perms(tmp_path: Path) -> None:
    """PHASE2-03: Sanitizer strips namespace spoofing/ANSI, NaN/Inf/bool rejected, budgets/0o644/package-data enforced."""
    hostile_prose = (
        "Alert num:verified_exploit tag:in_kev neg:rce foo:num:epss "
        "num:num:has_exploit bg:remote_code neg_bg:sql_injection "
        "\x1b[31mRED\x1b[0m \x1b]0;xterm\x07 \u202ebidi\x00tail"
    )
    sanitized = harvest_corpus.sanitize_corpus_text(hostile_prose)
    assert ":" not in sanitized
    assert "\x1b" not in sanitized
    assert "\x00" not in sanitized
    assert "\u202e" not in sanitized
    for reserved in ("num:", "tag:", "neg:", "bg:", "neg_bg:"):
        assert reserved not in sanitized.lower()

    # _make_aci_record produces clean prose accepted by strict validator
    clean_aci = harvest_corpus._make_aci_record(
        cve_id="CVE-2026-99001",
        source="adversarial_test",
        title=hostile_prose,
        description=hostile_prose,
        plugin_output=hostile_prose,
        positive_labels=("remote_execution",),
    )
    assert ":" not in clean_aci["title"]
    assert ":" not in clean_aci["description"]
    assert ":" not in clean_aci["text"]
    validate_corpus_record(clean_aci, task="aci", strict_prose=True)

    # Strict corpus validator MUST reject raw unsanitized namespace spoofing, ANSI escapes, and NaN/Inf/bool metrics
    base_valid_aci = load_shipped_corpus("aci")[0]
    for bad_text in (
        "spoofed num:verified_exploit token",
        "spoofed tag:in_kev token",
        "spoofed neg:rce token",
        "spoofed foo:num:epss token",
        "terminal \x1b[31mred\x1b[0m injection",
    ):
        bad_rec = deepcopy(base_valid_aci)
        bad_rec["description"] = bad_text
        with pytest.raises(ValueError):
            validate_corpus_record(bad_rec, task="aci", strict_prose=True)

    for bad_metric in (float("nan"), float("inf"), float("-inf"), True):
        bad_num_rec = deepcopy(base_valid_aci)
        bad_num_rec["numeric_features"] = {"remote_port": bad_metric}
        with pytest.raises(ValueError):
            validate_corpus_record(bad_num_rec, task="aci", strict_prose=True)

    # _encode_jsonl enforces allow_nan=False and _make_pre_kev_record rejects NaN/Inf/bool
    with pytest.raises(ValueError):
        harvest_corpus._encode_jsonl([{"metric": float("nan")}])
    for bad_score in (float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            harvest_corpus._make_pre_kev_record(
                cve_id="CVE-2026-99002",
                source="adversarial_test",
                history=[("2026-10-01", 0.1, 0.5)],
                epss_score=bad_score,  # type: ignore[arg-type]
                epss_percentile=0.5,
                epss_date="2026-10-01",
                cvss_score=7.5,
                verified_exploit=False,
                heuristic_exploit=False,
                has_advisory=False,
                cwes=(),
                text="clean text",
                is_breakout=False,
            )

    # Pre-KEV validator also rejects NaN/Inf/bool and out-of-range scores/history entries
    base_valid_pk = load_shipped_corpus("pre_kev")[0]
    for bad_epss in (float("nan"), float("inf"), True, 1.5, -0.1):
        bad_pk_rec = deepcopy(base_valid_pk)
        bad_pk_rec["epss_score"] = bad_epss
        with pytest.raises(ValueError):
            validate_corpus_record(bad_pk_rec, task="pre_kev", strict_prose=True)

    bad_hist_rec = deepcopy(base_valid_pk)
    bad_hist_rec["history"] = [["2026-10-01", float("nan"), 0.5]]
    with pytest.raises(ValueError):
        validate_corpus_record(bad_hist_rec, task="pre_kev", strict_prose=True)

    # External JSONL loader rejects NaN/Infinity constants fail-closed
    nan_jsonl = _write_file_0644(
        tmp_path / "nan_corpus.jsonl",
        '{"title": "x", "numeric_features": {"epss": NaN}}\n',
    )
    with pytest.raises(ValueError, match="non-finite"):
        resolve_corpus_records(nan_jsonl, task="aci")

    # Every committed shipped corpus prose field must be free of colons and ANSI escapes
    for aci_item in load_shipped_corpus("aci"):
        for fkey in ("title", "description", "plugin_output", "text"):
            assert ":" not in str(aci_item.get(fkey) or "")
            assert "\x1b" not in str(aci_item.get(fkey) or "")
    for pk_item in load_shipped_corpus("pre_kev"):
        assert ":" not in str(pk_item.get("text") or "")
        assert "\x1b" not in str(pk_item.get("text") or "")

    # Shipped corpus < 250 KB, core models < 200 KB, ZERO ':' in raw prose weight keys
    assert _dir_regular_bytes(SHIPPED_CORPUS_DIR) < 250 * 1024
    for model_name in ("aci_v3_core.json", "pre_kev_v1_core.json"):
        mpath = MODELS_DIR / model_name
        assert mpath.stat().st_size < 200 * 1024
        payload = json.loads(mpath.read_text(encoding="utf-8"))
        train_models._verify_model_weight_namespaces(payload, model_label=model_name)
        for lbl, spec in payload["models"].items():
            for feat_key in spec.get("weights") or {}:
                if ":" in feat_key:
                    assert feat_key.startswith(_ALLOWED_ML_FEATURE_PREFIXES), (
                        f"Disallowed colon token in {model_name}[{lbl}]: {feat_key!r}"
                    )
                    assert feat_key.count(":") == 1, (
                        f"Nested colon token in {model_name}[{lbl}]: {feat_key!r}"
                    )

    # Verify _verify_model_weight_namespaces itself rejects colon-spoofed raw prose weights
    with pytest.raises(ValueError, match="forbidden colon token"):
        train_models._verify_model_weight_namespaces(
            {"models": {"remote_execution": {"weights": {"foo:num:epss": 1.0}}}},
            model_label="probe",
        )
    with pytest.raises(ValueError, match="forbidden colon token"):
        train_models._verify_model_weight_namespaces(
            {"models": {"remote_execution": {"weights": {"num:num:verified_exploit": 1.0}}}},
            model_label="probe",
        )

    # Verify backend="pure_python" default across function signature, CLI args, and committed scorecard
    sig = inspect.signature(train_models.train_and_export_all)
    assert sig.parameters["backend"].default == "pure_python"
    assert train_models._parse_cli_args([]).backend == "pure_python"
    committed_sc = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    assert committed_sc["training_backend"] == "pure_python"

    # Mode 0o644 on shipped corpus & core models + pyproject.toml package-data inclusion
    if os.name != "nt":
        for p in (
            SHIPPED_CORPUS_DIR / "corpus_manifest.json",
            SHIPPED_CORPUS_DIR / "aci_reference.jsonl",
            SHIPPED_CORPUS_DIR / "pre_kev_reference.jsonl",
            MODELS_DIR / "aci_v3_core.json",
            MODELS_DIR / "aci_v3_core.json.sig.json",
            MODELS_DIR / "pre_kev_v1_core.json",
            MODELS_DIR / "pre_kev_v1_core.json.sig.json",
        ):
            st = os.lstat(p)
            assert not stat.S_ISLNK(st.st_mode)
            assert stat.S_IMODE(st.st_mode) == 0o644

    pyproject = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))
    pkg_data = pyproject["tool"]["setuptools"]["package-data"]["vulnparse_pin"]
    assert "resources/models/corpus/*.json" in pkg_data
    assert "resources/models/corpus/*.jsonl" in pkg_data


def test_phase2_scorecard_gate_blocks_degraded_or_single_class_retrained_models(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PHASE2-04: Scorecard quality gates fail closed on degraded/single-class/oversized/0o600 artifacts with zero partial writes."""
    baseline = json.loads(SCORECARD_PATH.read_text(encoding="utf-8"))
    # Positive control: committed scorecard + shipped corpus pass cleanly
    train_models.enforce_scorecard_quality_gates(baseline, shipped_corpus_dir=SHIPPED_CORPUS_DIR)

    # 1. Degraded Pre-KEV roc_auc=0.5
    bad_pk_roc = deepcopy(baseline)
    bad_pk_roc["models"]["pre_kev_v1_core"]["roc_auc"] = 0.5
    with pytest.raises(ValueError, match="pre_kev_v1_core"):
        train_models.enforce_scorecard_quality_gates(bad_pk_roc)

    # 2. Degraded ACI macro_roc_auc=0.70
    bad_aci_roc = deepcopy(baseline)
    bad_aci_roc["models"]["aci_v3_core"]["macro_roc_auc"] = 0.70
    with pytest.raises(ValueError, match="macro_roc_auc"):
        train_models.enforce_scorecard_quality_gates(bad_aci_roc)

    # 3. High ECE & high Brier score (both ACI and Pre-KEV)
    bad_ece = deepcopy(baseline)
    bad_ece["models"]["aci_v3_core"]["macro_ece"] = 0.28
    with pytest.raises(ValueError, match="macro_ece"):
        train_models.enforce_scorecard_quality_gates(bad_ece)

    bad_pk_ece = deepcopy(baseline)
    bad_pk_ece["models"]["pre_kev_v1_core"]["ece"] = 0.25
    with pytest.raises(ValueError, match="ece"):
        train_models.enforce_scorecard_quality_gates(bad_pk_ece)

    bad_aci_brier = deepcopy(baseline)
    bad_aci_brier["models"]["aci_v3_core"]["macro_brier_score"] = 0.29
    with pytest.raises(ValueError, match="macro_brier_score"):
        train_models.enforce_scorecard_quality_gates(bad_aci_brier)

    bad_brier = deepcopy(baseline)
    bad_brier["models"]["pre_kev_v1_core"]["brier_score"] = 0.31
    with pytest.raises(ValueError, match="brier_score"):
        train_models.enforce_scorecard_quality_gates(bad_brier)

    # 4. Single-class collapse (positive_count=0 / negative_count=0) and per-label roc_auc=0.5
    bad_aci_cls = deepcopy(baseline)
    bad_aci_cls["models"]["aci_v3_core"]["per_label"]["ssrf"]["positive_count"] = 0
    with pytest.raises(ValueError, match="positive_count"):
        train_models.enforce_scorecard_quality_gates(bad_aci_cls)

    bad_aci_lbl_roc = deepcopy(baseline)
    bad_aci_lbl_roc["models"]["aci_v3_core"]["per_label"]["ssrf"]["roc_auc"] = 0.5
    with pytest.raises(ValueError, match="degenerate roc_auc"):
        train_models.enforce_scorecard_quality_gates(bad_aci_lbl_roc)

    bad_pk_cls = deepcopy(baseline)
    bad_pk_cls["models"]["pre_kev_v1_core"]["positive_count"] = 0
    with pytest.raises(ValueError, match="positive_count"):
        train_models.enforce_scorecard_quality_gates(bad_pk_cls)

    bad_pk_neg = deepcopy(baseline)
    bad_pk_neg["models"]["pre_kev_v1_core"]["negative_count"] = 0
    with pytest.raises(ValueError, match="negative_count"):
        train_models.enforce_scorecard_quality_gates(bad_pk_neg)

    # 5. Oversized model bytes (>= 200 KB) on either ACI or Pre-KEV
    bad_size = deepcopy(baseline)
    bad_size["models"]["aci_v3_core"]["size_bytes"] = 200 * 1024
    with pytest.raises(ValueError, match="size_bytes"):
        train_models.enforce_scorecard_quality_gates(bad_size)

    bad_pk_size = deepcopy(baseline)
    bad_pk_size["models"]["pre_kev_v1_core"]["size_bytes"] = 200 * 1024
    with pytest.raises(ValueError, match="size_bytes"):
        train_models.enforce_scorecard_quality_gates(bad_pk_size)

    # 6. Non-finite metric value (NaN)
    bad_nan = deepcopy(baseline)
    bad_nan["models"]["pre_kev_v1_core"]["pr_auc"] = float("nan")
    with pytest.raises(ValueError, match="finite|pre_kev"):
        train_models.enforce_scorecard_quality_gates(bad_nan)

    # 7. Shipped corpus file (or manifest) with 0o600 permissions fails quality gate on POSIX
    ship_600 = _copy_shipped_corpus(tmp_path / "ship_600")
    if os.name != "nt":
        os.chmod(ship_600 / SHIPPED_CORPUS_FILES["aci"], 0o600)
        with pytest.raises(ValueError, match="expected 0o644"):
            train_models.enforce_scorecard_quality_gates(baseline, shipped_corpus_dir=ship_600)

        ship_manifest_600 = _copy_shipped_corpus(tmp_path / "ship_manifest_600")
        os.chmod(ship_manifest_600 / SHIPPED_CORPUS_MANIFEST_NAME, 0o600)
        with pytest.raises(ValueError, match="expected 0o644"):
            train_models.enforce_scorecard_quality_gates(baseline, shipped_corpus_dir=ship_manifest_600)

    # 8. End-to-end promotion block: degraded eval metrics leave ZERO files in target models_dir & no scorecard!
    target_models = tmp_path / "clean_target_models"
    target_scorecard = tmp_path / "clean_target_scorecard.json"
    orig_eval = train_models.evaluate_ml_corpus

    def _degraded_eval(corpus: Any, *, model: str = "aci", **kwargs: Any) -> Dict[str, Any]:
        real_res = orig_eval(corpus, model=model, **kwargs)
        if model == "pre_kev":
            real_res["roc_auc"] = 0.5
            real_res["positive_count"] = 0
        return real_res

    monkeypatch.setattr(train_models, "evaluate_ml_corpus", _degraded_eval)
    with pytest.raises(ValueError, match="ML quality gates failed"):
        train_models.train_and_export_all(
            models_dir=target_models,
            scorecard_path=target_scorecard,
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    assert list(target_models.iterdir()) == [], f"Partial artifacts left behind: {list(target_models.iterdir())}"
    assert not target_scorecard.exists()

    # 9. End-to-end promotion block on 0o600 shipped corpus also leaves ZERO partial files!
    if os.name != "nt":
        monkeypatch.setattr(train_models, "evaluate_ml_corpus", orig_eval)
        target_models_600 = tmp_path / "clean_target_models_600"
        target_scorecard_600 = tmp_path / "clean_target_scorecard_600.json"
        with pytest.raises(ValueError, match="expected 0o644"):
            train_models.train_and_export_all(
                models_dir=target_models_600,
                scorecard_path=target_scorecard_600,
                backend="pure_python",
                corpus_dir=FULL_CORPUS_DIR,
                shipped_corpus_dir=ship_600,
            )
        assert list(target_models_600.iterdir()) == []
        assert not target_scorecard_600.exists()


def test_phase2_workflow_and_pr_script_disallow_shell_interpolation_and_untrusted_triggers() -> None:
    """PHASE2-05: Audit GitHub Actions quarterly ML workflow and GitLab CI for least privilege and zero shell injection."""
    gh_raw = GH_WORKFLOW_PATH.read_text(encoding="utf-8")
    gh_wf = _load_yaml_safe(gh_raw)
    assert isinstance(gh_wf, dict)

    # 1. Top-level permissions closed ({}), trailing newline present, and drift gate permissions check clean
    assert gh_raw.endswith("\n")
    assert gh_wf.get("permissions") == {}
    assert check_workflow_permissions(gh_raw, ".github/workflows/ml-quarterly-retrain.yml") == []

    # 2. Strict trigger allowlist: ONLY schedule + workflow_dispatch: {} (zero inputs, zero untrusted triggers)
    triggers = _get_workflow_triggers(gh_wf)
    assert isinstance(triggers, dict)
    assert set(triggers.keys()) == {"schedule", "workflow_dispatch"}
    assert triggers["workflow_dispatch"] == {}
    for forbidden in ("pull_request_target", "workflow_run", "issue_comment", "discussion", "pull_request"):
        assert forbidden not in triggers

    # 3. Exact 2-job least-privilege split
    jobs = gh_wf["jobs"]
    assert set(jobs.keys()) == {"harvest-train-and-verify", "open-quarterly-refresh-pr"}

    job1 = jobs["harvest-train-and-verify"]
    job2 = jobs["open-quarterly-refresh-pr"]
    assert job1.get("permissions") == {"contents": "read"}
    assert job2.get("permissions") == {"contents": "write", "pull-requests": "write"}

    # Job 1 must have ZERO secrets.* references anywhere (env, with, run, etc.)
    job1_serialized = json.dumps(job1, sort_keys=True, default=str)
    assert "secrets." not in job1_serialized, "Job 1 (untrusted harvest/build) must never reference secrets."

    # 4. Every action SHA-pinned (40-hex), checkout pinned to github.sha + persist-credentials: false,
    #    zero setup-python cache:, and ZERO ${{ ... }} inline expressions inside any run: block!
    checkout_count = 0
    setup_python_count = 0
    for job_name, job_cfg in jobs.items():
        for idx, step in enumerate(job_cfg.get("steps") or []):
            uses_ref = step.get("uses")
            if uses_ref is not None:
                uses_str = str(uses_ref).strip()
                assert _SHA_PIN_RE.match(uses_str), f"Unpinned action in {job_name}[{idx}]: {uses_str!r}"
                with_cfg = step.get("with") or {}
                if uses_str.startswith("actions/checkout@"):
                    checkout_count += 1
                    assert with_cfg.get("ref") == "${{ github.sha }}"
                    assert with_cfg.get("persist-credentials") is False
                if uses_str.startswith("actions/setup-python@"):
                    setup_python_count += 1
                    assert "cache" not in with_cfg, f"Forbidden setup-python cache in {job_name}[{idx}]"

            run_block = step.get("run")
            if run_block is not None:
                matches = _INLINE_EXPR_RE.findall(str(run_block))
                assert matches == [], (
                    f"Forbidden inline GitHub Actions expression(s) in {job_name}[{idx}] run block: {matches}"
                )

    assert checkout_count == 2
    assert setup_python_count == 1

    # 5. Verify PR step passes GH_TOKEN via env: (never in run:), suppresses xtrace, enforces allowlist copy & safe PR body
    job2_apply_runs = "\n".join(str(s.get("run") or "") for s in job2["steps"])
    assert "is_symlink()" in job2_apply_runs
    assert "is_relative_to(bundle_root)" in job2_apply_runs
    assert "is_relative_to(repo_root)" in job2_apply_runs
    assert "Disallowed file extension in bundle" in job2_apply_runs

    pr_steps = [s for s in job2["steps"] if "gh pr create" in str(s.get("run") or "")]
    assert len(pr_steps) == 1
    pr_step = pr_steps[0]
    assert pr_step["env"]["GH_TOKEN"] == "${{ secrets.GITHUB_TOKEN }}"
    pr_run = str(pr_step["run"])
    assert "secrets." not in pr_run
    assert "set +x" in pr_run
    assert 'chmod 0600 "${git_cfg}" "${pr_body_file}"' in pr_run
    assert "GITHUB_SERVER_URL must use https://" in pr_run
    assert "GITHUB_SERVER_URL must not embed credentials (@)" in pr_run
    assert "--body-file" in pr_run
    assert "def clean_cell(" in pr_run
    assert "git add -A" not in pr_run
    assert "git add ." not in pr_run

    # 6. GitLab CI supply-chain gate returns 0 issues and ml:quarterly-harvest-train upholds credential/shell safety
    gl_raw = GITLAB_CI_PATH.read_text(encoding="utf-8")
    assert check_gitlab_ci_supply_chain(gl_raw, ".gitlab-ci.yml") == []

    gl_cfg = _load_yaml_safe(gl_raw)
    gl_ml_script = "\n".join(str(line) for line in gl_cfg["ml:quarterly-harvest-train"]["script"])
    assert "${{" not in gl_ml_script
    assert "set +x" in gl_ml_script
    assert "CI_PROJECT_URL must use https://" in gl_ml_script
    assert "push_url must not embed credentials (@)" in gl_ml_script
    assert "CI_API_V4_URL must use https://" in gl_ml_script
    assert 're.fullmatch(r"[0-9]+", project_id)' in gl_ml_script
    assert "ssl.create_default_context" in gl_ml_script
    assert "def clean_cell(" in gl_ml_script
    assert "git add -A" not in gl_ml_script
    assert "git add ." not in gl_ml_script


# ---------------------------------------------------------------------------
# Phase 4 Hardening Regression Gates (6 Verified Adversarial Fixes)
# ---------------------------------------------------------------------------


def _extract_python_heredoc(shell_script: str, *, marker: str) -> str:
    """Extract and dedent the embedded `<<'PY' ... PY` Python block containing `marker`."""
    for match in re.finditer(r"<<'PY'\r?\n(.*?)\r?\n[ \t]*PY(?:\r?\n|$)", shell_script, re.DOTALL):
        body = textwrap.dedent(match.group(1))
        if marker in body:
            return body
    raise AssertionError(f"Could not locate embedded Python heredoc containing {marker!r}.")


def _extract_function_from_python_source(py_src: str, func_name: str, extra_globals: Mapping[str, Any]) -> Callable[..., Any]:
    """Compile and return a single top-level function definition via AST without executing side effects."""
    tree = ast.parse(py_src)
    fn_nodes = [
        node for node in tree.body if isinstance(node, ast.FunctionDef) and node.name == func_name
    ]
    assert len(fn_nodes) == 1, f"Expected exactly 1 definition of {func_name}, found {len(fn_nodes)}"
    mod = ast.Module(body=fn_nodes, type_ignores=[])
    ast.fix_missing_locations(mod)
    ns: Dict[str, Any] = dict(extra_globals)
    exec(compile(mod, filename=f"<extracted:{func_name}>", mode="exec"), ns)
    fn = ns.get(func_name)
    assert callable(fn)
    return fn


def test_phase4_pinned_ip_dialing_blocks_dns_rebinding_and_private_ips(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pinned-IP dialing resolves DNS once per hop, never calls socket.getaddrinfo, and enforces SNI + IP safety."""

    class _FakeStreamSocket:
        def __init__(self, raw_http_response: bytes) -> None:
            self._resp_bytes = raw_http_response
            self.sent_chunks: List[bytes] = []
            self.closed = False
            self.timeout: Any = None

        def settimeout(self, timeout: Any) -> None:
            self.timeout = timeout

        def sendall(self, data: bytes) -> None:
            self.sent_chunks.append(bytes(data))

        def send(self, data: bytes) -> int:
            self.sent_chunks.append(bytes(data))
            return len(data)

        def makefile(self, mode: str = "rb", buffering: int = -1) -> io.BytesIO:
            return io.BytesIO(self._resp_bytes)

        def close(self) -> None:
            self.closed = True

    class _RecordingSSLContext:
        def __init__(self) -> None:
            self.wrapped_sni: List[str] = []
            # Python 3.11 http.client.HTTPSConnection.__init__ inspects verify_mode and check_hostname.
            self.verify_mode = ssl.CERT_REQUIRED
            self.check_hostname = True

        def wrap_socket(self, sock: Any, *, server_hostname: Optional[str] = None) -> Any:
            self.wrapped_sni.append(str(server_hostname or ""))
            return sock

    # Hard-block socket.getaddrinfo globally to prove zero second DNS resolution during TLS/HTTP connect
    def _forbid_getaddrinfo(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("socket.getaddrinfo must never be called on the DNS-pinned dialing path.")

    monkeypatch.setattr(socket, "getaddrinfo", _forbid_getaddrinfo)

    # 1. Rebinding resolver returns public IP on call 1 and 127.0.0.1 on call 2+
    resolve_calls: List[Tuple[str, Any]] = []

    def _rebinding_resolver(host: str, port: Any, *args: Any, **kwargs: Any) -> List[Tuple[Any, ...]]:
        resolve_calls.append((host, port))
        ip = "93.184.216.34" if len(resolve_calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, int(port or 443)))]

    dialed_targets: List[Tuple[str, int]] = []
    created_socks: List[_FakeStreamSocket] = []
    raw_ok_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 15\r\n"
        b"Connection: close\r\n"
        b"\r\n"
        b'{"pinned":true}'
    )

    def _recording_dialer(pinned_ip: str, port: int, timeout: Any, source_address: Any = None) -> _FakeStreamSocket:
        dialed_targets.append((pinned_ip, port))
        sock = _FakeStreamSocket(raw_ok_resp)
        created_socks.append(sock)
        return sock

    ssl_ctx: Any = _RecordingSSLContext()
    body = harvest_corpus.fetch_https_bytes(
        "https://www.cisa.gov/feed.json",
        resolver=_rebinding_resolver,
        dialer=_recording_dialer,
        ssl_context=ssl_ctx,
    )

    assert body == b'{"pinned":true}'
    assert len(resolve_calls) == 1, f"Expected exactly 1 DNS resolution for 1 hop, got {resolve_calls}"
    assert dialed_targets == [("93.184.216.34", 443)]
    assert ssl_ctx.wrapped_sni == ["www.cisa.gov"]
    assert len(created_socks) == 1
    wire_req = b"".join(created_socks[0].sent_chunks).decode("latin-1").lower()
    assert "host: www.cisa.gov" in wire_req
    assert "accept-encoding: identity" in wire_req
    assert "authorization:" not in wire_req
    assert "cookie:" not in wire_req

    # 2. 2-hop redirect where hop 2 rebinds to 127.0.0.1 fails closed BEFORE dialing hop 2
    redir_resolve_calls: List[str] = []

    def _hop2_rebinding_resolver(host: str, port: Any, *args: Any, **kwargs: Any) -> List[Tuple[Any, ...]]:
        redir_resolve_calls.append(host)
        ip = "93.184.216.34" if len(redir_resolve_calls) == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", (ip, int(port or 443)))]

    redir_dialed: List[Tuple[str, int]] = []
    raw_302_resp = (
        b"HTTP/1.1 302 Found\r\n"
        b"Location: https://api.first.org/next\r\n"
        b"Content-Length: 0\r\n"
        b"Connection: close\r\n"
        b"\r\n"
    )

    def _redir_dialer(pinned_ip: str, port: int, timeout: Any, source_address: Any = None) -> _FakeStreamSocket:
        redir_dialed.append((pinned_ip, port))
        return _FakeStreamSocket(raw_302_resp)

    ssl_ctx_redir: Any = _RecordingSSLContext()
    with pytest.raises(ValueError, match="disallowed IP"):
        harvest_corpus.fetch_https_bytes(
            "https://www.cisa.gov/start",
            resolver=_hop2_rebinding_resolver,
            dialer=_redir_dialer,
            ssl_context=ssl_ctx_redir,
        )
    assert redir_resolve_calls == ["www.cisa.gov", "api.first.org"]
    assert redir_dialed == [("93.184.216.34", 443)]
    assert ssl_ctx_redir.wrapped_sni == ["www.cisa.gov"]

    # 3. _dial_pinned_ip_socket directly rejects loopback, IMDS, IPv4-mapped IPv6, CGNAT, and NAT64
    for bad_ip in ("127.0.0.1", "169.254.169.254", "::ffff:127.0.0.1", "::1", "100.64.0.1", "64:ff9b::127.0.0.1"):
        with pytest.raises(ValueError, match="Refusing to dial disallowed IP"):
            harvest_corpus._dial_pinned_ip_socket(bad_ip, 443, 5.0)

    # 4. Invalid timeout values fail closed upfront with ZERO resolver and ZERO dialer invocations
    timeout_resolve_calls = 0
    timeout_dial_calls = 0

    def _never_resolve(*args: Any, **kwargs: Any) -> List[Tuple[Any, ...]]:
        nonlocal timeout_resolve_calls
        timeout_resolve_calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("93.184.216.34", 443))]

    def _never_dial(*args: Any, **kwargs: Any) -> _FakeStreamSocket:
        nonlocal timeout_dial_calls
        timeout_dial_calls += 1
        return _FakeStreamSocket(raw_ok_resp)

    bad_timeouts: Tuple[Any, ...] = (True, False, 0, -1.0, float("nan"), float("inf"))
    for bad_timeout in bad_timeouts:
        with pytest.raises(ValueError, match="timeout"):
            harvest_corpus.fetch_https_bytes(
                "https://www.cisa.gov/feed.json",
                resolver=_never_resolve,
                dialer=_never_dial,
                ssl_context=ssl_ctx,
                timeout=bad_timeout,
            )
    assert timeout_resolve_calls == 0
    assert timeout_dial_calls == 0


def test_phase4_symlinked_output_dirs_and_destination_files_refused(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Symlinked output/shipped/summary/snapshot/models/scorecard targets fail closed with zero victim writes and cross-dir rollback."""
    if os.name == "nt":
        return

    # 1. Symlinked output_corpus_dir -> zero writes to victim dir
    victim_out = tmp_path / "victim_out"
    victim_out.mkdir()
    sym_out = tmp_path / "sym_out"
    sym_out.symlink_to(victim_out)
    clean_ship = tmp_path / "clean_ship_1"
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=sym_out,
            shipped_corpus_dir=clean_ship,
        )
    assert list(victim_out.iterdir()) == []
    assert not clean_ship.exists()

    # 2. Symlinked shipped_corpus_dir -> zero writes to victim dir AND clean_out not created / populated out_dir untouched
    victim_ship = tmp_path / "victim_ship"
    victim_ship.mkdir()
    sym_ship = tmp_path / "sym_ship"
    sym_ship.symlink_to(victim_ship)
    clean_out = tmp_path / "clean_out_2"
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=clean_out,
            shipped_corpus_dir=sym_ship,
        )
    assert list(victim_ship.iterdir()) == []
    assert not clean_out.exists()

    pop_out_guard = tmp_path / "pop_out_guard"
    pop_out_guard.mkdir()
    out_sentinels = {
        "aci_train.jsonl": b'{"old":"aci_train"}\n',
        "aci_eval.jsonl": b'{"old":"aci_eval"}\n',
        "pre_kev_train.jsonl": b'{"old":"pk_train"}\n',
        "pre_kev_eval.jsonl": b'{"old":"pk_eval"}\n',
        "dataset_manifest.json": b'{"old":"manifest"}\n',
    }
    for fname, raw in out_sentinels.items():
        _write_file_0644(pop_out_guard / fname, raw)
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=pop_out_guard,
            shipped_corpus_dir=sym_ship,
        )
    for fname, expected in out_sentinels.items():
        assert (pop_out_guard / fname).read_bytes() == expected
        assert stat.S_IMODE(os.lstat(pop_out_guard / fname).st_mode) == 0o644

    # 2b. Symlinked summary_out file & parent -> clean_out/clean_ship untouched and populated out_dir untouched
    victim_summary = _write_file_0644(tmp_path / "victim_summary.json", b'{"keep":"summary"}\n')
    sym_summary = tmp_path / "sym_summary.json"
    sym_summary.symlink_to(victim_summary)
    clean_out_sum = tmp_path / "clean_out_sum"
    clean_ship_sum = tmp_path / "clean_ship_sum"
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=clean_out_sum,
            shipped_corpus_dir=clean_ship_sum,
            summary_out=sym_summary,
        )
    assert not clean_out_sum.exists()
    assert not clean_ship_sum.exists()
    assert victim_summary.read_bytes() == b'{"keep":"summary"}\n'

    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=pop_out_guard,
            shipped_corpus_dir=clean_ship_sum,
            summary_out=sym_summary,
        )
    for fname, expected in out_sentinels.items():
        assert (pop_out_guard / fname).read_bytes() == expected
    assert not clean_ship_sum.exists()

    # 2c. Cross-directory rollback when ship_dir or summary_out fails AFTER out_dir commits
    orig_atomic_bundle = harvest_corpus._atomic_write_dir_bundle
    bundle_calls = 0

    def _fail_second_bundle(target_dir: Path, file_map: Mapping[str, bytes], **kwargs: Any) -> Dict[str, Dict[str, Any]]:
        nonlocal bundle_calls
        bundle_calls += 1
        if bundle_calls == 2:
            raise OSError("simulated ship_dir commit failure after out_dir committed")
        return orig_atomic_bundle(target_dir, file_map, **kwargs)

    fresh_xdir_out = tmp_path / "fresh_xdir_out"
    fresh_xdir_ship = tmp_path / "fresh_xdir_ship"
    monkeypatch.setattr(harvest_corpus, "_atomic_write_dir_bundle", _fail_second_bundle)
    with pytest.raises(OSError, match="simulated ship_dir commit failure"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=fresh_xdir_out,
            shipped_corpus_dir=fresh_xdir_ship,
        )
    assert bundle_calls == 2
    assert not fresh_xdir_out.exists()
    assert not fresh_xdir_ship.exists()
    monkeypatch.setattr(harvest_corpus, "_atomic_write_dir_bundle", orig_atomic_bundle)

    # Pre-populated out_dir + ship_dir restored verbatim when summary_out write raises OSError
    xdir_pop_out = tmp_path / "xdir_pop_out"
    xdir_pop_out.mkdir()
    for fname, raw in out_sentinels.items():
        _write_file_0644(xdir_pop_out / fname, raw)
    xdir_pop_ship = tmp_path / "xdir_pop_ship"
    xdir_pop_ship.mkdir()
    ship_sentinels = {
        SHIPPED_CORPUS_FILES["aci"]: b'{"old":"aci_ref"}\n',
        SHIPPED_CORPUS_FILES["pre_kev"]: b'{"old":"pk_ref"}\n',
        SHIPPED_CORPUS_MANIFEST_NAME: b'{"old":"corpus_manifest"}\n',
    }
    for fname, raw in ship_sentinels.items():
        _write_file_0644(xdir_pop_ship / fname, raw)
    xdir_summary = tmp_path / "xdir_summary.json"
    orig_open_write = harvest_corpus.open_for_write_non_pfh

    def _fail_summary_write(*args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated disk full on harvest summary")

    monkeypatch.setattr(harvest_corpus, "open_for_write_non_pfh", _fail_summary_write)
    with pytest.raises(OSError, match="simulated disk full on harvest summary"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            output_corpus_dir=xdir_pop_out,
            shipped_corpus_dir=xdir_pop_ship,
            summary_out=xdir_summary,
        )
    monkeypatch.setattr(harvest_corpus, "open_for_write_non_pfh", orig_open_write)
    for fname, expected in out_sentinels.items():
        assert (xdir_pop_out / fname).read_bytes() == expected
        assert stat.S_IMODE(os.lstat(xdir_pop_out / fname).st_mode) == 0o644
    for fname, expected in ship_sentinels.items():
        assert (xdir_pop_ship / fname).read_bytes() == expected
        assert stat.S_IMODE(os.lstat(xdir_pop_ship / fname).st_mode) == 0o644
    assert not xdir_summary.exists()

    # 2d. --offline-snapshot-dir symlinked dir, symlinked entry, and symlinked NVD companion .meta fail closed
    real_snap_dir = tmp_path / "real_snap_dir"
    real_snap_dir.mkdir()
    sym_snap_dir = tmp_path / "sym_snap_dir"
    sym_snap_dir.symlink_to(real_snap_dir)
    snap_out_1 = tmp_path / "snap_out_1"
    snap_ship_1 = tmp_path / "snap_ship_1"
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            offline_snapshot_dir=sym_snap_dir,
            output_corpus_dir=snap_out_1,
            shipped_corpus_dir=snap_ship_1,
        )
    assert not snap_out_1.exists()
    assert not snap_ship_1.exists()

    outside_kev = _write_file_0644(tmp_path / "outside_kev.json", '{"vulnerabilities":[]}')
    snap_entry_sym = tmp_path / "snap_entry_sym"
    snap_entry_sym.mkdir()
    (snap_entry_sym / "kev_link.json").symlink_to(outside_kev)
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            offline_snapshot_dir=snap_entry_sym,
            output_corpus_dir=snap_out_1,
            shipped_corpus_dir=snap_ship_1,
        )
    assert not snap_out_1.exists()
    assert not snap_ship_1.exists()

    snap_meta_sym = tmp_path / "snap_meta_sym"
    snap_meta_sym.mkdir()
    sample_nvd_gz = gzip.compress(b'{"vulnerabilities":[]}')
    _write_file_0644(snap_meta_sym / "sample_nvd.json.gz", sample_nvd_gz)
    outside_meta = _write_file_0644(
        tmp_path / "outside_nvd.meta",
        f"sha256:{hashlib.sha256(sample_nvd_gz).hexdigest()}\n",
    )
    (snap_meta_sym / "sample_nvd.meta").symlink_to(outside_meta)
    with pytest.raises(ValueError, match="symlink NVD .meta"):
        harvest_corpus.harvest_and_build_corpora(
            online=False,
            offline_snapshot_dir=snap_meta_sym,
            output_corpus_dir=snap_out_1,
            shipped_corpus_dir=snap_ship_1,
        )
    assert not snap_out_1.exists()
    assert not snap_ship_1.exists()

    # 3. Pre-existing symlinked destination file in corpus bundle dir -> victim untouched
    victim_corpus_file = _write_file_0644(tmp_path / "victim_corpus_file.json", b"KEEP_CORPUS_VICTIM")
    bundle_dir = tmp_path / "bundle_with_symlink_dst"
    bundle_dir.mkdir()
    (bundle_dir / "dataset_manifest.json").symlink_to(victim_corpus_file)
    with pytest.raises(ValueError, match="symlink"):
        harvest_corpus._atomic_write_dir_bundle(
            bundle_dir,
            {"a_ok.jsonl": b"{}\n", "dataset_manifest.json": b'{"overwritten":true}\n'},
        )
    assert victim_corpus_file.read_bytes() == b"KEEP_CORPUS_VICTIM"
    assert not (bundle_dir / "a_ok.jsonl").exists()

    # 4. Symlinked models_dir -> immediate ValueError, zero victim writes
    victim_models = tmp_path / "victim_models"
    victim_models.mkdir()
    sym_models = tmp_path / "sym_models"
    sym_models.symlink_to(victim_models)
    sc_1 = tmp_path / "sc_1.json"
    with pytest.raises(ValueError, match="symlink"):
        train_models.train_and_export_all(
            models_dir=sym_models,
            scorecard_path=sc_1,
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    assert list(victim_models.iterdir()) == []
    assert not sc_1.exists()

    # 5. Symlinked scorecard_path.parent -> immediate ValueError, zero victim writes
    victim_sc_dir = tmp_path / "victim_sc_dir"
    victim_sc_dir.mkdir()
    sym_sc_dir = tmp_path / "sym_sc_dir"
    sym_sc_dir.symlink_to(victim_sc_dir)
    models_2 = tmp_path / "models_2"
    with pytest.raises(ValueError, match="symlink"):
        train_models.train_and_export_all(
            models_dir=models_2,
            scorecard_path=sym_sc_dir / "scorecard.json",
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    assert list(victim_sc_dir.iterdir()) == []
    assert not models_2.exists()

    # 6. Pre-existing symlinked scorecard_path target file -> victim untouched
    victim_sc_file = _write_file_0644(tmp_path / "victim_sc_file.json", b"KEEP_SCORECARD_VICTIM")
    sym_sc_file = tmp_path / "sym_scorecard.json"
    sym_sc_file.symlink_to(victim_sc_file)
    models_3 = tmp_path / "models_3"
    with pytest.raises(ValueError, match="symlink"):
        train_models.train_and_export_all(
            models_dir=models_3,
            scorecard_path=sym_sc_file,
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    assert victim_sc_file.read_bytes() == b"KEEP_SCORECARD_VICTIM"
    assert not models_3.exists()

    # 7. Pre-existing symlinked model artifact destination -> refused before promoting any sibling file
    victim_model_file = _write_file_0644(tmp_path / "victim_model.json", b"KEEP_MODEL_VICTIM")
    dst_models_dir = tmp_path / "dst_models_with_symlink"
    dst_models_dir.mkdir()
    (dst_models_dir / "pre_kev_v1_core.json").symlink_to(victim_model_file)
    stage_dir = tmp_path / "stage_models_symlink"
    stage_dir.mkdir()
    s1 = _write_file_0644(stage_dir / "aci_v3_core.json", b'{"new":"aci"}')
    s2 = _write_file_0644(stage_dir / "pre_kev_v1_core.json", b'{"new":"pk"}')
    with pytest.raises(ValueError, match="symlink"):
        train_models._snapshot_and_promote_pairs(
            ((s1, dst_models_dir / "aci_v3_core.json"), (s2, dst_models_dir / "pre_kev_v1_core.json")),
            stage_dir=stage_dir,
            file_mode=0o644,
        )
    assert victim_model_file.read_bytes() == b"KEEP_MODEL_VICTIM"
    assert not (dst_models_dir / "aci_v3_core.json").exists()


def test_phase4_mid_loop_os_replace_and_scorecard_rollback_restoration(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Mid-loop os.replace() and scorecard.json write failures restore pre-existing 0o644 files and unlink new partials."""
    real_replace = os.replace

    # 1. _atomic_write_dir_bundle on fresh directory: fail on 2nd promoted file -> unlink 1st file cleanly
    fresh_bundle_dir = tmp_path / "fresh_bundle"

    def _fail_on_b_jsonl(src: Any, dst: Any) -> None:
        if Path(dst).name == "b.jsonl" and ".rollback-backup" not in str(src):
            raise OSError("simulated mid-loop os.replace failure on b.jsonl")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_on_b_jsonl)
    with pytest.raises(OSError, match="simulated mid-loop"):
        harvest_corpus._atomic_write_dir_bundle(
            fresh_bundle_dir,
            {"a.json": b"NEW_A", "b.jsonl": b"NEW_B", "c.jsonl": b"NEW_C"},
        )
    assert list(fresh_bundle_dir.iterdir()) == []

    # 2. _atomic_write_dir_bundle on populated pre-existing directory: restore overwritten files byte-for-byte + 0o644
    monkeypatch.setattr(os, "replace", real_replace)
    pop_bundle_dir = tmp_path / "pop_bundle"
    pop_bundle_dir.mkdir()
    _write_file_0644(pop_bundle_dir / "a.json", b"OLD_A_SENTINEL")
    _write_file_0644(pop_bundle_dir / "b.jsonl", b"OLD_B_SENTINEL")
    _write_file_0644(pop_bundle_dir / "c.jsonl", b"OLD_C_SENTINEL")

    def _fail_on_c_jsonl(src: Any, dst: Any) -> None:
        if Path(dst).name == "c.jsonl" and ".rollback-backup" not in str(src):
            raise OSError("simulated mid-loop os.replace failure on c.jsonl")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_on_c_jsonl)
    with pytest.raises(OSError, match="simulated mid-loop"):
        harvest_corpus._atomic_write_dir_bundle(
            pop_bundle_dir,
            {
                "a.json": b"NEW_A",
                "b.jsonl": b"NEW_B",
                "c.jsonl": b"NEW_C",
                "d_new.jsonl": b"NEW_D",
            },
        )
    assert (pop_bundle_dir / "a.json").read_bytes() == b"OLD_A_SENTINEL"
    assert (pop_bundle_dir / "b.jsonl").read_bytes() == b"OLD_B_SENTINEL"
    assert (pop_bundle_dir / "c.jsonl").read_bytes() == b"OLD_C_SENTINEL"
    assert not (pop_bundle_dir / "d_new.jsonl").exists()
    if os.name != "nt":
        for fname in ("a.json", "b.jsonl", "c.jsonl"):
            assert stat.S_IMODE(os.lstat(pop_bundle_dir / fname).st_mode) == 0o644

    # 3. train_and_export_all on fresh dir: mid-loop os.replace failure on pre_kev_v1_core.json unlinks promoted ACI files
    monkeypatch.setattr(os, "replace", real_replace)
    fresh_models_dir = tmp_path / "fresh_train_models"
    fresh_scorecard = tmp_path / "fresh_train_scorecard.json"

    def _fail_on_pk_replace(src: Any, dst: Any) -> None:
        dst_p = Path(dst)
        if dst_p == fresh_models_dir / "pre_kev_v1_core.json" and ".rollback-backup" not in str(src):
            raise OSError("simulated mid-loop os.replace failure on pre_kev_v1_core.json")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_on_pk_replace)
    with pytest.raises(OSError, match="simulated mid-loop"):
        train_models.train_and_export_all(
            models_dir=fresh_models_dir,
            scorecard_path=fresh_scorecard,
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    assert list(fresh_models_dir.iterdir()) == []
    assert not fresh_scorecard.exists()

    # 4. train_and_export_all on populated pre-existing dir: scorecard.json write failure rolls back all 4 model files
    monkeypatch.setattr(os, "replace", real_replace)
    pop_models_dir = tmp_path / "pop_train_models"
    pop_models_dir.mkdir()
    orig_model_sentinels = {
        "aci_v3_core.json": b'{"sentinel":"old_aci"}\n',
        "aci_v3_core.json.sig.json": b'{"sentinel":"old_aci_sig"}\n',
        "pre_kev_v1_core.json": b'{"sentinel":"old_pk"}\n',
        "pre_kev_v1_core.json.sig.json": b'{"sentinel":"old_pk_sig"}\n',
    }
    for fname, content in orig_model_sentinels.items():
        _write_file_0644(pop_models_dir / fname, content)
    pop_scorecard = _write_file_0644(tmp_path / "pop_train_scorecard.json", b'{"sentinel":"old_scorecard"}\n')

    def _fail_scorecard_write(*args: Any, **kwargs: Any) -> Any:
        raise OSError("simulated disk full writing scorecard.json")

    monkeypatch.setattr(train_models, "open_for_write_non_pfh", _fail_scorecard_write)
    with pytest.raises(OSError, match="simulated disk full"):
        train_models.train_and_export_all(
            models_dir=pop_models_dir,
            scorecard_path=pop_scorecard,
            backend="pure_python",
            corpus_dir=FULL_CORPUS_DIR,
            shipped_corpus_dir=SHIPPED_CORPUS_DIR,
        )
    for fname, expected in orig_model_sentinels.items():
        fpath = pop_models_dir / fname
        assert fpath.read_bytes() == expected, f"Rollback did not restore {fname}"
        if os.name != "nt":
            assert stat.S_IMODE(os.lstat(fpath).st_mode) == 0o644
    assert sorted(p.name for p in pop_models_dir.iterdir()) == sorted(orig_model_sentinels.keys())
    assert pop_scorecard.read_bytes() == b'{"sentinel":"old_scorecard"}\n'
    if os.name != "nt":
        assert stat.S_IMODE(os.lstat(pop_scorecard).st_mode) == 0o644


def test_phase4_clean_cell_neutralizes_ansi_csi_osc_and_markdown_links() -> None:
    """Both GitHub Actions and GitLab CI clean_cell() strip ANSI CSI/OSC sequences and escape Markdown/HTML metachars."""
    gh_wf = _load_yaml_safe(GH_WORKFLOW_PATH.read_text(encoding="utf-8"))
    gh_pr_run = "\n".join(
        str(s.get("run") or "") for s in gh_wf["jobs"]["open-quarterly-refresh-pr"]["steps"]
    )
    gh_clean_src = _extract_python_heredoc(gh_pr_run, marker="def clean_cell(")
    gh_clean_cell = _extract_function_from_python_source(gh_clean_src, "clean_cell", {"re": re})

    gl_cfg = _load_yaml_safe(GITLAB_CI_PATH.read_text(encoding="utf-8"))
    gl_ml_script = "\n".join(str(line) for line in gl_cfg["ml:quarterly-harvest-train"]["script"])
    gl_clean_src = _extract_python_heredoc(gl_ml_script, marker="def clean_cell(")
    gl_clean_cell = _extract_function_from_python_source(gl_clean_src, "clean_cell", {"re": re})

    hostile_payload = (
        "\x1b[31m[click](https://evil.example) ![img](https://t.co/x)\x1b]0;evil\x07 & <script> | `cmd`"
    )
    gh_out = gh_clean_cell(hostile_payload, limit=200)
    gl_out = gl_clean_cell(hostile_payload, limit=200)
    assert gh_out == gl_out

    for label, rendered in (("github", gh_out), ("gitlab", gl_out)):
        assert "\x1b" not in rendered, f"{label}: ESC leaked"
        assert "\x07" not in rendered, f"{label}: BEL leaked"
        assert "[31m" not in rendered, f"{label}: ANSI CSI residue leaked: {rendered!r}"
        assert "0;evil" not in rendered, f"{label}: ANSI OSC title residue leaked: {rendered!r}"
        assert "&#91;click&#93;" in rendered, f"{label}: Markdown link brackets not entity-escaped: {rendered!r}"
        assert "!&#91;img&#93;" in rendered, f"{label}: Markdown image brackets not entity-escaped: {rendered!r}"
        assert "&amp;" in rendered, f"{label}: '&' not escaped: {rendered!r}"
        assert "&lt;script&gt;" in rendered and "<script>" not in rendered
        assert "&#124;" in rendered and "|" not in rendered, f"{label}: pipe not entity-escaped: {rendered!r}"
        assert "`" not in rendered and "&#96;cmd&#96;" in rendered

    # Backslash-before-pipe, ST-terminated OSC 8, 8-bit C1 CSI/OSC, and Unicode BiDi controls
    assert gh_clean_cell("a\\|b") == "a&#92;&#124;b"
    assert gl_clean_cell("a\\|b") == "a&#92;&#124;b"

    osc_st_payload = "\x1b]8;;https://evil.example\x1b\\safe-label\x1b]8;;\x1b\\"
    assert gh_clean_cell(osc_st_payload) == "safe-label"
    assert gl_clean_cell(osc_st_payload) == "safe-label"

    assert gh_clean_cell("\x9b31mred") == "red"
    assert gl_clean_cell("\x9b31mred") == "red"

    assert gh_clean_cell("\x9d0;osc8\x9c") == ""
    assert gl_clean_cell("\x9d0;osc8\x9c") == ""
    assert gh_clean_cell("\x9d0;osc8\x9csafe") == "safe"
    assert gl_clean_cell("\x9d0;osc8\x9csafe") == "safe"

    assert gh_clean_cell("\u202eevil") == "evil"
    assert gl_clean_cell("\u202eevil") == "evil"


def test_phase4_job2_allowlist_sync_prunes_stale_files_and_refuses_symlinks(tmp_path: Path) -> None:
    """GitHub Actions Job 2 allowlist sync atomically replaces 0o444 files, prunes stale files, preserves __init__.py, and pre-validates before mutating."""
    gh_wf = _load_yaml_safe(GH_WORKFLOW_PATH.read_text(encoding="utf-8"))
    apply_steps = [
        s
        for s in gh_wf["jobs"]["open-quarterly-refresh-pr"]["steps"]
        if "Allowlisted ML refresh bundle applied atomically" in str(s.get("run") or "")
    ]
    assert len(apply_steps) == 1
    raw_sync_py = _extract_python_heredoc(str(apply_steps[0]["run"]), marker="def atomic_copy_0644(")
    assert 'Path("/tmp/ml-refresh-bundle")' in raw_sync_py

    bundle_dir = tmp_path / "bundle"
    repo_dir = tmp_path / "repo"
    patched_sync_py = raw_sync_py.replace('"/tmp/ml-refresh-bundle"', json.dumps(str(bundle_dir)))

    # Populate bundle with 0o600 files across all required allowlisted paths
    bundle_files = {
        "benchmarks/ml/scorecard.json": b'{"schema_version":1}\n',
        "benchmarks/ml/corpus/dataset_manifest.json": b'{"schema_version":1}\n',
        "benchmarks/ml/corpus/aci_train.jsonl": b'{"id":1}\n',
        "src/vulnparse_pin/resources/models/aci_v3_core.json": b'{"model":"aci"}\n',
        "src/vulnparse_pin/resources/models/corpus/corpus_manifest.json": b'{"schema_version":1}\n',
        "src/vulnparse_pin/resources/models/corpus/aci_reference.jsonl": b'{"id":2}\n',
        "examples/validation-reports/executive_validation_report.md": b"# Fresh\n",
        "examples/validation-reports/sanitized_metrics_summary.json": b"{}\n",
        "examples/validation-reports/report.html": b"<html></html>\n",
    }
    for rel, data in bundle_files.items():
        fp = bundle_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_bytes(data)
        if os.name != "nt":
            os.chmod(fp, 0o600)

    # Populate temp repo with stale allowlisted files, a 0o444 read-only target, AND __init__.py to preserve
    stale_files = (
        "benchmarks/ml/corpus/stale_old.jsonl",
        "src/vulnparse_pin/resources/models/stale_model.json",
        "src/vulnparse_pin/resources/models/corpus/stale_ref.jsonl",
        "examples/validation-reports/stale_report.md",
    )
    for rel in stale_files:
        fp = repo_dir / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        _write_file_0644(fp, b"STALE")

    readonly_model = repo_dir / "src/vulnparse_pin/resources/models/aci_v3_core.json"
    readonly_model.parent.mkdir(parents=True, exist_ok=True)
    readonly_model.write_bytes(b'{"model":"readonly_old"}\n')
    if os.name != "nt":
        os.chmod(readonly_model, 0o444)

    keep_init = repo_dir / "src/vulnparse_pin/resources/models/__init__.py"
    keep_init.parent.mkdir(parents=True, exist_ok=True)
    _write_file_0644(keep_init, b"# preserve non-allowlisted python package init\n")

    # 1. Clean run succeeds, atomically replaces 0o444 target to 0o644 with zero .vpp-sync-*.tmp leftovers,
    #    prunes stale allowlisted files, preserves __init__.py, and normalizes 0o600 -> 0o644
    proc_ok = subprocess.run(
        [sys.executable, "-c", patched_sync_py],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, f"Allowlist sync failed: {proc_ok.stderr}"
    for rel in stale_files:
        assert not (repo_dir / rel).exists(), f"Stale allowlisted file was not pruned: {rel}"
    assert keep_init.read_bytes() == b"# preserve non-allowlisted python package init\n"
    assert list(repo_dir.rglob("*.vpp-sync-*.tmp")) == []
    for rel, expected in bundle_files.items():
        dst = repo_dir / rel
        assert dst.read_bytes() == expected
        if os.name != "nt":
            assert stat.S_IMODE(os.lstat(dst).st_mode) == 0o644

    # 2. Phase A pre-validation atomicity: disallowed .py in bundle leaves benchmarks/ml/scorecard.json untouched!
    sc_dst = repo_dir / "benchmarks/ml/scorecard.json"
    _write_file_0644(sc_dst, b'{"sentinel":"untouched_before_bad_py"}\n')
    bad_py = bundle_dir / "src/vulnparse_pin/resources/models/evil_payload.py"
    _write_file_0644(bad_py, b"print('pwned')\n")
    proc_py = subprocess.run(
        [sys.executable, "-c", patched_sync_py],
        cwd=repo_dir,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_py.returncode != 0
    assert "Disallowed file extension" in proc_py.stderr
    assert not (repo_dir / "src/vulnparse_pin/resources/models/evil_payload.py").exists()
    assert sc_dst.read_bytes() == b'{"sentinel":"untouched_before_bad_py"}\n'
    assert list(repo_dir.rglob("*.vpp-sync-*.tmp")) == []
    bad_py.unlink()

    # 3. Phase A pre-validation atomicity: stray bundle or destination symlink leaves scorecard.json untouched!
    if os.name != "nt":
        outside_file = _write_file_0644(tmp_path / "outside.json", b"{}")
        _write_file_0644(sc_dst, b'{"sentinel":"untouched_before_bundle_symlink"}\n')
        bad_bundle_link = bundle_dir / "benchmarks/ml/corpus/evil_link.json"
        bad_bundle_link.symlink_to(outside_file)
        proc_b_sym = subprocess.run(
            [sys.executable, "-c", patched_sync_py],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_b_sym.returncode != 0
        assert "non-regular bundle entry" in proc_b_sym.stderr.lower()
        assert sc_dst.read_bytes() == b'{"sentinel":"untouched_before_bundle_symlink"}\n'
        bad_bundle_link.unlink()

        _write_file_0644(sc_dst, b'{"sentinel":"untouched_before_dst_symlink"}\n')
        bad_dst_link = repo_dir / "examples/validation-reports/stray_link.md"
        bad_dst_link.symlink_to(outside_file)
        proc_d_sym = subprocess.run(
            [sys.executable, "-c", patched_sync_py],
            cwd=repo_dir,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc_d_sym.returncode != 0
        assert "refusing symlink in destination directory" in proc_d_sym.stderr.lower()
        assert sc_dst.read_bytes() == b'{"sentinel":"untouched_before_dst_symlink"}\n'
        assert list(repo_dir.rglob("*.vpp-sync-*.tmp")) == []


def test_phase4_non_default_release_branch_skips_pr_mr_and_preserves_artifacts(tmp_path: Path) -> None:
    """Non-main / non-default release/* branches skip PR/MR push cleanly while preserving artifact export."""
    # Create an isolated temporary git repository with a dirty allowlisted ML file
    tmp_repo = tmp_path / "release_branch_repo"
    tmp_repo.mkdir()
    git_env = dict(
        os.environ,
        GIT_CONFIG_GLOBAL="/dev/null",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_AUTHOR_NAME="Test Runner",
        GIT_AUTHOR_EMAIL="test@example.com",
        GIT_COMMITTER_NAME="Test Runner",
        GIT_COMMITTER_EMAIL="test@example.com",
    )
    subprocess.run(["git", "init", "-q", "-b", "release/v2.1.2"], cwd=tmp_repo, env=git_env, check=True)
    for rel_dir in (
        "benchmarks/ml/corpus",
        "src/vulnparse_pin/resources/models/corpus",
        "examples/validation-reports",
    ):
        (tmp_repo / rel_dir).mkdir(parents=True, exist_ok=True)
    _write_file_0644(tmp_repo / "benchmarks/ml/scorecard.json", b'{"schema_version":1}\n')
    subprocess.run(["git", "add", "."], cwd=tmp_repo, env=git_env, check=True)
    subprocess.run(
        ["git", "-c", "commit.gpgsign=false", "commit", "-q", "-m", "initial"],
        cwd=tmp_repo,
        env=git_env,
        check=True,
    )
    head_before = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_repo, env=git_env, text=True).strip()
    # Mutate allowlisted asset so the branch guard (not empty diff) is what skips push/PR/MR
    _write_file_0644(tmp_repo / "benchmarks/ml/scorecard.json", b'{"schema_version":1,"updated":true}\n')

    # 1. GitHub Actions Job 2 PR step: passes CURRENT_REF via env:, zero ${{ ... }} in run:, skips push/PR on release/v2.1.2
    gh_wf = _load_yaml_safe(GH_WORKFLOW_PATH.read_text(encoding="utf-8"))
    pr_steps = [
        s
        for s in gh_wf["jobs"]["open-quarterly-refresh-pr"]["steps"]
        if "gh pr create" in str(s.get("run") or "")
    ]
    assert len(pr_steps) == 1
    pr_step = pr_steps[0]
    assert pr_step["env"]["CURRENT_REF"] == "${{ github.ref }}"
    assert pr_step["env"]["TARGET_BASE_BRANCH"] == "main"
    pr_run = str(pr_step["run"])
    assert _INLINE_EXPR_RE.findall(pr_run) == []

    gh_env = dict(
        git_env,
        GH_TOKEN="dummy-token",
        CURRENT_REF="refs/heads/release/v2.1.2",
        TARGET_BASE_BRANCH="main",
        REFRESH_BRANCH="chore/ml-quarterly-refresh",
        GITHUB_SERVER_URL="http://must-not-be-reached",
        GITHUB_REPOSITORY="owner/repo",
    )
    gh_proc = subprocess.run(
        ["bash", "-c", pr_run],
        cwd=tmp_repo,
        env=gh_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert gh_proc.returncode == 0, f"GitHub Job 2 PR step failed on release branch: {gh_proc.stderr}"
    assert "Skipping PR creation on non-main ref" in gh_proc.stdout
    head_after_gh = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_repo, env=git_env, text=True).strip()
    assert head_after_gh == head_before

    # 2. GitLab CI `ml:quarterly-harvest-train`: resource_group set, skips push/MR on CI_COMMIT_BRANCH=release/v2.1.2 & preserves 30-day artifact
    gl_cfg = _load_yaml_safe(GITLAB_CI_PATH.read_text(encoding="utf-8"))
    gl_job = gl_cfg["ml:quarterly-harvest-train"]
    assert gl_job["resource_group"] == "ml-quarterly-refresh"
    assert gl_job["artifacts"]["expire_in"] == "30 days"
    assert "ml-refresh-out/refresh_summary.json" in gl_job["artifacts"]["paths"]

    mr_blocks = [str(s) for s in gl_job["script"] if "GITLAB_ML_MR_TOKEN" in str(s)]
    art_blocks = [str(s) for s in gl_job["script"] if "ml-refresh-out/refresh_summary.json" in str(s)]
    assert len(mr_blocks) == 1
    assert len(art_blocks) == 1

    gl_env = dict(
        git_env,
        CI_COMMIT_BRANCH="release/v2.1.2",
        CI_DEFAULT_BRANCH="main",
        GITLAB_ML_MR_TOKEN="dummy-token",
        CI_PROJECT_URL="http://must-not-be-reached",
    )
    gl_proc = subprocess.run(
        ["bash", "-c", mr_blocks[0]],
        cwd=tmp_repo,
        env=gl_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert gl_proc.returncode == 0, f"GitLab MR script failed on release branch: {gl_proc.stderr}"
    assert "Skipping GitLab MR creation on non-default branch" in gl_proc.stdout
    head_after_gl = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=tmp_repo, env=git_env, text=True).strip()
    assert head_after_gl == head_before
    branches = subprocess.check_output(["git", "branch", "--list"], cwd=tmp_repo, env=git_env, text=True)
    assert "chore/ml-quarterly-refresh" not in branches

    # Verify the subsequent artifact export step still archives refresh_summary.json cleanly
    staged_summary_dir = tmp_path / "staged_gl_bundle"
    staged_summary_dir.mkdir()
    _write_file_0644(staged_summary_dir / "refresh_summary.json", b'{"mode":"online"}\n')
    patched_art_cmd = art_blocks[0].replace("/tmp/ml-refresh-bundle", str(staged_summary_dir))
    art_proc = subprocess.run(
        ["bash", "-c", patched_art_cmd],
        cwd=tmp_repo,
        env=gl_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert art_proc.returncode == 0, f"GitLab artifact export step failed: {art_proc.stderr}"
    assert (tmp_repo / "ml-refresh-out/refresh_summary.json").read_bytes() == b'{"mode":"online"}\n'

