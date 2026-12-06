# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""4-pillar test suite (Ergonomics, Operational, Boundaries, Adversarial) for the Atheris fuzzing harness."""

from __future__ import annotations

import ast
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from fuzz.targets import (
    EXPECTED_PARSE_ERRORS,
    MAX_FUZZ_INPUT_BYTES,
    _SilentFuzzLogger,
    _run_expected,
    fuzz_one_input,
)
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.parsers.nessusXML_parser import NessusXMLParser
from vulnparse_pin.parsers.nmap_parser import NmapXMLParser
from vulnparse_pin.parsers.nuclei_jsonl_parser import NucleiJSONLParser
from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
from vulnparse_pin.parsers.sarif_parser import SarifParser


VALID_FORMAT_SAMPLES: list[tuple[str, str, type, bytes]] = [
    (
        "sarif",
        "sample.sarif",
        SarifParser,
        b'{"version":"2.1.0","$schema":"https://json.schemastore.org/sarif-2.1.0.json",'
        b'"runs":[{"tool":{"driver":{"name":"Trivy","rules":[{"id":"CVE-2024-0001"}]}},'
        b'"results":[{"ruleId":"CVE-2024-0001","level":"error","message":{"text":"Demo"}}]}]}',
    ),
    (
        "nuclei_jsonl",
        "sample.jsonl",
        NucleiJSONLParser,
        b'{"template-id":"http-test","host":"https://app.example.local",'
        b'"info":{"name":"Demo","severity":"low"}}\n',
    ),
    (
        "nessus_xml",
        "sample.xml",
        NessusXMLParser,
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<NessusClientData_v2><Report name="Demo"><ReportHost name="10.0.0.1">'
        b'<ReportItem pluginID="100" pluginName="Demo" severity="2" port="443" protocol="tcp">'
        b"<description>Demo description</description></ReportItem>"
        b"</ReportHost></Report></NessusClientData_v2>",
    ),
    (
        "openvas_xml",
        "sample.xml",
        OpenVASXMLParser,
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b"<report><results><result><host>10.0.0.1</host><port>443/tcp</port>"
        b"<creation_time>2026-01-01T00:00:00Z</creation_time>"
        b"<description>Demo description</description>"
        b'<nvt oid="1.3.6.1.4.1.25623.1.0.100"><name>Demo NVT</name></nvt>'
        b"</result></results></report>",
    ),
    (
        "nmap_xml",
        "sample.xml",
        NmapXMLParser,
        b'<?xml version="1.0" encoding="UTF-8"?>'
        b'<nmaprun scanner="nmap" start="1700000000"><host><status state="up"/>'
        b'<address addr="10.0.0.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="443">'
        b'<state state="open"/><service name="https"/></port></ports></host></nmaprun>',
    ),
]


def _hostile_corpus() -> list[tuple[str, bytes]]:
    return [
        ("empty", b""),
        (
            "xxe_file_entity",
            b'<?xml version="1.0" encoding="UTF-8"?>\n'
            b'<!DOCTYPE nmaprun [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>\n'
            b"<nmaprun><host><address addr='10.0.0.1'/>&xxe;</host></nmaprun>",
        ),
        (
            "xxe_external_dtd",
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE report SYSTEM "http://127.0.0.1:9/evil.dtd">\n'
            b"<report><results/></report>",
        ),
        (
            "billion_laughs",
            b'<?xml version="1.0"?>\n'
            b'<!DOCTYPE lolz [<!ENTITY lol "lol">'
            b'<!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">]>\n'
            b"<NessusClientData_v2><Report>&lol2;</Report></NessusClientData_v2>",
        ),
        (
            "split_64k_entity_inside_limit",
            b"<!--" + (b"A" * 65450) + b"--><!ENTITY xxe SYSTEM 'file:///etc/passwd'><nmaprun/>",
        ),
        (
            "split_64k_entity_across_boundary",
            b"<!--" + (b"A" * 65528) + b"--><!ENTITY xxe SYSTEM 'file:///etc/passwd'><nmaprun/>",
        ),
        ("utf16le_bom_xml", b"\xff\xfe" + "<nmaprun scanner='nmap'/>".encode("utf-16-le")),
        ("utf16le_bom_odd_malformed", b"\xff\xfe<\x00a"),
        ("utf16be_bom_xml", b"\xfe\xff" + "<report><results/></report>".encode("utf-16-be")),
        ("utf32le_bom_xml", b"\xff\xfe\x00\x00" + "<nmaprun/>".encode("utf-32-le")),
        ("utf32be_bom_malformed", b"\x00\x00\xfe\xff\x00\x01"),
        ("deep_json_objects_1000", (b"{" * 1000) + (b"}" * 1000)),
        ("deep_json_arrays_1000", (b"[" * 1000) + (b"]" * 1000)),
        ("deep_json_kv_1000", (b'{"a":' * 1000) + b"1" + (b"}" * 1000)),
        ("deep_sarif_runs_1000", b'{"version":"2.1.0","runs":' + (b"[" * 1000) + (b"]" * 1000) + b"}"),
        ("deep_sarif_runs_20000", b'{"version":"2.1.0","runs":' + (b"[" * 20000) + (b"]" * 20000) + b"}"),
        (
            "truncated_jsonl",
            b'{"template-id":"cve-2024-0001","info":{"name":"test","severity":"high"}\n'
            b'{"host":"https://10.0.0.1","partial":[1,2',
        ),
        ("nul_bytes_raw", b"\x00" * 64),
        ("nul_bytes_json", b'{"version":"2.1.0","runs":[\x00]}'),
        ("nul_bytes_xml", b"<NessusClientData_v2>\x00</NessusClientData_v2>"),
        ("binary_garbage", bytes(range(256)) * 8),
        (
            "oversized_json_gt_64k",
            b'{"version":"2.1.0","runs":[]}' + (b" " * (MAX_FUZZ_INPUT_BYTES + 16384)),
        ),
        (
            "oversized_xml_gt_64k",
            b"<nmaprun>" + (b"X" * (MAX_FUZZ_INPUT_BYTES + 8192)) + b"</nmaprun>",
        ),
    ]


# ---------------------------------------------------------------------------
# Pillar 1: Ergonomics & Clean Input Handling
# ---------------------------------------------------------------------------


def test_pillar1_fuzz_ergonomics_valid_formats_and_input_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fuzz target accepts empty/whitespace/bytearray and all 5 valid parser formats, and fails closed with TypeError on non-bytes."""
    fuzz_tmp = tmp_path / "p1_tmp"
    fuzz_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(fuzz_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)

    bad_inputs: list[Any] = ["not-bytes", None, 12345, [b"list"]]
    for bad_input in bad_inputs:
        with pytest.raises(TypeError, match="Expected bytes or bytearray"):
            fuzz_one_input(bad_input)

    for trivial in (b"", b"   \n\t\r  ", bytearray(b'{"version":"2.1.0","runs":[]}')):
        fuzz_one_input(trivial)
        assert list(fuzz_tmp.iterdir()) == []

    for label, _filename, _cls, payload in VALID_FORMAT_SAMPLES:
        fuzz_one_input(payload)
        assert list(fuzz_tmp.iterdir()) == [], f"Temp leak after valid format {label!r}"


# ---------------------------------------------------------------------------
# Pillar 2: Operational Edge Cases (Size Boundaries & Temp Hygiene)
# ---------------------------------------------------------------------------


def test_pillar2_fuzz_operational_size_boundaries_and_zero_temp_leaks(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exact 65536-byte boundary (+/-1) and 128 KiB oversized payloads execute quickly with zero temp dir leaks."""
    assert MAX_FUZZ_INPUT_BYTES == 65536
    fuzz_tmp = tmp_path / "p2_tmp"
    fuzz_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(fuzz_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)

    boundary_cases = [
        ("exact_64k_minus_1_json", b'{"version":"2.1.0","runs":[]}' + (b" " * (MAX_FUZZ_INPUT_BYTES - 30))),
        ("exact_64k_json", b'{"version":"2.1.0","runs":[]}' + (b" " * (MAX_FUZZ_INPUT_BYTES - 29))),
        ("exact_64k_plus_1_xml", b"<nmaprun>" + (b" " * (MAX_FUZZ_INPUT_BYTES - 18)) + b"</nmaprun>"),
        ("exact_64k_binary", bytes(range(256)) * (MAX_FUZZ_INPUT_BYTES // 256)),
        ("oversized_128k_json", b'{"version":"2.1.0","runs":[]}' + (b" " * (131072 - 29))),
        ("oversized_128k_xml", b"<report>" + (b"A" * (131072 - 17)) + b"</report>"),
        ("oversized_128k_binary", b"\xff\x00\xfe\x01" * (131072 // 4)),
    ]
    assert len(boundary_cases[0][1]) == MAX_FUZZ_INPUT_BYTES - 1
    assert len(boundary_cases[1][1]) == MAX_FUZZ_INPUT_BYTES
    assert len(boundary_cases[2][1]) == MAX_FUZZ_INPUT_BYTES + 1
    assert len(boundary_cases[3][1]) == MAX_FUZZ_INPUT_BYTES
    assert len(boundary_cases[4][1]) == 131072

    started = time.monotonic()
    for label, payload in boundary_cases:
        fuzz_one_input(payload)
        leaked = list(fuzz_tmp.iterdir())
        assert leaked == [], f"Temp dir/file leak on boundary case {label!r}: {leaked}"
    elapsed = time.monotonic() - started
    assert elapsed < 30.0, f"Bounded fuzz inputs took unexpectedly long: {elapsed:.2f}s"


# ---------------------------------------------------------------------------
# Pillar 3: Cross-Component Boundaries (Offline Isolation, Routing, Hygiene)
# ---------------------------------------------------------------------------


def test_pillar3_fuzz_boundaries_offline_routing_and_hygiene(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify offline socket isolation, SchemaDetector -> parser routing, Atheris-free target, .dockerignore, and git tracking."""
    def _deny_network(*args: object, **kwargs: object) -> object:
        raise AssertionError(f"Offline fuzz target attempted network I/O: args={args!r}")

    monkeypatch.setattr(socket, "socket", _deny_network)
    monkeypatch.setattr(socket, "create_connection", _deny_network)

    # 1. Verify SchemaDetector routes all 5 valid formats to their exact parser classes offline
    logger = _SilentFuzzLogger()
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    pfh.allow_workspace_root(tmp_path)
    ctx = SimpleNamespace(pfh=pfh, logger=logger, paths=None, allow_large=False)
    detector = SchemaDetector(PARSER_SPECS)

    for label, filename, expected_cls, payload in VALID_FORMAT_SAMPLES:
        sample_dir = tmp_path / f"route_{label}"
        sample_dir.mkdir()
        sample_path = sample_dir / filename
        sample_path.write_bytes(payload)
        result = detector.select(ctx, sample_path)
        assert result.matched is True, f"SchemaDetector failed to match {label}"
        assert result.parser_cls is expected_cls, (
            f"SchemaDetector routed {label} to {result.parser_cls}, expected {expected_cls}"
        )
        batches = list(result.parser_cls(ctx, sample_path).iter_batches(batch_size=32))
        assert isinstance(batches, list)

    # 2. fuzz/targets.py must NOT import atheris
    targets_tree = ast.parse(
        (REPO_ROOT / "fuzz" / "targets.py").read_text(encoding="utf-8"),
        filename="fuzz/targets.py",
        feature_version=(3, 11),
    )
    imported_modules: set[str] = set()
    for node in ast.walk(targets_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported_modules.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported_modules.add(node.module.split(".", 1)[0])
    assert "atheris" not in imported_modules, "fuzz/targets.py must stay Atheris-free for standard pytest"

    # 3. .dockerignore excludes fuzz/ while .gitignore tracks all fuzz/*.py modules
    dockerignore_lines = {
        ln.strip()
        for ln in (REPO_ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    }
    assert "fuzz/" in dockerignore_lines, ".dockerignore must exclude fuzz/"

    git_dir = tmp_path / "fuzz_git_check"
    git_dir.mkdir()
    git_env = dict(os.environ, GIT_CONFIG_GLOBAL="/dev/null", GIT_CONFIG_NOSYSTEM="1")
    subprocess.run(["git", "init", "-q"], cwd=git_dir, env=git_env, check=True)
    (git_dir / ".gitignore").write_text(
        (REPO_ROOT / ".gitignore").read_text(encoding="utf-8"), encoding="utf-8"
    )
    for rel_path in ("fuzz/__init__.py", "fuzz/targets.py", "fuzz/fuzz_parsers.py"):
        proc = subprocess.run(
            ["git", "check-ignore", "-q", rel_path],
            cwd=git_dir,
            env=git_env,
            check=False,
        )
        assert proc.returncode == 1, f"{rel_path} must NOT be ignored by .gitignore"

    # 4. F-L2-04: fuzz/fuzz_parsers.py runs directly in a clean subprocess with PYTHONPATH containing ONLY
    #    a stub atheris.py (NOT REPO_ROOT) and cwd outside REPO_ROOT.
    stub_dir = tmp_path / "atheris_stub"
    stub_dir.mkdir()
    marker_file = tmp_path / "atheris_stub_events.json"
    (stub_dir / "atheris.py").write_text(
        "import contextlib, json, os\n"
        "from pathlib import Path\n"
        "_EVENTS = []\n"
        "_CB = None\n"
        "def instrument_imports():\n"
        "    _EVENTS.append('instrument_imports')\n"
        "    return contextlib.nullcontext()\n"
        "def Setup(argv, callback):\n"
        "    global _CB\n"
        "    _CB = callback\n"
        "    _EVENTS.append(('Setup', len(argv), callable(callback)))\n"
        "def Fuzz():\n"
        "    _EVENTS.append('Fuzz')\n"
        "    if _CB is not None:\n"
        "        _CB(b'{\"version\":\"2.1.0\",\"runs\":[]}')\n"
        "        _EVENTS.append('TestOneInput_ran')\n"
        "    Path(os.environ['VPP_ATHERIS_STUB_OUT']).write_text(json.dumps(_EVENTS), encoding='utf-8')\n",
        encoding="utf-8",
    )
    sub_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    sub_env["PYTHONPATH"] = str(stub_dir)
    sub_env["VPP_ATHERIS_STUB_OUT"] = str(marker_file)
    proc_harness = subprocess.run(
        [sys.executable, str(REPO_ROOT / "fuzz" / "fuzz_parsers.py")],
        cwd=str(tmp_path),
        env=sub_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_harness.returncode == 0, (
        f"fuzz/fuzz_parsers.py failed without REPO_ROOT on PYTHONPATH:\n"
        f"STDOUT:\n{proc_harness.stdout}\nSTDERR:\n{proc_harness.stderr}"
    )
    events = json.loads(marker_file.read_text(encoding="utf-8"))
    assert "instrument_imports" in events
    assert ["Setup", 1, True] in events
    assert "Fuzz" in events
    assert "TestOneInput_ran" in events


# ---------------------------------------------------------------------------
# Pillar 4: Adversarial Gate Tests (Hostile Corpus, Bug Propagation, Scorecard AST)
# ---------------------------------------------------------------------------


def test_pillar4_fuzz_adversarial_hostile_corpus_bug_propagation_and_scorecard_ast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Hostile corpus stays offline with zero crashes/leaks, bug exceptions propagate, and Atheris AST matches Scorecard."""
    fuzz_tmp = tmp_path / "p4_tmp"
    fuzz_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(fuzz_tmp))
    monkeypatch.setattr(tempfile, "tempdir", None)

    def _deny_network(*args: object, **kwargs: object) -> object:
        raise AssertionError(f"Offline fuzz target attempted network I/O: args={args!r}")

    monkeypatch.setattr(socket, "socket", _deny_network)
    monkeypatch.setattr(socket, "create_connection", _deny_network)

    for label, payload in _hostile_corpus():
        fuzz_one_input(payload)
        leaked = list(fuzz_tmp.iterdir())
        assert leaked == [], f"Temp file/dir leak after hostile corpus case {label!r}: {leaked}"

    # F-L2-03: RecursionError must NEVER be masked by EXPECTED_PARSE_ERRORS; SarifParser converts deep nesting to ValueError
    assert RecursionError not in EXPECTED_PARSE_ERRORS

    logger = _SilentFuzzLogger()
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        forbid_symlinks_read=True,
        forbid_symlinks_write=True,
        enforce_roots_on_read=True,
        enforce_roots_on_write=True,
    )
    pfh.allow_workspace_root(tmp_path)
    sarif_ctx = SimpleNamespace(pfh=pfh, logger=logger, paths=None, allow_large=False)
    for depth_label, depth in (("1000", 1000), ("20000", 20000)):
        deep_sarif = tmp_path / f"deep_sarif_{depth_label}.sarif"
        deep_sarif.write_bytes(b'{"version":"2.1.0","runs":' + (b"[" * depth) + (b"]" * depth) + b"}")
        with pytest.raises(ValueError, match="maximum nesting depth exceeded"):
            list(SarifParser(sarif_ctx, deep_sarif).iter_batches())

    # Programming bug exceptions MUST NOT be masked by _run_expected (including KeyError/IndexError/RecursionError)
    for bug_exc in (
        AttributeError("bug"),
        KeyError("bug"),
        IndexError("bug"),
        TypeError("bug"),
        AssertionError("bug"),
        RuntimeError("bug"),
        RecursionError("infinite recursion bug"),
    ):
        with pytest.raises(type(bug_exc)):
            _run_expected(lambda exc=bug_exc: (_ for _ in ()).throw(exc))

    # Literal codec LookupError (not KeyError/IndexError) IS caught cleanly
    _run_expected(lambda: (_ for _ in ()).throw(LookupError("unknown encoding: x-fuzz")))

    # Scorecard Atheris AST signature + Apache-2.0 SPDX headers + Python 3.11 syntax
    for fpath in (
        REPO_ROOT / "fuzz" / "__init__.py",
        REPO_ROOT / "fuzz" / "targets.py",
        REPO_ROOT / "fuzz" / "fuzz_parsers.py",
    ):
        assert fpath.is_file(), f"Missing fuzz module: {fpath}"
        text = fpath.read_text(encoding="utf-8")
        assert "# SPDX-License-Identifier: Apache-2.0" in text.splitlines()[:5]
        ast.parse(text, filename=str(fpath), feature_version=(3, 11))

    harness_src = (REPO_ROOT / "fuzz" / "fuzz_parsers.py").read_text(encoding="utf-8")
    tree = ast.parse(harness_src, filename="fuzz/fuzz_parsers.py", feature_version=(3, 11))

    has_top_atheris_import = any(
        isinstance(node, ast.Import) and any(a.name == "atheris" for a in node.names)
        for node in tree.body
    )
    assert has_top_atheris_import, "fuzz/fuzz_parsers.py must have top-level 'import atheris'"

    has_test_one_input = any(
        isinstance(node, ast.FunctionDef) and node.name == "TestOneInput"
        for node in tree.body
    )
    assert has_test_one_input, "fuzz/fuzz_parsers.py must define TestOneInput(data)"

    atheris_calls: set[str] = set()
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "atheris"
        ):
            atheris_calls.add(node.func.attr)
    assert {"Setup", "Fuzz", "instrument_imports"} <= atheris_calls, (
        f"Missing required Atheris Scorecard calls in fuzz/fuzz_parsers.py: {atheris_calls}"
    )
