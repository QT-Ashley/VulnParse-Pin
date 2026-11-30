# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path
import socket
import stat
from types import SimpleNamespace
import zipfile

import pytest

from vulnparse_pin.core.apppaths import AppPaths
from vulnparse_pin.core.classes.dataclass import (
    Asset,
    FeedCachePolicy,
    FeedSpec,
    Finding,
    RunContext,
    ScanMetaData,
    ScanResult,
    Services,
    WebhookEndpointConfig,
    WebhookRuntimeConfig,
)
from vulnparse_pin.core.classes.execution_manifest import LedgerService
from vulnparse_pin.core.classes.pass_classes import DerivedContext, DerivedPassResult, PassMeta
from vulnparse_pin.core.id import (
    canonicalize_target_key,
    make_asset_id_v2,
    make_finding_id_v2,
    normalize_hostname_value,
    normalize_image_or_repo,
    normalize_ip_value,
    normalize_target_uri,
)
from vulnparse_pin.core.schema_detector import SchemaDetector
from vulnparse_pin.io.pfhandler import FilePathError, PermFileHandler
from vulnparse_pin.parsers import PARSER_SPECS
from vulnparse_pin.parsers._xml_security import inspect_xml_prolog, safe_iterparse, sniff_xml_head_events
from vulnparse_pin.parsers.nessusXML_parser import NessusXMLParser
from vulnparse_pin.parsers.nessus_csv_parser import NessusCSVParser
from vulnparse_pin.parsers.nmap_parser import NmapXMLParser
from vulnparse_pin.parsers.nuclei_jsonl_parser import NucleiJSONLParser
from vulnparse_pin.parsers.openvasXML_parser import OpenVASXMLParser
from vulnparse_pin.parsers.qualys_csv_parser import QualysCSVParser
from vulnparse_pin.parsers.qualys_parser import QualysXMLParser
from vulnparse_pin.parsers.sarif_parser import SarifParser
from vulnparse_pin.utils import feed_cache as fc_mod
from vulnparse_pin.utils.enricher import MAX_DECOMPRESSED_FEED_BYTES as ENRICHER_MAX_DECOMP, load_kev
from vulnparse_pin.utils.feed_cache import BoundedDecompressStream, FeedCacheManager, FeedChecksumError
from vulnparse_pin.utils.logger import LoggerWrapper
from vulnparse_pin.utils.nvdcacher import NVDFeedCache
from vulnparse_pin.utils.osv_enrichment import OSVEnrichmentSource, OSVSecurityError
from vulnparse_pin.utils.schema_validate import validate_scan_result_schema
from vulnparse_pin.utils.validations import FileInputValidator
from vulnparse_pin.utils import webhook_delivery as wh_mod
from vulnparse_pin.utils.webhook_delivery import (
    _redact_url_for_log,
    _resolve_priority_tier,
    emit_configured_webhooks,
)


def _make_ctx(
    tmp_path: Path,
    *,
    forbid_symlinks_read: bool = True,
    forbid_symlinks_write: bool = True,
    enforce_roots_on_read: bool = True,
    enforce_roots_on_write: bool = True,
    webhook_config: WebhookRuntimeConfig | None = None,
) -> RunContext:
    logger = LoggerWrapper(log_file=str(tmp_path / "sim.log"))
    pfh = PermFileHandler(
        logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_read=enforce_roots_on_read,
        enforce_roots_on_write=enforce_roots_on_write,
        forbid_symlinks_read=forbid_symlinks_read,
        forbid_symlinks_write=forbid_symlinks_write,
    )
    cache_dir = tmp_path / "cache"
    nvd_dir = cache_dir / "nvd"
    out_dir = tmp_path / "out"
    cache_dir.mkdir(parents=True, exist_ok=True)
    nvd_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    specs = {
        "epss": FeedSpec(key="epss", filename="epss_cache.csv", label="EPSS"),
        "kev": FeedSpec(key="kev", filename="kev_cache.json", label="CISA KEV"),
        "exploit_db": FeedSpec(key="exploit_db", filename="files_exploit.csv", label="Exploit-DB"),
    }
    policy = FeedCachePolicy(default_ttl_hours=24, ttl_hours={"epss": 24, "kev": 24, "exploit_db": 24})
    fc = FeedCacheManager(
        cache_dir=cache_dir,
        pfh=pfh,
        logger=logger,
        specs=specs,
        policy=policy,
        nvd_feeds_dir=nvd_dir,
    )
    paths = SimpleNamespace(
        base_dir=tmp_path,
        cache_dir=cache_dir,
        nvd_feeds_dir=nvd_dir,
        output_dir=out_dir,
        log_dir=tmp_path,
    )
    return RunContext(
        paths=paths,
        pfh=pfh,
        logger=logger,
        services=Services(
            ledger=LedgerService(),
            feed_cache=fc,
            webhook_config=webhook_config,
            global_config={"feed_cache": {"feeds": {"nvd": {"enabled": True}}}},
        ),
    )


# ---------------------------------------------------------------------------
# 1. Hostile XML security, 8 parsers, and SchemaDetector
# ---------------------------------------------------------------------------


def test_xml_security_blocks_whitespace_and_comment_doctype_xxe_bypasses(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)

    # 15+ spaces after <! previously bypassed buf[i:i+16] prolog slicing
    ws_xxe = (
        b'<?xml version="1.0"?>\n'
        b'<!               DOCTYPE NessusClientData_v2 [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>\n'
        b'<NessusClientData_v2><Report name="r"><ReportHost name="10.0.0.1">'
        b'<ReportItem pluginID="1" pluginName="t" severity="1"><description>&xxe;</description>'
        b'</ReportItem></ReportHost></Report></NessusClientData_v2>'
    )
    # Comment containing ']>' inside DOCTYPE internal subset previously spoofed end of DOCTYPE
    comment_xxe = (
        b'<?xml version="1.0"?>\n'
        b'<!DOCTYPE SCAN [ <!-- ]> --> <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>\n'
        b'<SCAN><ASSET><IP>10.0.0.1</IP><VULN><QID>1</QID><TITLE>&xxe;</TITLE></VULN></ASSET></SCAN>'
    )

    with pytest.raises(ValueError):
        inspect_xml_prolog(ws_xxe, is_eof=True)
    with pytest.raises(ValueError):
        inspect_xml_prolog(comment_xxe, is_eof=True)

    p_ws = tmp_path / "ws_xxe.nessus"
    p_ws.write_bytes(ws_xxe)
    assert NessusXMLParser.detect_file(p_ws, ctx=ctx)[0] == 0.0
    with pytest.raises(ValueError):
        NessusXMLParser(ctx, p_ws).parse()

    p_cmt = tmp_path / "comment_xxe.xml"
    p_cmt.write_bytes(comment_xxe)
    assert QualysXMLParser.detect_file(p_cmt, ctx=ctx)[0] == 0.0
    with pytest.raises(ValueError):
        QualysXMLParser(ctx, p_cmt).parse()


def test_schema_detector_and_xml_parsers_handle_boms_split_utf8_and_truncation(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    detector = SchemaDetector(PARSER_SPECS)

    # UTF-32LE XML with BOM previously misclassified as 'unknown' because UTF-16 BOM prefix matched first
    utf32_nessus = (
        '<?xml version="1.0" encoding="UTF-32"?>'
        '<NessusClientData_v2><Report name="U32"><ReportHost name="10.0.0.1">'
        '<ReportItem pluginID="100" pluginName="U32 Test" severity="2" port="443" protocol="tcp"/>'
        '</ReportHost></Report></NessusClientData_v2>'
    ).encode("utf-32")
    assert SchemaDetector._classify_head_bytes(utf32_nessus, Path("scan.nessus")) == "xml"

    # UTF-16LE XML with BOM and leading whitespace before <?xml declaration
    utf16_ws = b"\xff\xfe" + (
        "   \r\n<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
        "<NessusClientData_v2><Report name=\"U16\"><ReportHost name=\"10.0.0.2\">"
        "<ReportItem pluginID=\"101\" pluginName=\"U16 Test\" severity=\"3\" port=\"80\" protocol=\"tcp\"/>"
        "</ReportHost></Report></NessusClientData_v2>"
    ).encode("utf-16-le")
    p_u16 = tmp_path / "u16_ws.nessus"
    p_u16.write_bytes(utf16_ws)
    assert detector.select(ctx, p_u16).parser_cls is NessusXMLParser
    scan_u16 = NessusXMLParser(ctx, p_u16).parse()
    validate_scan_result_schema(scan_u16)
    assert scan_u16.scan_metadata.vulnerability_count == 1

    # Multi-byte UTF-8 char split at 65536-byte sniff boundary must not break detect_file
    prefix = (
        b'<?xml version="1.0" encoding="UTF-8"?><NessusClientData_v2><Report name="Split">'
        b'<ReportHost name="10.0.0.3"><ReportItem pluginID="102" pluginName="Split" severity="2">'
        b"<description>"
    )
    pad = b"A" * (65535 - len(prefix))
    split_xml = (
        prefix + pad + "é".encode("utf-8") + b"</description></ReportItem></ReportHost></Report></NessusClientData_v2>"
    )
    rt, _ = sniff_xml_head_events(split_xml[:65536])
    assert rt == "NessusClientData_v2"

    # Truncated XML files across XML parsers fail closed with ValueError
    for name, cls, body in [
        ("trunc_nessus.nessus", NessusXMLParser, b"<NessusClientData_v2><Report name='x'><ReportHost name='1.2.3.4'>"),
        ("trunc_openvas.xml", OpenVASXMLParser, b"<report><results><result><host>1.2.3.4</host>"),
        ("trunc_qualys.xml", QualysXMLParser, b"<SCAN><ASSET><IP>1.2.3.4</IP><VULN><QID>1</QID>"),
        ("trunc_nmap.xml", NmapXMLParser, b"<nmaprun><host><address addr='1.2.3.4' addrtype='ipv4'/>"),
    ]:
        p_t = tmp_path / name
        p_t.write_bytes(body)
        with pytest.raises(ValueError):
            cls(ctx, p_t).parse()

    # Whitespace-only UTF-16 XML fails FileInputValidator
    ws_only_u16 = tmp_path / "ws_only_u16.xml"
    ws_only_u16.write_bytes(b"\xff\xfe" + "   \n  ".encode("utf-16-le"))
    assert FileInputValidator(ctx, ws_only_u16).is_valid_extension_structure() is False


def test_csv_parsers_cp1252_port_proto_nul_and_bool_nan_hardening(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    detector = SchemaDetector(PARSER_SPECS)

    # Nessus CSV with Windows-1252 smart quote/accent + 443/tcp port notation + boolean/NaN CVSS
    nessus_csv = tmp_path / "nessus_cp1252.csv"
    nessus_csv.write_bytes(
        b"Plugin ID,Host,Name,Risk,Port,Description,CVSS v3.0 Base Score\n"
        b"1001,10.0.0.10,Smart\x92Quote TLS,High,443/tcp,Caf\xe9 service,7.5\n"
    )
    assert detector.select(ctx, nessus_csv).parser_cls is NessusCSVParser
    n_scan = NessusCSVParser(ctx, nessus_csv).parse()
    validate_scan_result_schema(n_scan)
    nf = n_scan.assets[0].findings[0]
    assert nf.affected_port == 443
    assert nf.protocol == "tcp"
    assert "Smart" in nf.title

    # Qualys CSV with Windows-1252 + 8443/tcp port notation
    qualys_csv = tmp_path / "qualys_cp1252.csv"
    qualys_csv.write_bytes(
        b"QID,IP,Title,Severity,Port,Results\n"
        b"38173,10.0.0.20,Weak\x93TLS\x94,4,8443/tcp,Negotiated\xa0TLSv1\n"
    )
    assert detector.select(ctx, qualys_csv).parser_cls is QualysCSVParser
    q_scan = QualysCSVParser(ctx, qualys_csv).parse()
    validate_scan_result_schema(q_scan)
    qf = q_scan.assets[0].findings[0]
    assert qf.affected_port == 8443
    assert qf.protocol == "tcp"

    # NUL byte in CSV fails closed in both detect_file and parse
    bad_csv = tmp_path / "nul.csv"
    bad_csv.write_bytes(b"Plugin ID,Host,Name,Risk\n101,10.0.0.1,Bad\x00Row,High\n")
    assert NessusCSVParser.detect_file(bad_csv, ctx=ctx)[0] == 0.0
    assert QualysCSVParser.detect_file(bad_csv, ctx=ctx)[0] == 0.0
    with pytest.raises(ValueError):
        NessusCSVParser(ctx, bad_csv).parse()
    with pytest.raises(ValueError):
        QualysCSVParser(ctx, bad_csv).parse()


def test_nuclei_and_sarif_hostile_edge_cases(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    detector = SchemaDetector(PARSER_SPECS)

    # 1. Single huge Nuclei JSONL line (>64 KB) still detected cleanly
    huge_nuclei = tmp_path / "huge_single.jsonl"
    huge_row = {
        "template-id": "CVE-2024-7777",
        "info": {
            "name": "Huge Single Line",
            "severity": "high",
            "description": "A" * 70_000,
            "classification": {"cvss-score": True},  # bool must NOT become 1.0
        },
        "matched-at": "https://admin:topsecret@api.example.com:8443/login?token=abc",
        "host": "https://admin:topsecret@api.example.com:8443",
    }
    huge_nuclei.write_text(json.dumps(huge_row) + "\n", encoding="utf-8")
    assert detector.select(ctx, huge_nuclei).parser_cls is NucleiJSONLParser
    recs = [r for b in NucleiJSONLParser(ctx, huge_nuclei).iter_batches() for r in b]
    assert len(recs) == 1
    assert recs[0]["scanner_cvss_score"] is None
    assert "topsecret" not in (recs[0]["target_uri"] or "")
    assert "topsecret" not in (recs[0]["location_uri"] or "")
    assert "topsecret" not in recs[0]["plugin_output"]

    # 2. Malformed JSONL line marks batch degraded_input=True for --strict-ingestion
    malformed_nuclei = tmp_path / "degraded.jsonl"
    malformed_nuclei.write_text(
        json.dumps({"template-id": "CVE-2024-8888", "info": {"name": "OK", "severity": "high"}, "host": "https://a.example"})
        + "\n{corrupt_json\n",
        encoding="utf-8",
    )
    deg_scan = NucleiJSONLParser(ctx, malformed_nuclei).parse()
    assert deg_scan.assets[0].findings[0].degraded_input is True

    # 3. Oversized JSONL line past line 64 fails closed
    oversized_nuclei = tmp_path / "oversized_line.jsonl"
    with oversized_nuclei.open("wb") as fh:
        for i in range(65):
            fh.write((json.dumps({"template-id": f"t-{i}", "info": {"name": "ok", "severity": "low"}, "host": "https://a.example"}) + "\n").encode("utf-8"))
        fh.write(b'{"template-id":"bomb","info":{"name":"x","severity":"high"},"desc":"' + (b"B" * (8 * 1024 * 1024 + 32)) + b'"}\n')
    with pytest.raises(ValueError, match="maximum safe line length"):
        list(NucleiJSONLParser(ctx, oversized_nuclei).iter_batches())

    # 4. SARIF truncated file, bool security-severity rejection, and null-padded artifacts index alignment
    trunc_sarif = tmp_path / "trunc.sarif"
    trunc_sarif.write_text('{"version":"2.1.0","runs":[{"tool":{"driver":{"name":"Trivy"}},"results":[{"ruleId":"R1"', encoding="utf-8")
    with pytest.raises(ValueError):
        SarifParser(ctx, trunc_sarif).parse()

    null_art_sarif = tmp_path / "null_art.sarif"
    null_art_sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "tool": {"driver": {"name": "Semgrep", "rules": []}},
                        "artifacts": [None, {"location": {"uri": "src/auth.py"}}],
                        "results": [
                            {
                                "ruleId": "py.auth",
                                "message": {"text": "Auth bypass"},
                                "properties": {"security-severity": True},
                                "locations": [{"physicalLocation": {"artifactLocation": {"index": 1}, "region": {"startLine": 12}}}],
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    s_recs = [r for b in SarifParser(ctx, null_art_sarif).iter_batches() for r in b]
    assert len(s_recs) == 1
    assert s_recs[0]["location_uri"] == "src/auth.py"
    assert s_recs[0]["scanner_cvss_score"] is None


# ---------------------------------------------------------------------------
# 2. Identity & target canonicalization (core/id.py)
# ---------------------------------------------------------------------------


def test_core_id_canonicalization_ipv6_idn_digests_and_secret_stripping() -> None:
    # IPv6 zone IDs and bracketed IPv6:port
    assert normalize_ip_value("fe80::1%eth0") == "fe80::1"
    assert normalize_ip_value("[::1]:8443") == "::1"
    assert normalize_ip_value("[fe80::1%eth0]:8443") == "fe80::1"
    assert normalize_ip_value("192.0.2.5:8080") == "192.0.2.5"
    assert canonicalize_target_key(hostname="[::1]:8443") == "ip=::1"
    assert canonicalize_target_key(ip="fe80::1%eth0") == "ip=fe80::1"
    assert make_asset_id_v2("ip=::1") == make_asset_id_v2(canonicalize_target_key(hostname="[::1]:8443"))

    # IDN / Punycode canonical equivalence
    assert normalize_hostname_value("MÜNCHEN.DE") == "xn--mnchen-3ya.de"
    assert normalize_hostname_value("XN--MNCHEN-3YA.DE.") == "xn--mnchen-3ya.de"
    assert canonicalize_target_key(hostname="MÜNCHEN.DE") == canonicalize_target_key(hostname="xn--mnchen-3ya.de")

    # Uppercase container digests and repo URLs
    assert normalize_image_or_repo("GHCR.IO/Acme/App@SHA256:ABCDEF0123") == "ghcr.io/acme/app@sha256:abcdef0123"
    assert normalize_image_or_repo("https://oauth:ghp_secret@GHCR.IO/Acme/App:V1.0.git?token=xyz") == "https://ghcr.io/acme/app:v1.0"

    # Credentials & query-string secrets NEVER leak into canonical keys or IDs
    for secret_uri in (
        "https://user:s3cr3t_pw@api.example.com:443/v1/items?api_key=leakme#frag",
        "https://user:s3cr3t_pw@:8080/admin?token=leakme",
        "user:s3cr3t_pw@api.example.com/v1/items?token=leakme#frag",
        "//user:s3cr3t_pw@api.example.com:8443/v1/items?token=leakme",
    ):
        norm = normalize_target_uri(secret_uri)
        assert norm is not None
        assert "s3cr3t_pw" not in norm
        assert "leakme" not in norm
        ckey = canonicalize_target_key(target_uri=secret_uri)
        assert "s3cr3t_pw" not in ckey
        assert "leakme" not in ckey
        assert make_finding_id_v2(make_asset_id_v2(ckey), "sig").startswith("fid_v2_")

    # IPv6 compression + IDN in URLs + malformed IPv6 URLs fail gracefully
    assert normalize_target_uri("https://[0:0:0:0:0:0:0:1]:443/api") == "https://[::1]/api"
    assert normalize_target_uri("https://MÜNCHEN.DE:443/api") == "https://xn--mnchen-3ya.de/api"
    assert normalize_target_uri("http://[::1/bad") is None
    assert normalize_target_uri("//[::1/bad") is None
    assert canonicalize_target_key(target_uri="http://[::1/bad") == "unknown"


# ---------------------------------------------------------------------------
# 3. PermFileHandler (io/pfhandler.py)
# ---------------------------------------------------------------------------


def test_pfh_nul_bytes_home_masking_dangling_symlink_and_nofollow_open(tmp_path: Path) -> None:
    ctx = _make_ctx(tmp_path)
    pfh = ctx.pfh

    # NUL byte raises FilePathError instead of raw ValueError
    with pytest.raises(FilePathError):
        pfh.ensure_readable_file(str(tmp_path / "bad\x00name.txt"))
    with pytest.raises(FilePathError):
        pfh.ensure_writable_file(str(tmp_path / "bad\x00name.txt"))
    with pytest.raises(FilePathError):
        pfh.allow_workspace_root(str(tmp_path / "bad\x00dir"))

    # Sibling directory sharing home prefix must not collapse to '~_sibling'
    if pfh._home is not None:
        sibling = Path(str(pfh._home) + "_sibling") / "data.json"
        formatted = pfh.format_for_log(sibling, relativize=False)
        assert not formatted.startswith("~_sibling")

    # Dangling symlink rejected on overwrite=False even when forbid_symlinks_write=False
    pfh_lax = PermFileHandler(
        ctx.logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_write=True,
        forbid_symlinks_write=False,
    )
    dangling = tmp_path / "dangling_out.txt"
    dangling.symlink_to(tmp_path / "missing_target.txt")
    with pytest.raises(FilePathError):
        pfh_lax.ensure_writable_file(dangling, overwrite=False)

    # Atomic fchmod via open_for_write enforces 0o600 even on pre-existing 0o644 file
    pfh_mode = PermFileHandler(
        ctx.logger,
        root_dir=tmp_path,
        allowed_roots=[tmp_path],
        enforce_roots_on_write=True,
        forbid_symlinks_write=True,
        file_mode=0o600,
    )
    pre_existing = tmp_path / "secret.json"
    pre_existing.write_text("{}", encoding="utf-8")
    os.chmod(pre_existing, 0o644)
    with pfh_mode.open_for_write(pre_existing, mode="w", encoding="utf-8") as fh:
        fh.write('{"ok":true}')
    assert stat.S_IMODE(pre_existing.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# 4. FeedCacheManager, NVD, KEV, OSV zip-bombs & HMAC fail-close
# ---------------------------------------------------------------------------


def test_feed_cache_partial_write_cleanup_and_missing_sidecar_fail_close(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _make_ctx(tmp_path)
    fc = ctx.services.feed_cache
    assert fc is not None

    # Corrupt truncated gzip during write_atomic_stream_gunzip must fail and clean up .tmp
    class _CorruptGzResp:
        status_code = 200
        url = "https://example.test/epss.csv.gz"
        headers = {}

        def __init__(self) -> None:
            good = gzip.compress(b"cve,epss\n" + b"CVE-2024-1111,0.9\n" * 50)
            self.raw = io.BytesIO(good[:-10])
            self.raw.decode_content = False

        def raise_for_status(self) -> None:
            return None

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    monkeypatch.setattr(fc_mod.requests, "get", lambda *_a, **_kw: _CorruptGzResp())
    with pytest.raises(Exception):
        fc.write_atomic_stream_gunzip(
            "epss",
            source_url="https://example.test/epss.csv.gz",
            mode="Online",
            validated=False,
            checksum_src="Local",
        )
    data_path, _, _ = fc.resolve("epss")
    assert not data_path.with_suffix(data_path.suffix + ".tmp").exists()

    # NVD offline cache must FAIL CLOSED if all sidecars (.sha256/.integrity.json/.meta.json) are deleted
    nvd_path, nvd_sha, nvd_meta = fc.resolve("nvd.year.2024")
    nvd_path.parent.mkdir(parents=True, exist_ok=True)
    nvd_path.write_bytes(gzip.compress(b'{"vulnerabilities": []}'))
    os.chmod(nvd_path, 0o600)
    with pytest.raises(FeedChecksumError):
        fc.resolve_nvd_feed(key="nvd.year.2024", ttl_hours=24, refresh_cache=False, offline=True)
    assert nvd_sha is not None and not nvd_sha.exists()
    assert nvd_meta is not None and not nvd_meta.exists()

    # World-writable .meta.json rejected
    fc.write_atomic(
        "kev",
        b'{"vulnerabilities": []}',
        source_url="https://example.test/kev.json",
        mode="Online",
        validated=False,
        checksum_src="Local",
    )
    _, _, kev_meta = fc.resolve("kev")
    os.chmod(kev_meta, 0o666)
    with pytest.raises(PermissionError):
        fc.load_meta("kev")


def test_bounded_gzip_streams_and_osv_zip_bomb_protections(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ctx = _make_ctx(tmp_path)

    # 1. BoundedDecompressStream enforces byte cap on gzip reads (NVD & KEV)
    gz_payload = gzip.compress(b'{"vulnerabilities": []}')
    with gzip.GzipFile(fileobj=io.BytesIO(gz_payload), mode="rb") as gz:
        bounded = BoundedDecompressStream(gz, max_bytes=8, label="test")
        with pytest.raises(RuntimeError, match="safety limit"):
            bounded.read(64)

    # KEV cached .json.gz path via FeedCacheManager enforces MAX_DECOMPRESSED_FEED_BYTES
    fc = ctx.services.feed_cache
    assert fc is not None
    fc.specs["kev"] = FeedSpec(key="kev", filename="kev_cache.json.gz", label="CISA KEV")
    kev_gz_bytes = gzip.compress(b'{"vulnerabilities": [{"cveID": "CVE-2024-0001"}]}')
    fc.write_atomic(
        "kev",
        kev_gz_bytes,
        source_url="https://example.test/kev.json.gz",
        mode="Online",
        validated=False,
        checksum_src="Local",
    )
    monkeypatch.setattr("vulnparse_pin.utils.enricher.MAX_DECOMPRESSED_FEED_BYTES", 16)
    with pytest.raises(RuntimeError, match="safety limit"):
        load_kev(ctx, "https://example.test/kev.json.gz", force_refresh=False, allow_regen=False)
    monkeypatch.setattr("vulnparse_pin.utils.enricher.MAX_DECOMPRESSED_FEED_BYTES", ENRICHER_MAX_DECOMP)

    nvd_gz = tmp_path / "2024.json.gz"
    nvd_gz.write_bytes(gzip.compress(b'{"vulnerabilities": [{"cve": {"id": "CVE-2024-1111"}}]}'))
    nvd_cache = NVDFeedCache(ctx)
    nvd_cache.target_cves = {"CVE-2025-9999"}  # different year -> fast-skip on 2024.json.gz!
    nvd_cache._parse_feed(str(nvd_gz))
    assert nvd_cache.lookup == {}

    monkeypatch.setattr("vulnparse_pin.utils.nvdcacher.MAX_DECOMPRESSED_FEED_BYTES", 16)
    nvd_cache.target_cves = None
    with pytest.raises(RuntimeError, match="safety limit"):
        nvd_cache._parse_feed(str(nvd_gz))

    # 2. OSV catches 9 MB compression-ratio bomb (< 10 MB old threshold) AND zip-slip/symlinks
    osv = OSVEnrichmentSource(ctx, max_zip_ratio=50)
    bomb_zip = tmp_path / "ratio_bomb_9mb.zip"
    with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("adv.json", b" " * (9 * 1024 * 1024) + b"{}")
    with pytest.raises(OSVSecurityError, match="ratio"):
        osv.load_offline(db_path=str(bomb_zip))

    slip_zip = tmp_path / "slip.zip"
    with zipfile.ZipFile(slip_zip, "w") as zf:
        zf.writestr("../../evil.json", '{"id":"OSV-1"}')
    with pytest.raises(OSVSecurityError):
        osv.load_offline(db_path=str(slip_zip))

    sym_zip = tmp_path / "sym.zip"
    with zipfile.ZipFile(sym_zip, "w") as zf:
        zi = zipfile.ZipInfo("link.json")
        zi.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zi, "/etc/passwd")
    with pytest.raises(OSVSecurityError, match="symlink"):
        osv.load_offline(db_path=str(sym_zip))


# ---------------------------------------------------------------------------
# 5. Webhook SSRF, DNS rebinding pinning, P1b, 3xx, credential redaction, 0o600 spool
# ---------------------------------------------------------------------------


def _make_webhook_scan() -> ScanResult:
    finding = Finding(
        finding_id="f-1",
        vuln_id="p-1",
        title="Critical Edge Exposure",
        description="desc",
        severity="Critical",
        cves=["CVE-2026-0001"],
        exploit_available=True,
        cisa_kev=True,
        asset_id="a-1",
    )
    asset = Asset(hostname="edge01", ip_address="198.51.100.10", asset_id="a-1", findings=[finding])
    derived = DerivedContext()
    derived = derived.put(
        DerivedPassResult(
            meta=PassMeta(name="TopN", version="1.0", created_at_utc="2026-04-22T00:00:00Z"),
            data={
                "assets": [{"asset_id": "a-1", "rank": 1, "score": 9.8, "score_basis": "operational", "inference": {"externally_facing_inferred": True}}],
                "global_top_findings": [{"finding_id": "f-1", "asset_id": "a-1", "score": 9.8, "risk_band": "Critical", "port": 443, "proto": "tcp"}],
            },
        )
    )
    return ScanResult(
        scan_metadata=ScanMetaData(source="nessus", scan_date=__import__("datetime").datetime(2026, 4, 22), asset_count=1, vulnerability_count=1),
        assets=[asset],
        derived=derived,
    )


def test_webhook_ssrf_cgnat_rebinding_redirects_p1b_and_spool_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("VP_WEBHOOK_HMAC_KEY", "wh-secret")
    monkeypatch.delenv("VP_WEBHOOK_ALLOW_PRIVATE", raising=False)
    scan = _make_webhook_scan()

    # 1. P1B tier preserved (not dropped to P3)
    assert _resolve_priority_tier(lane_name="OAL-3 Remaining High Risk", explicit_tier="P1B") == "P1b"
    assert _redact_url_for_log("https://user:secret@hooks.example.com:8443/path?token=xyz#f") == "https://hooks.example.com:8443/path"

    # 2. SSRF hostile targets blocked, credentials redacted from spool/ledger, spool file is 0o600
    hostile_urls = [
        "https://100.64.0.1/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://[::ffff:169.254.169.254]/hook",
        "https://0.0.0.0/hook",
        "https://224.0.0.1/hook",
        "https://:@evil.example/hook",
        "https://user:supersecret@hooks.example.com/hook?api_key=leak",
    ]
    for bad_url in hostile_urls:
        cfg = WebhookRuntimeConfig(
            enabled=True,
            endpoints=(WebhookEndpointConfig(url=bad_url, oal_filter="P1"),),
            max_retries=0,
            allow_spool=True,
        )
        ctx = _make_ctx(tmp_path / hashlib.sha1(bad_url.encode()).hexdigest()[:8], webhook_config=cfg)
        monkeypatch.setattr(wh_mod.requests, "post", lambda *_a, **_kw: (_ for _ in ()).throw(AssertionError("SSRF must block before HTTP POST")))
        res = emit_configured_webhooks(ctx=ctx, scan_result=scan, scanner_input=Path("scan.nessus"), output_paths={})
        assert res["sent"] == 0
        assert res["failed"] == 1
        assert res["spooled"] == 1
        spool_files = list((ctx.paths.output_dir / "webhook_spool").glob("webhook_*.json"))
        assert len(spool_files) == 1
        assert stat.S_IMODE(spool_files[0].stat().st_mode) == 0o600
        spool_text = spool_files[0].read_text(encoding="utf-8")
        assert "supersecret" not in spool_text
        assert "api_key=leak" not in spool_text

    # 3. 3xx redirect treated as failure (not success)
    class _RedirectResp:
        status_code = 302
        url = "https://hooks.example.org/vpp"

        def raise_for_status(self) -> None:
            return None

    cfg_302 = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/vpp", oal_filter="P1"),),
        max_retries=0,
        allow_spool=False,
    )
    ctx_302 = _make_ctx(tmp_path / "redir302", webhook_config=cfg_302)
    monkeypatch.setattr(wh_mod.requests, "post", lambda *_a, **_kw: _RedirectResp())
    res_302 = emit_configured_webhooks(ctx=ctx_302, scan_result=scan, scanner_input=Path("scan.nessus"), output_paths={})
    assert res_302 == {"sent": 0, "failed": 1, "spooled": 0, "skipped": 0}

    # 4. DNS rebinding TOCTOU: live Session adapter resolves DNS ONCE and pins public IP
    dns_calls = {"n": 0}

    def _rebinding_getaddrinfo(host, port, *args, **kwargs):
        dns_calls["n"] += 1
        ip = "93.184.216.34" if dns_calls["n"] == 1 else "169.254.169.254"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    captured_conn = {}

    class _FakeSess:
        trust_env = True

        def __init__(self) -> None:
            self.mounted = {}

        def mount(self, prefix, adapter) -> None:
            self.mounted[prefix] = adapter

        def post(self, url, data=None, headers=None, timeout=None, allow_redirects=False):
            captured_conn["trust_env"] = self.trust_env
            captured_conn["pinned_ip"] = self.mounted["https://"]._pinned_ip
            captured_conn["dns_calls"] = dns_calls["n"]
            r = SimpleNamespace(status_code=202, url=url, raise_for_status=lambda: None)
            return r

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

    monkeypatch.setattr(wh_mod.socket, "getaddrinfo", _rebinding_getaddrinfo)
    # Restore requests.post to _ORIGINAL_REQUESTS_POST so live pinned session path runs
    monkeypatch.setattr(wh_mod.requests, "post", wh_mod._ORIGINAL_REQUESTS_POST)
    monkeypatch.setattr(wh_mod.requests, "Session", _FakeSess)
    # Also bypass config_validator.validate_webhook_resolved_dns second call by patching its socket or verifying pinning
    monkeypatch.setattr(wh_mod, "validate_webhook_resolved_dns", lambda _u: None)
    cfg_pin = WebhookRuntimeConfig(
        enabled=True,
        endpoints=(WebhookEndpointConfig(url="https://hooks.example.org/vpp", oal_filter="P1"),),
        max_retries=0,
        allow_spool=False,
    )
    ctx_pin = _make_ctx(tmp_path / "dnspin", webhook_config=cfg_pin)
    res_pin = emit_configured_webhooks(ctx=ctx_pin, scan_result=scan, scanner_input=Path("scan.nessus"), output_paths={})
    assert res_pin == {"sent": 1, "failed": 0, "spooled": 0, "skipped": 0}
    assert captured_conn["trust_env"] is False
    assert captured_conn["pinned_ip"] == "93.184.216.34"
    assert captured_conn["dns_calls"] == 1
