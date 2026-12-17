# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Fail-closed signed ML model artifact registry and optional ONNX hook."""

from __future__ import annotations

import contextlib
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import hmac
from importlib import resources
import json
import os
from pathlib import Path
import stat
from typing import Any, Dict, List, Optional, Tuple, Union

from vulnparse_pin.ml.calibration import _require_finite_float
from vulnparse_pin.storage.db import _check_no_symlinks_or_loops, open_for_write_non_pfh

MAX_MODEL_ARTIFACT_BYTES = 2 * 1024 * 1024  # Strictly < 2 MB
MAX_SIGNATURE_ARTIFACT_BYTES = 64 * 1024
MAX_ONNX_ARTIFACT_BYTES = 64 * 1024 * 1024
MODEL_HMAC_ENV = "VP_MODEL_HMAC_KEY"
VALID_PROVIDERS = frozenset({"auto", "core", "onnx"})

_BUILTIN_MODEL_MAP: Dict[str, str] = {
    "aci": "aci_v3_core.json",
    "aci_v3_core": "aci_v3_core.json",
    "aci_v3": "aci_v3_core.json",
    "aci@3.0": "aci_v3_core.json",
    "pre_kev": "pre_kev_v1_core.json",
    "pre-kev": "pre_kev_v1_core.json",
    "pre_kev_v1_core": "pre_kev_v1_core.json",
    "pre_kev_v1": "pre_kev_v1_core.json",
    "pre_kev@1.0": "pre_kev_v1_core.json",
    "triage_archetype": "triage_archetype_v1_core.json",
    "triage-archetype": "triage_archetype_v1_core.json",
    "triage_archetype_v1_core": "triage_archetype_v1_core.json",
    "triage_archetype_v1": "triage_archetype_v1_core.json",
    "triage_archetype@1.0": "triage_archetype_v1_core.json",
}

BUILTIN_MODEL_CLI_ALIASES = frozenset(_BUILTIN_MODEL_MAP.keys())


def is_builtin_model_alias(model_id_or_path: Union[str, Path]) -> bool:
    """Return True if the supplied identifier matches a built-in model alias."""
    if isinstance(model_id_or_path, Path):
        return False
    return str(model_id_or_path or "").strip().lower() in BUILTIN_MODEL_CLI_ALIASES


class ModelIntegrityError(ValueError):
    """Raised when a model artifact or signature fails integrity verification."""


@dataclass(frozen=True)
class LoadedModelArtifact:
    """Verified signed ML model artifact with optional ONNX Runtime session."""

    model_id: str
    version: str
    task: str
    path: Path
    sha256: str
    size_bytes: int
    signature_mode: str
    provider: str
    payload: Dict[str, Any]
    onnx_session: Any = None
    onnx_path: Optional[Path] = None
    onnx_sha256: Optional[str] = None


def _reject_nan_constant(val: str) -> Any:
    raise ValueError(f"Invalid JSON numeric constant '{val}' in model artifact.")


def _resolve_hmac_secret(hmac_key: Optional[Union[str, bytes]]) -> Optional[bytes]:
    if hmac_key is not None:
        if isinstance(hmac_key, bytes):
            return hmac_key if hmac_key else None
        raw = str(hmac_key)
        return raw.encode("utf-8") if raw else None
    raw_env = os.getenv(MODEL_HMAC_ENV)
    return raw_env.encode("utf-8") if raw_env else None


def _read_verified_regular_bytes(
    target: Path,
    *,
    max_bytes: int,
    label: str,
) -> Tuple[bytes, os.stat_result]:
    raw_str = str(target)
    if "\x00" in raw_str or not raw_str.strip():
        raise ModelIntegrityError(f"Invalid {label} path.")

    try:
        _check_no_symlinks_or_loops(target, label=label)
    except ValueError as exc:
        raise ModelIntegrityError(str(exc)) from exc
    if not os.path.lexists(raw_str):
        raise FileNotFoundError(f"{label} does not exist: {target}")

    try:
        lst = os.lstat(raw_str)
    except OSError as exc:
        raise ModelIntegrityError(f"Failed to inspect {label} '{target}': {exc}") from exc

    if stat.S_ISLNK(lst.st_mode):
        raise ModelIntegrityError(f"Refusing symlink {label}: {target}")
    if not stat.S_ISREG(lst.st_mode):
        raise ModelIntegrityError(f"Refusing non-regular {label}: {target}")
    if os.name == "posix" and stat.S_ISREG(lst.st_mode) and int(getattr(lst, "st_nlink", 1)) > 1:
        raise ModelIntegrityError(
            f"Refusing hardlinked regular {label} (st_nlink={lst.st_nlink}): {target}"
        )
    if os.name != "nt" and bool(lst.st_mode & stat.S_IWOTH):
        raise ModelIntegrityError(f"Refusing world-writable {label}: {target}")
    if lst.st_size >= max_bytes:
        raise ModelIntegrityError(
            f"{label} '{target}' exceeds maximum size cap ({lst.st_size} >= {max_bytes} bytes)."
        )

    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    if hasattr(os, "O_NONBLOCK"):
        flags |= os.O_NONBLOCK

    try:
        fd = os.open(raw_str, flags)
    except OSError as exc:
        raise ModelIntegrityError(f"Unable to open {label} '{target}': {exc}") from exc

    fd_owned = True
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            raise ModelIntegrityError(f"Refusing non-regular {label}: {target}")
        if (fst.st_dev, fst.st_ino) != (lst.st_dev, lst.st_ino):
            raise ModelIntegrityError(
                f"Refusing {label} modified concurrently during open (TOCTOU): {target}"
            )
        if os.name == "posix" and stat.S_ISREG(fst.st_mode) and int(getattr(fst, "st_nlink", 1)) > 1:
            raise ModelIntegrityError(
                f"Refusing hardlinked regular {label} (st_nlink={fst.st_nlink}): {target}"
            )
        if os.name != "nt" and bool(fst.st_mode & stat.S_IWOTH):
            raise ModelIntegrityError(f"Refusing world-writable {label}: {target}")
        if fst.st_size >= max_bytes:
            raise ModelIntegrityError(
                f"{label} '{target}' exceeds maximum size cap ({fst.st_size} >= {max_bytes} bytes)."
            )
        fh = os.fdopen(fd, "rb")
        fd_owned = False
        with fh:
            data = fh.read(max_bytes + 1)
    except BaseException:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        raise

    if len(data) >= max_bytes:
        raise ModelIntegrityError(
            f"{label} '{target}' exceeds maximum size cap ({len(data)} >= {max_bytes} bytes)."
        )
    return data, fst


def _resolve_model_paths(
    model_id_or_path: Union[str, Path],
    stack: contextlib.ExitStack,
) -> Tuple[Path, Path]:
    if isinstance(model_id_or_path, Path):
        return model_id_or_path, Path(f"{model_id_or_path}.sig.json")
    raw = str(model_id_or_path or "").strip()
    if not raw or "\x00" in raw:
        raise ModelIntegrityError("Model identifier or path must be a non-empty string without NUL bytes.")
    builtin_name = _BUILTIN_MODEL_MAP.get(raw.lower())
    if builtin_name is not None:
        pkg_dir = resources.files("vulnparse_pin.resources.models")
        model_ref = pkg_dir.joinpath(builtin_name)
        sig_ref = pkg_dir.joinpath(f"{builtin_name}.sig.json")
        candidate = Path(str(model_ref))
        if os.path.lexists(str(candidate)):
            return candidate, Path(f"{candidate}.sig.json")
        resolved_model = Path(stack.enter_context(resources.as_file(model_ref)))
        resolved_sig = Path(stack.enter_context(resources.as_file(sig_ref)))
        return resolved_model, resolved_sig
    model_p = Path(raw)
    return model_p, Path(f"{model_p}.sig.json")


def _resolve_model_path(model_id_or_path: Union[str, Path]) -> Path:
    if isinstance(model_id_or_path, Path):
        return model_id_or_path
    raw = str(model_id_or_path or "").strip()
    if not raw or "\x00" in raw:
        raise ModelIntegrityError("Model identifier or path must be a non-empty string without NUL bytes.")
    builtin_name = _BUILTIN_MODEL_MAP.get(raw.lower())
    if builtin_name is not None:
        ref = resources.files("vulnparse_pin.resources.models").joinpath(builtin_name)
        return Path(str(ref))
    return Path(raw)


def _verify_signature_payload(
    *,
    sig_data: Dict[str, Any],
    current_digest: str,
    secret: Optional[bytes],
    label: str,
) -> str:
    raw_mode = sig_data.get("mode")
    raw_digest = sig_data.get("digest")
    raw_sig = sig_data.get("signature")
    if not isinstance(raw_mode, str) or not isinstance(raw_digest, str) or not isinstance(raw_sig, str):
        raise ModelIntegrityError(
            f"{label} signature fields 'mode', 'digest', and 'signature' must be strings."
        )
    mode = raw_mode.strip().lower()
    expected_digest = raw_digest.strip().lower()
    expected_sig = raw_sig.strip().lower()

    if not expected_digest or not hmac.compare_digest(expected_digest, current_digest):
        raise ModelIntegrityError(f"{label} SHA-256 digest mismatch.")

    if secret is not None:
        if mode != "hmac-sha256":
            raise ModelIntegrityError(
                f"{label} requires hmac-sha256 signature when {MODEL_HMAC_ENV} is set (got '{mode or 'missing'}')."
            )
        current_sig = hmac.new(secret, current_digest.encode("utf-8"), hashlib.sha256).hexdigest()
    elif mode == "hmac-sha256":
        raise ModelIntegrityError(
            f"{label} uses hmac-sha256 signature, but {MODEL_HMAC_ENV} is not set."
        )
    elif mode == "sha256":
        current_sig = current_digest
    else:
        raise ModelIntegrityError(f"{label} has unsupported signature mode '{mode}'.")

    if not expected_sig or not hmac.compare_digest(expected_sig, current_sig):
        raise ModelIntegrityError(f"{label} signature verification failed.")
    return mode


def _validate_model_payload_schema(
    payload: Dict[str, Any],
    *,
    model_path: Path,
    require_weights: bool = True,
) -> Tuple[str, str, str]:
    raw_model_id = payload.get("model_id")
    if not isinstance(raw_model_id, str) or not raw_model_id.strip():
        raise ModelIntegrityError(
            f"ML model artifact '{model_path}' requires non-empty string 'model_id'."
        )
    raw_version = payload.get("version")
    if not isinstance(raw_version, str) or not raw_version.strip():
        raise ModelIntegrityError(
            f"ML model artifact '{model_path}' requires non-empty string 'version'."
        )
    raw_task = payload.get("task")
    if not isinstance(raw_task, str) or not raw_task.strip():
        raise ModelIntegrityError(
            f"ML model artifact '{model_path}' requires non-empty string 'task'."
        )

    if "schema_version" in payload and payload["schema_version"] is not None:
        sv = payload["schema_version"]
        if isinstance(sv, bool) or not isinstance(sv, int):
            raise ModelIntegrityError(
                f"ML model artifact '{model_path}' field 'schema_version' must be an integer."
            )

    raw_labels = payload.get("labels")
    raw_models = payload.get("models")
    if require_weights or raw_labels is not None or raw_models is not None:
        if not isinstance(raw_labels, list) or not raw_labels:
            raise ModelIntegrityError(
                f"ML model artifact '{model_path}' requires a non-empty list of string 'labels'."
            )
        labels_clean: List[str] = []
        for idx, lbl in enumerate(raw_labels):
            if not isinstance(lbl, str) or not lbl.strip():
                raise ModelIntegrityError(
                    f"ML model artifact '{model_path}' label at index {idx} must be a non-empty string."
                )
            labels_clean.append(lbl)

        if not isinstance(raw_models, dict):
            raise ModelIntegrityError(
                f"ML model artifact '{model_path}' requires dict 'models'."
            )
        for lbl in labels_clean:
            if lbl not in raw_models:
                raise ModelIntegrityError(
                    f"ML model artifact '{model_path}' is missing weight spec for label '{lbl}'."
                )
        for lbl, spec in raw_models.items():
            if not isinstance(lbl, str) or not lbl.strip():
                raise ModelIntegrityError(
                    f"ML model artifact '{model_path}' has invalid model label key {lbl!r}."
                )
            if not isinstance(spec, dict):
                raise ModelIntegrityError(
                    f"ML model artifact '{model_path}' spec for label '{lbl}' must be an object."
                )
            if "bias" in spec:
                try:
                    _require_finite_float(spec["bias"], name=f"models[{lbl!r}].bias")
                except ValueError as exc:
                    raise ModelIntegrityError(str(exc)) from exc
            if "platt" in spec:
                platt = spec["platt"]
                if not isinstance(platt, dict):
                    raise ModelIntegrityError(
                        f"ML model artifact '{model_path}' platt block for '{lbl}' must be an object."
                    )
                for pkey in ("a", "b"):
                    if pkey in platt:
                        try:
                            _require_finite_float(platt[pkey], name=f"models[{lbl!r}].platt.{pkey}")
                        except ValueError as exc:
                            raise ModelIntegrityError(str(exc)) from exc
            if "weights" in spec:
                weights = spec["weights"]
                if not isinstance(weights, dict):
                    raise ModelIntegrityError(
                        f"ML model artifact '{model_path}' weights for '{lbl}' must be an object."
                    )
                for wk, wv in weights.items():
                    if not isinstance(wk, str) or not wk:
                        raise ModelIntegrityError(
                            f"ML model artifact '{model_path}' weight key in '{lbl}' must be a non-empty string."
                        )
                    try:
                        _require_finite_float(wv, name=f"models[{lbl!r}].weights[{wk!r}]")
                    except ValueError as exc:
                        raise ModelIntegrityError(str(exc)) from exc

    if "onnx_vocab" in payload and payload["onnx_vocab"] is not None:
        ov = payload["onnx_vocab"]
        if not isinstance(ov, list) or not all(isinstance(x, str) and x for x in ov):
            raise ModelIntegrityError(
                f"ML model artifact '{model_path}' field 'onnx_vocab' must be a list of non-empty strings."
            )

    return raw_model_id.strip(), raw_version.strip(), raw_task.strip()


def _normalize_relative_onnx_ref(raw_ref: Any, *, field_label: str) -> str:
    if not isinstance(raw_ref, str) or not raw_ref.strip() or "\x00" in raw_ref:
        raise ModelIntegrityError(
            f"Companion {field_label} inside model metadata must be a non-empty relative string."
        )
    cleaned = raw_ref.strip()
    if "\\" in cleaned:
        raise ModelIntegrityError(
            f"Companion {field_label} inside model metadata must use POSIX relative path separators."
        )
    ref_p = Path(cleaned)
    if ref_p.is_absolute() or ref_p.drive or ref_p.root:
        raise ModelIntegrityError(f"Companion {field_label} inside model metadata must be relative.")
    if ".." in ref_p.parts or not ref_p.parts or ref_p.parts == (".",):
        raise ModelIntegrityError(f"Companion {field_label} must not traverse parent directories.")
    return ref_p.as_posix()


def _compute_onnx_manifest_hmac(
    *,
    key_bytes: bytes,
    model_id: str,
    version: str,
    json_digest: str,
    rel_onnx_posix: str,
    onnx_digest: str,
) -> str:
    payload_str = f"{model_id}:{version}:{json_digest}:{rel_onnx_posix}:{onnx_digest}"
    return hmac.new(key_bytes, payload_str.encode("utf-8"), hashlib.sha256).hexdigest()


def _load_optional_onnx_session(
    *,
    model_path: Path,
    model_id: str,
    version: str,
    expected_json_digest: str,
    model_payload: Dict[str, Any],
    sig_payload: Dict[str, Any],
    provider: str,
    onnx_path: Optional[Union[str, Path]],
    secret: Optional[bytes],
) -> Tuple[str, Any, Optional[Path], Optional[str]]:
    if provider == "core":
        return "core", None, None, None

    ort_mod: Any = None
    ort_available = False
    try:
        import onnxruntime as ort

        ort_mod = ort
        ort_available = True
    except ImportError:
        ort_available = False

    if provider == "onnx" and not ort_available:
        raise RuntimeError(
            "ML provider 'onnx' was requested, but 'onnxruntime' is not installed. "
            "Install optional extra 'vulnparse-pin[ml]' or configure ml.provider='auto'/'core'."
        )

    has_sig_onnx_path = "onnx_path" in sig_payload and sig_payload["onnx_path"] is not None
    has_sig_onnx_sha = "onnx_sha256" in sig_payload and sig_payload["onnx_sha256"] is not None
    has_sig_onnx_sig = "onnx_signature" in sig_payload and sig_payload["onnx_signature"] is not None
    has_model_onnx_path = "onnx_path" in model_payload and model_payload["onnx_path"] is not None

    if has_sig_onnx_path != has_sig_onnx_sha:
        raise ModelIntegrityError(
            "Primary model signature must specify both 'onnx_path' and 'onnx_sha256' together."
        )
    if has_sig_onnx_sig and not (has_sig_onnx_path and has_sig_onnx_sha):
        raise ModelIntegrityError(
            "Primary model signature specifies 'onnx_signature' without 'onnx_path' and 'onnx_sha256'."
        )
    if has_sig_onnx_sig and secret is None:
        raise ModelIntegrityError(
            f"ML Model '{model_path.name}' uses 'onnx_signature', but {MODEL_HMAC_ENV} is not set."
        )

    sig_onnx_ref: Optional[str] = None
    if has_sig_onnx_path:
        sig_onnx_ref = _normalize_relative_onnx_ref(
            sig_payload["onnx_path"],
            field_label="onnx_path",
        )

    expected_onnx_sha = ""
    if has_sig_onnx_sha:
        raw_expected_onnx_sha = sig_payload["onnx_sha256"]
        if not isinstance(raw_expected_onnx_sha, str) or not raw_expected_onnx_sha.strip():
            raise ModelIntegrityError("Primary model signature 'onnx_sha256' must be a non-empty string.")
        expected_onnx_sha = raw_expected_onnx_sha.strip().lower()

    model_onnx_ref: Optional[str] = None
    if has_model_onnx_path:
        model_onnx_ref = _normalize_relative_onnx_ref(
            model_payload["onnx_path"],
            field_label="onnx_path",
        )

    onnx_manifest_declared = (
        has_sig_onnx_path or has_sig_onnx_sha or has_sig_onnx_sig or has_model_onnx_path
    )
    onnx_manifest_verified = False
    if secret is not None and onnx_manifest_declared:
        if sig_onnx_ref is None or not expected_onnx_sha:
            raise ModelIntegrityError(
                "ONNX manifest HMAC signature verification failed: "
                "primary model signature must bind 'onnx_path', 'onnx_sha256', and 'onnx_signature'."
            )
        raw_onnx_sig = sig_payload.get("onnx_signature")
        if not isinstance(raw_onnx_sig, str) or not raw_onnx_sig.strip():
            raise ModelIntegrityError(
                "ONNX manifest HMAC signature verification failed: missing or malformed 'onnx_signature'."
            )
        expected_onnx_sig = raw_onnx_sig.strip().lower()
        computed_onnx_sig = _compute_onnx_manifest_hmac(
            key_bytes=secret,
            model_id=model_id,
            version=version,
            json_digest=expected_json_digest,
            rel_onnx_posix=sig_onnx_ref,
            onnx_digest=expected_onnx_sha,
        )
        if not hmac.compare_digest(expected_onnx_sig, computed_onnx_sig):
            raise ModelIntegrityError("ONNX manifest HMAC signature verification failed.")
        onnx_manifest_verified = True

    if sig_onnx_ref is not None and model_onnx_ref is not None and sig_onnx_ref != model_onnx_ref:
        if not onnx_manifest_verified:
            raise ModelIntegrityError(
                "Primary model signature 'onnx_path' overrides a different model payload 'onnx_path' "
                "without a verified HMAC 'onnx_signature'."
            )

    candidate_onnx: Optional[Path] = None
    if onnx_path is not None:
        if secret is not None and not onnx_manifest_verified:
            raise ModelIntegrityError(
                "ONNX manifest HMAC signature verification failed: "
                "primary model signature lacks valid 'onnx_signature'."
            )
        candidate_onnx = Path(onnx_path)
    elif sig_onnx_ref is not None:
        candidate_onnx = model_path.parent / Path(sig_onnx_ref)
    elif model_onnx_ref is not None:
        candidate_onnx = model_path.parent / Path(model_onnx_ref)
    else:
        default_companion = model_path.with_suffix(".onnx")
        if os.path.lexists(str(default_companion)):
            candidate_onnx = default_companion

    if candidate_onnx is None or not os.path.lexists(str(candidate_onnx)):
        if provider == "onnx":
            raise RuntimeError(
                f"ML provider 'onnx' was requested for '{model_path.name}', "
                "but no signed .onnx companion artifact was found."
            )
        return "core", None, None, None

    onnx_bytes, _ = _read_verified_regular_bytes(
        candidate_onnx,
        max_bytes=MAX_ONNX_ARTIFACT_BYTES,
        label="ONNX Model Artifact",
    )
    onnx_digest = hashlib.sha256(onnx_bytes).hexdigest()

    onnx_sig_path = Path(f"{candidate_onnx}.sig.json")
    if secret is not None and not onnx_manifest_verified:
        if provider == "onnx" or os.path.lexists(str(onnx_sig_path)):
            raise ModelIntegrityError(
                "ONNX manifest HMAC signature verification failed: "
                "companion ONNX artifact is not bound by primary model 'onnx_signature'."
            )
        return "core", None, None, None

    verified = False
    # Enforce primary signature's onnx_sha256 UNCONDITIONALLY whenever present,
    # even when a companion .onnx.sig.json sidecar also exists and validates.
    if expected_onnx_sha:
        if not hmac.compare_digest(expected_onnx_sha, onnx_digest):
            raise ModelIntegrityError("ONNX companion SHA-256 digest mismatch.")
        verified = True

    if os.path.lexists(str(onnx_sig_path)):
        sig_raw, _ = _read_verified_regular_bytes(
            onnx_sig_path,
            max_bytes=MAX_SIGNATURE_ARTIFACT_BYTES,
            label="ONNX Model Signature",
        )
        try:
            onnx_sig_data = json.loads(sig_raw.decode("utf-8"), parse_constant=_reject_nan_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ModelIntegrityError(f"Invalid ONNX signature JSON '{onnx_sig_path}': {exc}") from exc
        if not isinstance(onnx_sig_data, dict):
            raise ModelIntegrityError("ONNX signature payload must be a JSON object.")
        _verify_signature_payload(
            sig_data=onnx_sig_data,
            current_digest=onnx_digest,
            secret=secret,
            label="ONNX Model Artifact",
        )
        if secret is None or onnx_manifest_verified:
            verified = True

    if not verified:
        if provider == "onnx":
            raise ModelIntegrityError(
                f"ONNX companion model '{candidate_onnx.name}' lacks a valid signature or onnx_sha256."
            )
        return "core", None, None, None

    if not ort_available:
        return "core", None, None, None

    # Pass verified in-memory bytes to InferenceSession to eliminate post-hash TOCTOU re-open.
    session = ort_mod.InferenceSession(onnx_bytes, providers=["CPUExecutionProvider"])
    return "onnx", session, candidate_onnx, f"sha256:{onnx_digest}"


def load_signed_model(
    model_id_or_path: Union[str, Path],
    *,
    provider: str = "auto",
    hmac_key: Optional[Union[str, bytes]] = None,
    onnx_path: Optional[Union[str, Path]] = None,
    expected_task: Optional[str] = None,
) -> LoadedModelArtifact:
    """
    Fail-closed loader for signed VulnParse-Pin ML model artifacts.

    Enforces:
      - < 2 MB size cap on model JSON weights
      - symlink & non-regular file rejection via os.lstat + O_NOFOLLOW
      - .sig.json SHA-256 verification and mandatory hmac-sha256 when VP_MODEL_HMAC_KEY is set
      - optional onnxruntime (CPUExecutionProvider) hook with clean fallback in 'auto' mode
    """
    norm_provider = str(provider or "auto").strip().lower()
    if norm_provider not in VALID_PROVIDERS:
        raise ValueError(f"Unsupported ML provider '{provider}'. Expected one of {sorted(VALID_PROVIDERS)}.")

    with contextlib.ExitStack() as stack:
        model_path, sig_path = _resolve_model_paths(model_id_or_path, stack)
        raw_bytes, fst = _read_verified_regular_bytes(
            model_path,
            max_bytes=MAX_MODEL_ARTIFACT_BYTES,
            label="ML Model Artifact",
        )
        current_digest = hashlib.sha256(raw_bytes).hexdigest()

        sig_bytes, _ = _read_verified_regular_bytes(
            sig_path,
            max_bytes=MAX_SIGNATURE_ARTIFACT_BYTES,
            label="ML Model Signature",
        )

        try:
            sig_payload = json.loads(sig_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ModelIntegrityError(f"Invalid ML model signature JSON '{sig_path}': {exc}") from exc
        if not isinstance(sig_payload, dict):
            raise ModelIntegrityError(f"ML model signature '{sig_path}' must be a JSON object.")

        secret = _resolve_hmac_secret(hmac_key)
        sig_mode = _verify_signature_payload(
            sig_data=sig_payload,
            current_digest=current_digest,
            secret=secret,
            label=f"ML Model '{model_path.name}'",
        )

        try:
            payload = json.loads(raw_bytes.decode("utf-8"), parse_constant=_reject_nan_constant)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            raise ModelIntegrityError(f"Invalid ML model JSON '{model_path}': {exc}") from exc
        if not isinstance(payload, dict):
            raise ModelIntegrityError(f"ML model artifact '{model_path}' must be a JSON object.")

        model_id, version, task = _validate_model_payload_schema(
            payload,
            model_path=model_path,
            require_weights=True,
        )
        if expected_task is not None and task != expected_task:
            raise ModelIntegrityError(
                f"ML model '{model_id}' task '{task}' does not match expected task '{expected_task}'."
            )

        eff_provider, onnx_session, resolved_onnx_path, onnx_sha = _load_optional_onnx_session(
            model_path=model_path,
            model_id=model_id,
            version=version,
            expected_json_digest=current_digest,
            model_payload=payload,
            sig_payload=sig_payload,
            provider=norm_provider,
            onnx_path=onnx_path,
            secret=secret,
        )

        return LoadedModelArtifact(
            model_id=model_id,
            version=version,
            task=task,
            path=model_path,
            sha256=f"sha256:{current_digest}",
            size_bytes=int(fst.st_size),
            signature_mode=sig_mode,
            provider=eff_provider,
            payload=payload,
            onnx_session=onnx_session,
            onnx_path=resolved_onnx_path,
            onnx_sha256=onnx_sha,
        )


def write_signed_model_artifact(
    path: Union[str, Path],
    payload: Dict[str, Any],
    *,
    hmac_key: Optional[Union[str, bytes]] = None,
    onnx_path: Optional[Union[str, Path]] = None,
) -> Path:
    """
    Atomically write a signed ML model artifact and its `.sig.json` sidecar with 0o600 POSIX permissions.
    """
    if not isinstance(payload, dict):
        raise ValueError("Model payload must be a JSON-serializable dict.")
    target = Path(path)
    model_id, version, _ = _validate_model_payload_schema(
        payload,
        model_path=target,
        require_weights=False,
    )
    serialized = json.dumps(payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True) + "\n"
    encoded = serialized.encode("utf-8")
    if len(encoded) >= MAX_MODEL_ARTIFACT_BYTES:
        raise ValueError(
            f"Model artifact '{target.name}' size {len(encoded)} bytes exceeds cap (< {MAX_MODEL_ARTIFACT_BYTES})."
        )

    digest = hashlib.sha256(encoded).hexdigest()
    secret = _resolve_hmac_secret(hmac_key)
    sig_mode = "sha256"
    sig_value = digest
    if secret is not None:
        sig_mode = "hmac-sha256"
        sig_value = hmac.new(secret, digest.encode("utf-8"), hashlib.sha256).hexdigest()

    sig_payload: Dict[str, Any] = {
        "schema": 1,
        "model_id": model_id,
        "version": version,
        "mode": sig_mode,
        "digest": digest,
        "signature": sig_value,
        "updated_at": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }

    if onnx_path is not None:
        onnx_p = Path(onnx_path)
        try:
            _check_no_symlinks_or_loops(target, label="ML Model Artifact")
            _check_no_symlinks_or_loops(onnx_p, label="ONNX Model Artifact")
        except ValueError as exc:
            raise ModelIntegrityError(str(exc)) from exc
        target_dir_resolved = target.parent.resolve()
        onnx_resolved = onnx_p.resolve()
        try:
            rel_onnx = onnx_resolved.relative_to(target_dir_resolved)
        except ValueError as exc:
            raise ValueError(
                f"Companion ONNX artifact '{onnx_p}' must reside within model directory '{target.parent}'."
            ) from exc
        if not rel_onnx.parts or rel_onnx.parts == (".",) or ".." in rel_onnx.parts:
            raise ValueError(
                f"Companion ONNX artifact '{onnx_p}' must be a relative file path inside '{target.parent}'."
            )
        onnx_bytes, _ = _read_verified_regular_bytes(
            onnx_p,
            max_bytes=MAX_ONNX_ARTIFACT_BYTES,
            label="ONNX Model Artifact",
        )
        onnx_digest = hashlib.sha256(onnx_bytes).hexdigest()
        rel_onnx_posix = rel_onnx.as_posix()
        sig_payload["onnx_path"] = rel_onnx_posix
        sig_payload["onnx_sha256"] = onnx_digest
        if secret is not None:
            sig_payload["onnx_signature"] = _compute_onnx_manifest_hmac(
                key_bytes=secret,
                model_id=model_id,
                version=version,
                json_digest=digest,
                rel_onnx_posix=rel_onnx_posix,
                onnx_digest=onnx_digest,
            )

    sig_path = Path(f"{target}.sig.json")
    sig_text = json.dumps(sig_payload, indent=2, sort_keys=True, allow_nan=False, ensure_ascii=True) + "\n"

    with open_for_write_non_pfh(
        target,
        label="ML Model Artifact",
        encoding="utf-8",
        file_mode=0o600,
        dir_mode=0o700,
    ) as fh:
        fh.write(serialized)

    with open_for_write_non_pfh(
        sig_path,
        label="ML Model Signature",
        encoding="utf-8",
        file_mode=0o600,
        dir_mode=0o700,
    ) as fh:
        fh.write(sig_text)

    return target


def discover_signed_models_in_dir(
    model_dir: Union[str, Path],
    *,
    provider: str = "auto",
    hmac_key: Optional[Union[str, bytes]] = None,
    pfh: Optional[Any] = None,
) -> List[Dict[str, Any]]:
    """
    Validate and list signed ML model JSON artifacts inside `model_dir`,
    skipping `.sig.json` sidecars and recording integrity status per artifact.
    """
    target_dir = Path(model_dir).expanduser()
    if pfh is not None:
        target_dir = Path(pfh.ensure_readable_dir(target_dir, label="ML Model Directory"))
    else:
        _check_no_symlinks_or_loops(target_dir, label="ML Model Directory")
        if not target_dir.is_dir():
            raise FileNotFoundError(f"ML model directory does not exist: {target_dir}")

    discovered: List[Dict[str, Any]] = []
    for entry in sorted(target_dir.iterdir()):
        if not entry.name.endswith(".json") or entry.name.endswith(".sig.json"):
            continue
        try:
            if pfh is not None:
                entry = Path(pfh.ensure_readable_file(entry, label="ML Model Artifact", log=False))
            loaded = load_signed_model(entry, provider=provider, hmac_key=hmac_key)
            discovered.append(
                {
                    "model_id": loaded.model_id,
                    "version": loaded.version,
                    "task": loaded.task,
                    "path": str(loaded.path),
                    "sha256": loaded.sha256,
                    "size_bytes": loaded.size_bytes,
                    "signature_valid": True,
                    "signature_mode": loaded.signature_mode,
                    "provider": loaded.provider,
                    "onnx_sha256": loaded.onnx_sha256,
                }
            )
        except Exception as exc:
            discovered.append(
                {
                    "model_id": entry.stem,
                    "path": str(entry),
                    "signature_valid": False,
                    "error": str(exc),
                }
            )
    return discovered
