# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

from __future__ import annotations

import errno
import json
import math
import os
import stat
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import TYPE_CHECKING, Any
from ruamel.yaml import YAML
from ruamel.yaml.error import YAMLError

if TYPE_CHECKING:
    from vulnparse_pin.core.classes.dataclass import RunContext
    from vulnparse_pin.core.apppaths import AppPaths


@dataclass(frozen=True)
class ConfigFileSet:
    """
    Represents discovered and provisioned config file locations.
    """
    global_yaml: Path
    scoring_json: Path
    topn_json: Path


@dataclass(frozen=True)
class RawConfigPayloads:
    """
    Represents raw parsed config payloads before validation.
    """
    global_config: dict
    scoring_config: dict
    topn_config: dict


class ConfigSource:
    """
    Config source adapter: handles file discovery, provisioning, and reading.
    """

    @staticmethod
    def _ensure_default_file(dst: Path, resource_name: str) -> None:
        from vulnparse_pin.core.apppaths import _assert_no_symlink_components

        safe_dst = _assert_no_symlink_components(dst, label=f"Config file ({resource_name})")
        try:
            st = os.lstat(safe_dst)
        except FileNotFoundError:
            st = None
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink loop for config file: {safe_dst}") from exc
            raise ValueError(f"Unable to inspect config file {safe_dst}: {exc}") from exc

        if st is not None:
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Refusing symlink config file: {safe_dst}")
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(f"Refusing non-regular config file: {safe_dst}")
            return

        default_bytes = resources.files("vulnparse_pin.resources").joinpath(resource_name).read_bytes()
        open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(safe_dst), open_flags, 0o600)
        except FileExistsError:
            try:
                st_after = os.lstat(safe_dst)
            except OSError as exc:
                raise ValueError(f"Unable to inspect config file {safe_dst}: {exc}") from exc
            if stat.S_ISLNK(st_after.st_mode):
                raise ValueError(f"Refusing symlink config file: {safe_dst}")
            if not stat.S_ISREG(st_after.st_mode):
                raise ValueError(f"Refusing non-regular config file: {safe_dst}")
            return
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError(f"Refusing symlink config file: {safe_dst}") from exc
            raise

        fd_owned = True
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode):
                raise ValueError(f"Refusing non-regular config file: {safe_dst}")
            if os.name == "posix" and hasattr(os, "fchmod"):
                os.fchmod(fd, 0o600)
            fh = os.fdopen(fd, "wb")
            fd_owned = False
            with fh:
                fh.write(default_bytes)
                fh.flush()
        except BaseException:
            if fd_owned:
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

    @staticmethod
    def ensure_files(paths: "AppPaths") -> ConfigFileSet:
        """
        Ensure config files exist in the writable config dir.
        If missing, atomically copy from package resource defaults rejecting symlinks.
        Returns ConfigFileSet with file paths.
        """
        paths.ensure_dirs()
        dst_yaml = paths.config_path_yaml()
        dst_scoring = paths.config_path_scoring()
        dst_topn = paths.config_path_topn()

        ConfigSource._ensure_default_file(dst_yaml, "config.yaml")
        ConfigSource._ensure_default_file(dst_scoring, "scoring.json")
        ConfigSource._ensure_default_file(dst_topn, "tn_triage.json")

        return ConfigFileSet(
            global_yaml=dst_yaml,
            scoring_json=dst_scoring,
            topn_json=dst_topn,
        )

    @staticmethod
    def _reject_nonfinite(value: Any, *, path: str) -> None:
        if isinstance(value, float) and not math.isfinite(value):
            raise RuntimeError(f"Configuration value at {path} must be a finite number (got {value}).")
        if isinstance(value, dict):
            for k, v in value.items():
                ConfigSource._reject_nonfinite(v, path=f"{path}.{k}")
        elif isinstance(value, (list, tuple)):
            for idx, item in enumerate(value):
                ConfigSource._reject_nonfinite(item, path=f"{path}[{idx}]")

    @staticmethod
    def _reject_json_constant(token: str) -> Any:
        raise ValueError(f"Non-standard non-finite JSON constant '{token}' is not allowed in config files.")

    @staticmethod
    def read_payloads(ctx: "RunContext", files: ConfigFileSet) -> RawConfigPayloads:
        """
        Read and parse config payloads from files.
        Returns RawConfigPayloads with parsed dicts.
        Raises RuntimeError on parse failures or invalid top-level types.
        """
        yaml = YAML(typ="safe", pure=True)
        try:
            with ctx.pfh.open_for_read(files.global_yaml, mode="r", label="Global Config (YAML)") as r:
                cfg_yaml = yaml.load(r)
        except (TypeError, ValueError, YAMLError) as e:
            raise RuntimeError("Could not parse yaml file.") from e

        if not isinstance(cfg_yaml, dict):
            raise RuntimeError("Global config must be an object/mapping at top-level.")
        ConfigSource._reject_nonfinite(cfg_yaml, path="config.yaml")

        try:
            with ctx.pfh.open_for_read(files.scoring_json, mode="r", label="Scoring Config (JSON)") as r:
                cfg_json = json.load(r, parse_constant=ConfigSource._reject_json_constant)
        except (json.JSONDecodeError, TypeError, ValueError) as e:
            raise RuntimeError("Could not load json config file.") from e

        if not isinstance(cfg_json, dict):
            raise RuntimeError("Scoring config must be an object at top-level.")
        ConfigSource._reject_nonfinite(cfg_json, path="scoring.json")

        try:
            with ctx.pfh.open_for_read(files.topn_json, mode="r", label="TopN Config (JSON)") as r:
                cfg_topn = json.load(r, parse_constant=ConfigSource._reject_json_constant)
        except (json.JSONDecodeError, TypeError, ValueError) as e:
            raise RuntimeError("Could not load json config file.") from e

        if not isinstance(cfg_topn, dict):
            raise RuntimeError("TopN config must be an object at top-level.")
        ConfigSource._reject_nonfinite(cfg_topn, path="tn_triage.json")

        return RawConfigPayloads(
            global_config=cfg_yaml,
            scoring_config=cfg_json,
            topn_config=cfg_topn,
        )

    @staticmethod
    def load_packaged_defaults() -> RawConfigPayloads:
        """Load packaged v2 default configuration payloads."""
        yaml = YAML(typ="safe", pure=True)
        res_pkg = resources.files("vulnparse_pin.resources")
        cfg_yaml = yaml.load(res_pkg.joinpath("config.yaml").read_text(encoding="utf-8"))
        cfg_json = json.loads(res_pkg.joinpath("scoring.json").read_text(encoding="utf-8"))
        cfg_topn = json.loads(res_pkg.joinpath("tn_triage.json").read_text(encoding="utf-8"))
        return RawConfigPayloads(
            global_config=cfg_yaml,
            scoring_config=cfg_json,
            topn_config=cfg_topn,
        )
