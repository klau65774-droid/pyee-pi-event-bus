"""Cryptographic provenance check and isolated loader for unmodified jfhbrook/pyee."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from types import ModuleType
from typing import Any

import yaml

from .errors import UpstreamBaselineError

_PINNED_COMMIT = "3ce201ace9dd09955e77b7c8d3267428a25395fe"
_PINNED_LICENSE = "MIT"
_PINNED_OWNER_TYPE = "User"
_PINNED_REPO = "https://github.com/jfhbrook/pyee"
_PINNED_FILE_COUNT = 20
_PINNED_TOTAL_BYTES = 89036
_PINNED_META_SHA256 = "75c50edbe481e417f0a3f2eec390739103d8caec82cf307d9d1c757cbf15a9b0"
_PINNED_META_FILE_SHA256 = "172163b5c9472832c98e699a4298b90555e0315b1f7728be72e0bdbcdc54db48"
_ISOLATED_PREFIX = "_unmodified_pyee_baseline"
_LOAD_LOCK = threading.Lock()


@dataclass(frozen=True)
class UpstreamProvenance:
    """Verified cryptographic summary of the pinned upstream baseline."""

    verified: bool
    repo: str
    commit: str
    license: str
    owner_type: str
    file_count: int
    total_bytes: int
    meta_sha256: str
    root_mode: str


@dataclass(frozen=True)
class UpstreamSpecProbeResult:
    """Capability gap report of unmodified jfhbrook/pyee against AsyncAPI/edge policies."""

    supported: bool
    channel_count: int
    supported_features: tuple[str, ...]
    unsupported_features: tuple[str, ...]
    unexpected_error: str | None = None


def resolve_upstream_dir() -> tuple[Path, str]:
    """Resolve packaged _bundled_upstream (wheel) first, then checkout upstream_baseline."""
    pkg_dir = Path(__file__).resolve().parent
    bundled = pkg_dir / "_bundled_upstream"
    if bundled.is_dir():
        return bundled.resolve(), "wheel"
    checkout = pkg_dir.parent / "upstream_baseline"
    if checkout.is_dir():
        return checkout.resolve(), "checkout"
    raise UpstreamBaselineError("Unable to locate pinned upstream baseline directory")


def verify_upstream_provenance() -> UpstreamProvenance:
    """Verify every pinned file's byte length, SHA-256, Git blob SHA-1, and 0 .pyc files."""
    root, root_mode = resolve_upstream_dir()
    meta_path = root / "UPSTREAM_META.json"
    if not meta_path.is_file():
        raise UpstreamBaselineError(f"Failed to read pinned UPSTREAM_META.json in {root_mode} mode")

    if list(root.rglob("*.pyc")) or list(root.rglob("__pycache__")):
        raise UpstreamBaselineError("Bytecode artifacts found inside immutable upstream_baseline")

    meta_bytes = meta_path.read_bytes()
    if hashlib.sha256(meta_bytes).hexdigest() != _PINNED_META_FILE_SHA256:
        raise UpstreamBaselineError("Upstream metadata file digest mismatch")
    raw_meta = json.loads(meta_bytes.decode("utf-8"))
    files_meta = raw_meta.get("files")
    if not isinstance(files_meta, dict) or len(files_meta) != _PINNED_FILE_COUNT:
        raise UpstreamBaselineError("Upstream file manifest count mismatch")

    canonical_json = json.dumps(files_meta, sort_keys=True, separators=(",", ":")).encode("utf-8")
    actual_meta_sha = hashlib.sha256(canonical_json).hexdigest()
    if actual_meta_sha != _PINNED_META_SHA256 or raw_meta.get("meta_sha256") != _PINNED_META_SHA256:
        raise UpstreamBaselineError("Upstream meta_sha256 digest mismatch")

    if raw_meta.get("upstream_commit") != _PINNED_COMMIT:
        raise UpstreamBaselineError("Upstream commit mismatch")

    total_bytes = 0
    for rel, expected in sorted(files_meta.items()):
        target = (root / rel).resolve()
        if not target.is_relative_to(root) or not target.is_file():
            raise UpstreamBaselineError(f"Missing pinned upstream file: {rel}")
        raw = target.read_bytes()
        if b"\r\n" in raw:
            raise UpstreamBaselineError(f"Non-LF line endings detected in {rel}")
        sha256 = hashlib.sha256(raw).hexdigest()
        blob_sha1 = hashlib.sha1(f"blob {len(raw)}\0".encode() + raw, usedforsecurity=False).hexdigest()
        if len(raw) != expected["bytes"] or sha256 != expected["sha256"] or blob_sha1 != expected["git_blob_sha1"]:
            raise UpstreamBaselineError(f"Cryptographic hash mismatch on upstream file: {rel}")
        total_bytes += len(raw)

    if total_bytes != _PINNED_TOTAL_BYTES:
        raise UpstreamBaselineError("Pinned upstream total byte count mismatch")

    return UpstreamProvenance(
        verified=True,
        repo=_PINNED_REPO,
        commit=_PINNED_COMMIT,
        license=_PINNED_LICENSE,
        owner_type=_PINNED_OWNER_TYPE,
        file_count=_PINNED_FILE_COUNT,
        total_bytes=total_bytes,
        meta_sha256=actual_meta_sha,
        root_mode=root_mode,
    )


def _rewrite_pyee_imports(source: str) -> str:
    """Bind internal `from pyee...` imports inside the isolated module namespace."""
    lines: list[str] = []
    for line in source.splitlines(keepends=True):
        stripped = line.lstrip()
        indent = line[: len(line) - len(stripped)]
        if stripped.startswith("from pyee."):
            lines.append(f"{indent}from {_ISOLATED_PREFIX}.{stripped[len('from pyee.'):]}")
        elif stripped.startswith("from pyee "):
            lines.append(f"{indent}from {_ISOLATED_PREFIX} {stripped[len('from pyee '):]}")
        elif stripped.startswith("import pyee."):
            lines.append(f"{indent}import {_ISOLATED_PREFIX}.{stripped[len('import pyee.'):]}")
        else:
            lines.append(line)
    return "".join(lines)


def _load_isolated_submodule(name: str, file_path: Path, is_package: bool = False) -> ModuleType:
    existing = sys.modules.get(name)
    if existing is not None:
        return existing
    spec = importlib.util.spec_from_file_location(
        name,
        file_path,
        submodule_search_locations=[str(file_path.parent)] if is_package else None,
    )
    if spec is None:
        raise UpstreamBaselineError(f"Cannot build module spec for {name}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    try:
        if is_package:
            # Preload the package's dependency with our source loader. Otherwise
            # executing __init__ invokes Python's default importer, which can
            # write a bytecode cache into the immutable upstream directory.
            module.__dict__["base"] = _load_isolated_submodule(f"{name}.base", file_path.parent / "base.py")
        src = _rewrite_pyee_imports(file_path.read_text(encoding="utf-8"))
        code = compile(src, str(file_path), "exec", dont_inherit=True)
        exec(code, module.__dict__)  # noqa: S102
    except Exception:
        sys.modules.pop(name, None)
        if is_package:
            sys.modules.pop(f"{name}.base", None)
        raise
    return module


def load_unmodified_pyee() -> ModuleType:
    """Thread-safely load unmodified jfhbrook/pyee without altering sys.path or ambient pyee."""
    with _LOAD_LOCK:
        cached = sys.modules.get(_ISOLATED_PREFIX)
        if cached is not None and hasattr(cached, "EventEmitter"):
            return cached
        prov = verify_upstream_provenance()
        if not prov.verified:
            raise UpstreamBaselineError("Upstream provenance not verified")
        root, _ = resolve_upstream_dir()
        pkg_dir = root / "pyee"
        pkg = _load_isolated_submodule(_ISOLATED_PREFIX, pkg_dir / "__init__.py", is_package=True)
        for sub in ("base", "cls", "asyncio", "executor", "uplift"):
            sub_mod = _load_isolated_submodule(f"{_ISOLATED_PREFIX}.{sub}", pkg_dir / f"{sub}.py")
            setattr(pkg, sub, sub_mod)
        return pkg


def probe_upstream_event_spec(raw: bytes) -> UpstreamSpecProbeResult:
    """Evaluate what an AsyncAPI / edge event-bus specification requires vs unmodified pyee."""
    try:
        doc: Any = yaml.safe_load(raw.decode("utf-8"))
    except Exception as exc:
        return UpstreamSpecProbeResult(
            supported=False,
            channel_count=0,
            supported_features=(),
            unsupported_features=("valid_yaml_spec",),
            unexpected_error=type(exc).__name__,
        )

    if not isinstance(doc, dict) or ("asyncapi" not in doc and "channels" not in doc and "events" not in doc):
        return UpstreamSpecProbeResult(
            supported=False,
            channel_count=0,
            supported_features=(),
            unsupported_features=("asyncapi_envelope",),
        )

    channels = doc.get("channels")
    channel_count = len(channels) if isinstance(channels, dict) else 0
    unsupported: list[str] = []
    if "channels" in doc:
        unsupported.extend(
            [
                "priority_lanes",
                "ram_4gb_backpressure",
                "thermal_shedding",
                "wal_journal",
                "rfc8259_admission",
                "listener_timeout_isolation",
            ]
        )
    if isinstance(doc.get("components"), dict) and "securitySchemes" in doc["components"]:
        unsupported.append("credential_redaction")

    return UpstreamSpecProbeResult(
        supported=not unsupported,
        channel_count=channel_count,
        supported_features=("basic_emit_on",),
        unsupported_features=tuple(dict.fromkeys(unsupported)),
    )
