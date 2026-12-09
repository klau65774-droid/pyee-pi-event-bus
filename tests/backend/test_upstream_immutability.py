"""Verify cryptographic immutability and isolated loading of pinned unmodified jfhbrook/pyee."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from pi_event_bus import upstream_bridge
from pi_event_bus.errors import UpstreamBaselineError
from pi_event_bus.upstream_bridge import (
    load_unmodified_pyee,
    probe_upstream_event_spec,
    resolve_upstream_dir,
    verify_upstream_provenance,
)


def test_upstream_provenance_verified_20_files_zero_pyc() -> None:
    prov = verify_upstream_provenance()
    assert prov.verified is True
    assert prov.file_count == 20
    assert prov.total_bytes == 89036
    assert prov.license == "MIT"
    assert prov.owner_type == "User"
    assert prov.commit == "3ce201ace9dd09955e77b7c8d3267428a25395fe"
    root, _ = resolve_upstream_dir()
    assert list(root.rglob("*.pyc")) == []
    assert list(root.rglob("__pycache__")) == []


def test_isolated_loader_does_not_pollute_sys_path_or_flags() -> None:
    before_path = list(sys.path)
    before_flag = sys.dont_write_bytecode
    mod = load_unmodified_pyee()
    assert hasattr(mod, "EventEmitter")
    assert hasattr(mod, "asyncio")
    assert list(sys.path) == before_path
    assert sys.dont_write_bytecode == before_flag


def test_upstream_event_spec_probe_exposes_pi_4b_gaps() -> None:
    spec = (
        b"asyncapi: 3.0.0\ninfo:\n  title: Streetlights\n  version: 1.0.0\n"
        b"channels:\n  light/measured:\n    address: light/measured\n"
    )
    res = probe_upstream_event_spec(spec)
    assert res.supported is False
    assert res.channel_count == 1
    assert "basic_emit_on" in res.supported_features
    assert "priority_lanes" in res.unsupported_features
    assert "thermal_shedding" in res.unsupported_features
    assert "wal_journal" in res.unsupported_features


def test_cold_concurrent_loader_preserves_ambient_module_identity() -> None:
    code = """
import asyncio
import sys
from concurrent.futures import ThreadPoolExecutor
from types import ModuleType

from pi_event_bus.upstream_bridge import load_unmodified_pyee

ambient = ModuleType('pyee')
ambient_base = ModuleType('pyee.base')
sys.modules['pyee'] = ambient
sys.modules['pyee.base'] = ambient_base
path_before = list(sys.path)
flags_before = sys.dont_write_bytecode

with ThreadPoolExecutor(max_workers=8) as executor:
    loaded = list(executor.map(lambda _: load_unmodified_pyee(), range(32)))

first = loaded[0]
assert all(mod is first for mod in loaded)
assert first is not ambient
assert first.base is not ambient_base
assert sys.modules['pyee'] is ambient
assert sys.modules['pyee.base'] is ambient_base
assert sys.path == path_before
assert sys.dont_write_bytecode is flags_before

ee = first.asyncio.AsyncIOEventEmitter()
seen = []

@ee.on('ping')
async def on_ping(val):
    seen.append(val)

async def main():
    ee.emit('ping', 'ok')
    await asyncio.sleep(0)

asyncio.run(main())
assert seen == ['ok']
"""
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "backend")
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-B", "-c", code],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
        env=env,
    )
    assert result.returncode == 0, result.stderr


def test_pinned_manifest_digest_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(upstream_bridge, "_PINNED_META_SHA256", "0" * 64)
    with pytest.raises(UpstreamBaselineError, match="digest mismatch"):
        verify_upstream_provenance()


def test_wheel_resolution_prefers_embedded_baseline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    package_dir = tmp_path / "package"
    bundled = package_dir / "_bundled_upstream"
    bundled.mkdir(parents=True)
    adjacent = tmp_path / "upstream_baseline"
    adjacent.mkdir()
    (adjacent / "UPSTREAM_META.json").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(upstream_bridge, "__file__", str(package_dir / "upstream_bridge.py"))
    assert resolve_upstream_dir() == (bundled.resolve(), "wheel")
    with pytest.raises(UpstreamBaselineError, match="read pinned"):
        verify_upstream_provenance()
    _ = asyncio


def test_metadata_other_than_files_is_also_pinned(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    source, _ = resolve_upstream_dir()
    copy = tmp_path / "snapshot"
    shutil.copytree(source, copy)
    meta = copy / "UPSTREAM_META.json"
    altered = json.loads(meta.read_bytes())
    altered["upstream_license"] = "changed"
    meta.write_text(json.dumps(altered), encoding="utf-8")
    monkeypatch.setattr(upstream_bridge, "resolve_upstream_dir", lambda: (copy, "checkout"))
    with pytest.raises(UpstreamBaselineError, match="metadata file digest mismatch"):
        verify_upstream_provenance()


def test_cold_loader_does_not_write_bytecode_without_b_flag(tmp_path: Path) -> None:
    source, _ = resolve_upstream_dir()
    copy = tmp_path / "snapshot"
    shutil.copytree(source, copy)
    code = """
import sys
from pathlib import Path
from pi_event_bus import upstream_bridge
assert not sys.dont_write_bytecode
root = Path(sys.argv[1])
upstream_bridge.resolve_upstream_dir = lambda: (root, 'checkout')
assert hasattr(upstream_bridge.load_unmodified_pyee(), 'EventEmitter')
assert not list(root.rglob('*.pyc'))
assert not list(root.rglob('__pycache__'))
"""
    env = dict(os.environ)
    env.pop("PYTHONDONTWRITEBYTECODE", None)
    env.pop("PYTHONPYCACHEPREFIX", None)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[2] / "backend")
    result = subprocess.run(  # noqa: S603
        [sys.executable, "-c", code, str(copy)], capture_output=True, text=True,
        timeout=15, check=False, env=env,
    )
    assert result.returncode == 0, result.stderr
