"""Provision only this project's isolated agy runtime; never print credentials."""

from __future__ import annotations

import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app.agy_host import (  # noqa: E402
    MIN_AGY_VERSION_TEXT,
    is_supported_agy_version,
    render_config,
)
from app.approval_model import MODEL, REASONING_EFFORT, read_token  # noqa: E402


def setup(root: Path = PROJECT_ROOT, *, auth_source: Path | None = None, binary: str | None = None):
    if auth_source is None and sys.platform == "darwin":
        auth_source = Path.home() / "Library" / "Keychains"
    binary = binary or os.environ.get("AGY_DECISION_BINARY") or shutil.which("agy")
    if not binary:
        raise ValueError("agy is unavailable")
    version = subprocess.run(
        [binary, "--version"], capture_output=True, text=True, check=True, timeout=10
    )
    if not is_supported_agy_version(version.stdout):
        raise ValueError("Unverified agy version")
    if auth_source is not None:
        if not auth_source.is_dir() or auth_source.is_symlink():
            raise ValueError("Existing macOS Keychains directory is unavailable")
        auth_source = auth_source.resolve()
    data = root / ".data"
    runtime = data / "model-runtime"
    home = runtime / "home"
    workspace = runtime / "workspace"
    for directory in (data, runtime, home, workspace):
        if directory.is_symlink():
            raise ValueError("Runtime directories must not be symlinks")
        directory.mkdir(mode=0o700, parents=True, exist_ok=True)
        directory.chmod(0o700)
    if any(workspace.iterdir()):
        raise ValueError("Model workspace must remain empty")
    if (home / ".gemini").exists():
        raise ValueError("Unexpected persistent agy state in isolated home")
    # Clean up legacy Codex config/auth links if migrating an existing runtime directory.
    for legacy in ("auth.json", "config.toml"):
        legacy_path = home / legacy
        if legacy_path.is_symlink() or legacy_path.is_file():
            legacy_path.unlink()
    if auth_source is not None:
        library = home / "Library"
        if library.is_symlink():
            raise ValueError("Runtime Library directory must not be a symlink")
        library.mkdir(mode=0o700, exist_ok=True)
        library.chmod(0o700)
        link = library / "Keychains"
        if link.is_symlink():
            if link.resolve() != auth_source:
                raise ValueError("Unexpected authentication source")
        elif link.exists():
            raise ValueError("Authentication path is already occupied")
        else:
            link.symlink_to(auth_source)
    config = home / "settings.json"
    if config.is_symlink():
        raise ValueError("Configuration must not be a symlink")
    config.write_text(render_config(), encoding="utf-8")
    config.chmod(0o600)
    token = data / "model-token"
    if token.is_symlink():
        raise ValueError("Token must not be a symlink")
    if not token.exists():
        with token.open("x", encoding="utf-8") as stream:
            stream.write(secrets.token_hex(32) + "\n")
    # The host parent directory remains 0700. Only this individual read-only file
    # is bind-mounted for the unprivileged Docker worker (uid 10001).
    token.chmod(0o644)
    read_token(token)
    return {"home": home, "workspace": workspace, "token_file": token, "binary": binary}


if __name__ == "__main__":
    try:
        setup()
    except (OSError, ValueError, subprocess.SubprocessError):
        raise SystemExit(
            f"模型配置失败：请确认 agy >= {MIN_AGY_VERSION_TEXT} (1.x) 已登录，且 .data/model-runtime 为本项目的独立目录。"
        ) from None
    print(f"已配置本项目的隔离模型服务：{MODEL} / {REASONING_EFFORT}；现有 Antigravity 登录仅供独立模型进程使用。")
    print("启动：.venv/bin/python -m app.agy_host")
