"""Which source produced a run, including uncommitted code."""

from __future__ import annotations

import hashlib
import os
import pathlib
import re
import shutil
import subprocess
from typing import Any, Dict, Optional

PACKAGE_DIR = pathlib.Path(__file__).resolve().parent


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _git(repo: pathlib.Path, *args: str) -> Optional[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env["GIT_OPTIONAL_LOCKS"] = "0"  # status must not touch the index
    try:
        p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True,
                           timeout=10, env=env)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.strip() if p.returncode == 0 else None


def source_provenance(package_dir: pathlib.Path = PACKAGE_DIR) -> Dict[str, Any]:
    """`source_sha256` covers the package's .py files as they are on disk, so a dirty tree or an
    installed copy is still identified. Git fields are None outside a checkout of this package."""
    h = hashlib.sha256()
    files = sorted(package_dir.rglob("*.py"), key=lambda p: p.relative_to(package_dir).as_posix())
    for path in files:
        h.update(f"{path.relative_to(package_dir).as_posix()}\0{sha256_file(path)}\n".encode())
    repo = package_dir.parent
    top = _git(repo, "rev-parse", "--show-toplevel")
    # An installed copy can sit inside some unrelated repository.
    ours = top is not None and pathlib.Path(top).resolve() == repo.resolve()
    status = _git(repo, "status", "--porcelain") if ours else None
    return {
        "source_sha256": h.hexdigest(),
        "source_files": len(files),
        "git_commit": _git(repo, "rev-parse", "HEAD") if ours else None,
        "git_dirty": None if status is None else bool(status),
    }


_PATH_CHARS = r"[^\s\"'<>,;:()=/]"
# Network URLs match first and are kept; anything else containing a home directory is a local path.
_LOCAL_PATH_RE = re.compile(
    r"(?P<url>\b(?!file:)[A-Za-z][A-Za-z0-9+.\-]*://[^\s\"'<>,;()]+)"
    r"|(?:file://)?" + _PATH_CHARS + r"*(?:/" + _PATH_CHARS + r"+)*?"
    r"/(?P<root>home|Users|root)/(?P<rest>[^\s\"'<>,;:()]*)"
)


def _local_path_name(m: "re.Match[str]") -> str:
    if m.group("url"):
        return m.group(0)
    parts = [p for p in m.group("rest").split("/") if p]
    # A bare home directory would otherwise reduce to the user name.
    if not parts or (len(parts) == 1 and m.group("root") != "root"):
        return "~"
    return parts[-1]


def strip_local_paths(value: Any) -> Any:
    """Recursively reduce local home/user paths to their basename for public JSON artifacts.

    Network URLs are kept as they are, even when their path has a `home` segment.
    """
    if isinstance(value, dict):
        return {strip_local_paths(k): strip_local_paths(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [strip_local_paths(v) for v in value]
    if isinstance(value, pathlib.PurePath):
        value = str(value)
    if isinstance(value, str):
        return _LOCAL_PATH_RE.sub(_local_path_name, value)
    return value


def binary_provenance(name: str) -> Dict[str, Optional[str]]:
    """Return executable basename and SHA-256 digest without leaking local absolute paths."""
    path = shutil.which(name)
    if not path and os.path.sep in name and os.path.exists(name):
        path = name
    base = os.path.basename(path or name) or None
    try:
        return {"name": base, "sha256": sha256_file(pathlib.Path(path)) if path else None}
    except OSError:
        return {"name": base, "sha256": None}
