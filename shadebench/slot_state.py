"""Ownership checks for the ShadeNet client's persistent RLN slot state.

The upstream client (crates/shadenet/src/slot.rs, checked at v0.7.5 and c02e381) keeps one cursor
per identity in `<state>/shade-tree/rln-slots/<decimal key>.json`. Starting it on a fresh
directory inside an epoch reissues slot 0, reuses a nullifier and gets the member slashed. So a
benchmark may isolate Tor state, but must always hand the client its canonical slot directory.

This module only reads cursors. It never creates, repairs, copies or deletes them, never reads an
identity file, and refuses whenever ownership is unclear.

OPERATOR REQUIREMENT: one staked identity must only ever be used on one machine. Another machine
has its own cursor for the same secret, and nothing here can see it. The lock, the process scan
and the epoch wait only cover this machine; two machines proving in one epoch get the member
slashed.
"""

from __future__ import annotations

import json
import math
import os
import pathlib
import re
import stat
import subprocess
import time
from typing import Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

try:
    import fcntl
except ImportError:  # Windows: acquire() refuses
    fcntl = None  # type: ignore[assignment]

MAX_SLOT = 65_535
_PREFIXES = ("SHADENET_", "SHADE_TREE_")
_CURSOR_RE = re.compile(r"[0-9]+\.json")
_SLOT_KEY_RE = re.compile(r"0|[1-9][0-9]*")
# v0.7.0 and v0.7.1 name cursors by leaf, not commitment, so they can restart a member at slot 0.
MIN_CLIENT_VERSION = (0, 7, 2)
_VERSION_RE = re.compile(
    r"(?:shadenet|shade-tree) v?(\d+)\.(\d+)\.(\d+)(-[0-9A-Za-z.-]+)?(?:\+\S+)?(?: .*)?"
)
# config.toml is flat, so a key can only start a line. An escaped quoted key could hide a name.
_CONFIG_KEY_RE = re.compile(
    r"""\s*(?:"[^"]*\\|["']?(preopen_books|cache_dir)["']?\s*=\s*([^#]*))"""
)
_SPENDING_COMMANDS = {"proxy", "mcp", "fetch", "run", "egress"}
# `shade-tree` is also the Rust client's alias.
_JS_CLIENTS = {"shade-tree", "shade-tree-node", "shade-tree.mjs", "shade-tree-client.mjs", "shim.mjs"}
# Flags known not to affect identity, epoch, slot or listener. Anything else is refused.
_SAFE_FLAGS = {"--preopen": 0, "--circuit-per-tunnel": 0, "--region": 1, "--avoid-nodes": 1, "--network": 1}


class SlotStateError(RuntimeError):
    """Slot state is missing, ambiguous, corrupt or in use. Never start or continue past this."""


class Cursor(NamedTuple):
    epoch: int
    next_slot: int


def _env(environ: Mapping[str, str], name: str) -> Optional[str]:
    values = {environ[p + name] for p in _PREFIXES if p + name in environ}
    if len(values) > 1:
        raise SlotStateError(f"SHADENET_{name} and SHADE_TREE_{name} disagree")
    return values.pop() if values else None


def _absolute(raw: str, what: str) -> pathlib.Path:
    path = pathlib.Path(raw)
    if not path.is_absolute():
        raise SlotStateError(f"{what} is not an absolute path")
    return path.resolve()


def resolve_directory(environ: Mapping[str, str]) -> Tuple[pathlib.Path, List[pathlib.Path]]:
    """The directory the stock client would use, and the other places state could be."""
    if _env(environ, "SLOT_CURSOR") is not None:
        raise SlotStateError("SHADENET_SLOT_CURSOR overrides the canonical slot directory; unset it")
    found: List[pathlib.Path] = []
    configured = _env(environ, "SLOT_STATE_DIR")
    if configured is not None:
        configured = configured.strip()
        if configured.lower() in ("", "0", "off"):
            raise SlotStateError("SHADENET_SLOT_STATE_DIR cannot disable slot safety")
        found.append(_absolute(configured, "SHADENET_SLOT_STATE_DIR"))
    if environ.get("XDG_STATE_HOME"):
        found.append(_absolute(environ["XDG_STATE_HOME"], "XDG_STATE_HOME") / "shade-tree" / "rln-slots")
    if environ.get("HOME"):
        found.append(_absolute(environ["HOME"], "HOME") / ".local" / "state" / "shade-tree" / "rln-slots")
    if not found:
        raise SlotStateError("no slot state base directory is configured")
    found = [p.resolve() for p in found]
    return found[0], [p for p in dict.fromkeys(found) if p != found[0]]


def _read_cursor(path: pathlib.Path) -> Cursor:
    def unique(pairs):
        if len(dict(pairs)) != len(pairs):
            raise ValueError("duplicate key")
        return dict(pairs)

    try:
        # The client replaces this file by rename, which would detach a symlink from its target.
        if not stat.S_ISREG(path.lstat().st_mode):
            raise SlotStateError(f"slot cursor is not a regular file: {path}")
        doc = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique)
    except (OSError, ValueError) as exc:
        raise SlotStateError(f"slot cursor unreadable or corrupt: {path} ({type(exc).__name__})") from exc
    if not isinstance(doc, dict) or set(doc) != {"version", "epoch", "nextSlot"}:
        raise SlotStateError(f"slot cursor has an unknown shape: {path}")
    if any(type(v) is not int or v < 0 for v in doc.values()) or doc["version"] != 1 or doc["nextSlot"] > MAX_SLOT:
        raise SlotStateError(f"slot cursor has an unsupported version or value: {path}")
    return Cursor(doc["epoch"], doc["nextSlot"])


def read_cursors(directory: pathlib.Path) -> Dict[str, Cursor]:
    try:
        names = sorted(p.name for p in directory.iterdir())
    except FileNotFoundError:
        return {}
    except OSError as exc:
        raise SlotStateError(f"slot directory unreadable: {directory}") from exc
    return {n: _read_cursor(directory / n) for n in names if _CURSOR_RE.fullmatch(n)}


def check_extra_args(args: Sequence[str]) -> None:
    """Refuse client flags that could change identity, epoch, slot or listener."""
    i = 0
    while i < len(args):
        name, sep, _ = str(args[i]).partition("=")
        if name not in _SAFE_FLAGS or (sep and not _SAFE_FLAGS[name]):
            raise SlotStateError(f"client flag not allowed in a benchmark: {name}")
        step = 1 + (0 if sep else _SAFE_FLAGS[name])
        if i + step > len(args):
            raise SlotStateError(f"client flag needs a value: {name}")
        i += step


def check_client_version(text: Optional[str]) -> Tuple[int, int, int]:
    """Parse `shadenet --version`; refuse unknown versions and any below MIN_CLIENT_VERSION."""
    m = _VERSION_RE.fullmatch((text or "").strip())
    if not m:
        raise SlotStateError(f"cannot tell the ShadeNet client version from {text!r}")
    version = (int(m.group(1)), int(m.group(2)), int(m.group(3)))
    # A pre-release sorts before its release.
    if version < MIN_CLIENT_VERSION or (version == MIN_CLIENT_VERSION and m.group(4)):
        raise SlotStateError(
            f"ShadeNet client {text!r} is older than {'.'.join(map(str, MIN_CLIENT_VERSION))}; "
            "it can reissue slot 0"
        )
    return version


def check_client_config(environ: Mapping[str, str]) -> Optional[pathlib.Path]:
    """Refuse a client config.toml that spends proofs early or moves the cache out of isolation.

    Neither setting can be turned off by flag or environment. Returns the file checked, if any.
    """
    explicit = _env(environ, "CONFIG")
    if explicit is not None:
        path = pathlib.Path(explicit)
    elif environ.get("XDG_CONFIG_HOME"):
        path = pathlib.Path(environ["XDG_CONFIG_HOME"], "shadenet", "config.toml")
    elif environ.get("HOME"):
        path = pathlib.Path(environ["HOME"], ".config", "shadenet", "config.toml")
    else:
        return None
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        if explicit is None:
            return None
        raise SlotStateError(f"client config not found: {path}") from None
    except (OSError, ValueError) as exc:
        raise SlotStateError(f"client config unreadable: {path} ({type(exc).__name__})") from exc
    # A line scan, because Python 3.9 has no TOML parser. It can only be too strict.
    for line in text.splitlines():
        m = _CONFIG_KEY_RE.match(line)
        if m and not (m.group(1) == "preopen_books" and m.group(2).strip() == "false"):
            raise SlotStateError(f"remove {m.group(1) or 'the escaped key'} from {path} before benchmarking")
    return path


def list_processes() -> List[Tuple[int, str]]:
    try:
        p = subprocess.run(["ps", "-Ao", "pid=,args="], capture_output=True, text=True,
                           errors="replace", timeout=10)
    except (OSError, subprocess.SubprocessError) as exc:
        raise SlotStateError("cannot list processes to rule out another client") from exc
    rows = [line.split(None, 1) for line in p.stdout.splitlines() if line.strip()]
    if p.returncode != 0 or not rows:
        raise SlotStateError("cannot list processes to rule out another client")
    return [(int(r[0]), r[1] if len(r) > 1 else "") for r in rows]


def other_clients(binary: str, ignore: Sequence[int] = ()) -> List[int]:
    """PIDs of local processes that could be spending slots."""
    names = {"shadenet", os.path.basename(binary)}
    hits = []
    for pid, args in list_processes():
        if pid == os.getpid() or pid in ignore:
            continue
        words = args.split()
        heads = {os.path.basename(w) for w in words[:2]}  # second word covers wrappers
        # node may take options before the script, so look at every word for the JS clients.
        if {os.path.basename(w) for w in words} & _JS_CLIENTS or (heads & names and _SPENDING_COMMANDS & set(words[1:])):
            hits.append(pid)
    return hits


def _check_forward(old: Mapping[str, Cursor], new: Mapping[str, Cursor], when: str) -> None:
    for name, cursor in old.items():
        if name not in new:
            raise SlotStateError(f"slot cursor disappeared {when}: {name}")
        if new[name] < cursor:  # (epoch, next_slot) order
            raise SlotStateError(f"slot cursor moved backwards {when}: {name}")


class SlotRunGuard:
    """What this process has verified so far, carried from one lease to the next."""

    def __init__(self) -> None:
        self.directory: Optional[pathlib.Path] = None  # set by the first lease
        self.floor: Dict[str, Cursor] = {}  # cursors at the end of the last verified lease
        self.waited: Dict[Optional[str], float] = {}  # slot key -> seconds waited before first use

    def check(self, directory: pathlib.Path, cursors: Mapping[str, Cursor]) -> None:
        if self.directory is not None and directory != self.directory:
            raise SlotStateError(f"slot directory changed during the run: {self.directory} to {directory}")
        _check_forward(self.floor, cursors, "since the previous lease")


class SlotLease:
    """Exclusive use of the canonical slot directory for the lifetime of one client.

    The lock is `flock` on the directory itself: it adds no file to the client's state and the
    kernel drops it if this process dies. It only excludes other shadebench runs, hence the
    separate process scan for stock clients.
    """

    # Set when slot state looked wrong after a run. Callers may treat a failed start as one bad
    # sample and go on to the next node, so this process must not get another lease.
    failure: Optional[str] = None
    # Shared by every lease of the process. Only tests replace it.
    guard = SlotRunGuard()

    def __init__(
        self,
        directory: pathlib.Path,
        binary: str,
        allow_first_use: bool,
        slot_key: Optional[str] = None,
        non_spending: bool = False,
    ):
        self.directory = directory
        self.binary = binary
        self.allow_first_use = allow_first_use
        self.slot_key = slot_key
        self.non_spending = non_spending
        self.before: Dict[str, Cursor] = {}
        self._may_create = False
        self._fd: Optional[int] = None

    @classmethod
    def acquire(
        cls,
        environ: Mapping[str, str],
        isolated_dir: pathlib.Path,
        binary: str,
        slot_key: Optional[str] = None,
        allow_first_use: bool = False,
        allow_single_cursor: bool = False,
        non_spending: bool = False,
    ) -> "SlotLease":
        """`slot_key` is the public identity commitment (decimal) that names the cursor file.

        It is required, unless `allow_single_cursor` accepts whichever single cursor exists; then
        nothing ties the cursor to the identity the client loads. `allow_first_use` accepts a
        missing cursor, on the first lease of the process only. It is correct only for an identity
        that has never been used on any machine, which cannot be checked from here.
        """
        if cls.failure:
            raise SlotStateError(f"an earlier slot check failed: {cls.failure}")
        if fcntl is None:
            raise SlotStateError("slot leases need flock; unsupported on this platform")
        if slot_key is None and not allow_single_cursor:
            raise SlotStateError("a slot key (the identity commitment, in decimal) is required")
        if slot_key is not None and not _SLOT_KEY_RE.fullmatch(slot_key):
            raise SlotStateError("slot key is not a canonical decimal field element")
        directory, others = resolve_directory(environ)
        isolated = isolated_dir.resolve()
        if directory == isolated or isolated in directory.parents:
            raise SlotStateError("canonical slot directory is inside the benchmark's own state")
        others.append(isolated / "shade-tree" / "rln-slots")
        for other in others:
            if other != directory and read_cursors(other):
                raise SlotStateError(f"slot cursors also exist in {other}; cannot tell which is current")

        lease = cls(directory, binary, allow_first_use, slot_key, non_spending=non_spending)
        try:
            lease._lock()
            lease._preflight()
        except BaseException:
            lease.release()
            raise
        if not non_spending or lease.before:
            cls.guard.directory = directory
        return lease

    def _lock(self) -> None:
        try:
            self._fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        except FileNotFoundError as exc:
            hint = (
                f"for a brand-new identity create it first: mkdir -p -m 0700 '{self.directory}'"
                if self.allow_first_use else "the identity is either unused or its state is lost"
            )
            raise SlotStateError(f"slot directory does not exist: {self.directory}; {hint}") from exc
        except OSError as exc:
            raise SlotStateError(f"canonical slot directory unavailable: {self.directory}") from exc
        info = os.fstat(self._fd)
        if info.st_uid != os.geteuid() or info.st_mode & stat.S_IWOTH:
            raise SlotStateError(f"slot directory has another owner or is world-writable: {self.directory}")
        if not os.access(self.directory, os.W_OK | os.X_OK):
            raise SlotStateError(f"slot directory is not writable: {self.directory}")
        try:
            fcntl.flock(self._fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise SlotStateError("slot directory is leased by another shadebench run") from exc

    def _preflight(self) -> None:
        busy = [p.name for p in self.directory.iterdir() if p.name.endswith((".lock", ".lock.gc"))]
        if busy:
            raise SlotStateError(f"slot cursor is locked: {busy[0]}")
        self.check_concurrency()
        self.before = read_cursors(self.directory)
        self.guard.check(self.directory, self.before)
        if self.slot_key is not None:
            missing = f"{self.slot_key}.json" not in self.before
        else:
            if len(self.before) > 1:
                raise SlotStateError("several slot cursors exist; pass the identity's slot key")
            missing = not self.before
        if missing and not self.allow_first_use:
            raise SlotStateError("no cursor for this identity; it is either unused or its state is lost")
        if missing and self.guard.directory is not None:
            raise SlotStateError("no cursor for this identity, and first use only covers the first lease of a run")
        self._may_create = missing

    def check_concurrency(self, ignore: Sequence[int] = ()) -> None:
        pids = other_clients(self.binary, ignore)
        if pids:
            raise SlotStateError(f"another ShadeNet client is running (pid {pids[0]})")

    def wait_epoch(self, seconds: float) -> None:
        """Once per process and slot key, sit out a full epoch while holding the lease.

        A slot spent just before the lease (by a client that has exited, or whose cursor was lost)
        then belongs to an earlier epoch than anything the new client proves. `seconds` must
        exceed the network's epoch. Nothing may move while waiting.
        """
        if not math.isfinite(seconds) or seconds < 0:
            raise ValueError("epoch wait must be a non-negative number of seconds")
        if self.slot_key in self.guard.waited:
            return
        deadline = time.monotonic() + seconds
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                break
            time.sleep(left)
        self.check_concurrency()
        if read_cursors(self.directory) != self.before:
            raise SlotStateError("slot cursors changed during the epoch wait; another client is active")
        self.guard.waited[self.slot_key] = seconds

    def check_status(self, status: Mapping[str, object], epoch_waited: bool = True) -> None:
        """Compare what the running client reports with what the lease assumed.

        v0.7.5 does not report `identityCommitment`, so with it the identity stays unverified.
        """
        reported = status.get("identityCommitment")
        if reported is not None:
            names = [f"{self.slot_key}.json"] if self.slot_key is not None else list(self.before)
            if names and f"{reported}.json" not in names:
                raise SlotStateError("the client runs a different identity than the slot key names")
        epoch = status.get("epochSeconds")
        if epoch_waited and isinstance(epoch, (int, float)) and epoch > self.guard.waited.get(self.slot_key, 0.0):
            raise SlotStateError(f"the epoch is {epoch}s, longer than the wait before launch")

    def child_env(self) -> Dict[str, str]:
        """Pins the slot directory whatever XDG_STATE_HOME says. Equal values under both prefixes
        are accepted upstream; the JS client reads only the old one."""
        return {p + "SLOT_STATE_DIR": str(self.directory) for p in _PREFIXES}

    def verify(self) -> Dict[str, Cursor]:
        """Check that cursors only moved forward since the lease began."""
        after = read_cursors(self.directory)
        _check_forward(self.before, after, "during the lease")
        own = None if self.slot_key is None else f"{self.slot_key}.json"
        created = sorted(set(after) - set(self.before))
        if created and not (self._may_create and len(created) == 1 and own in (None, created[0])):
            raise SlotStateError(
                f"unexpected new slot cursor: {created[0]}. Either the client runs another identity than "
                "the slot key names, or it migrated an old leaf-named cursor to a commitment-named one; "
                "check which, then pass the identity commitment as the slot key"
            )
        moved = [n for n, old in self.before.items() if after[n] != old and own not in (None, n)]
        if moved:
            raise SlotStateError(f"the client advanced {moved[0]}, not the cursor of the slot key")
        if after:
            self.guard.directory = self.directory
        self.guard.floor = after
        return after

    def release(self) -> None:
        fd, self._fd = self._fd, None
        if fd is not None:
            os.close(fd)
