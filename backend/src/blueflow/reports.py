"""Read-only access to the reports the UI may show (UI v2 T2, S8).

Only three kinds of file are ever served:

* ``evidence/<run>/<incident>/{evidence.json, notification.md, lessons.json}`` under the evidence root;
* ``eval/eval-<stamp>-<arm>.{md,json}`` under the evaluation root.

The path arrives from the browser, so it is checked three times: the text must
match a closed pattern (no ``..``, no absolute or drive paths, no separators other
than ``/``, ASCII only); the file is then resolved and must still lie inside its
root (a symlink that leads out is refused); and the content is read with a size cap.
Nothing here writes, renames or deletes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

MAX_REPORT_BYTES = 256 * 1024
MAX_PATH_CHARS = 300
MAX_LISTED = 300

_SEGMENT = r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}"
_EVIDENCE_FILES = {"evidence.json": "evidence", "notification.md": "notification", "lessons.json": "lessons"}
_EVIDENCE_PATH = re.compile(
    rf"evidence/(?P<run>{_SEGMENT})/(?P<incident>{_SEGMENT})/(?P<name>evidence\.json|notification\.md|lessons\.json)",
    re.ASCII,
)
_EVAL_NAME = r"eval-[A-Za-z0-9_-]{1,100}\.(?:md|json)"
_EVAL_PATH = re.compile(rf"eval/(?P<name>{_EVAL_NAME})", re.ASCII)
_EVAL_FILE = re.compile(_EVAL_NAME, re.ASCII)
_SEGMENT_RE = re.compile(_SEGMENT, re.ASCII)


class ReportError(ValueError):
    """The path is not a report this store serves, or the report does not exist."""


@dataclass(frozen=True)
class _Located:
    path: Path
    kind: str


class ReportStore:
    def __init__(self, evidence_root: Path, eval_root: Path):
        self._evidence = Path(evidence_root)
        self._eval = Path(eval_root)

    # --- listing ---------------------------------------------------------------------

    def list(self) -> list[dict[str, Any]]:
        """Every report file under the two roots, newest first (capped)."""
        found: list[tuple[float, dict[str, Any]]] = []
        for run in self._children(self._evidence):
            if not _SEGMENT_RE.fullmatch(run.name) or not run.is_dir():
                continue
            for incident in self._children(run):
                if not _SEGMENT_RE.fullmatch(incident.name) or not incident.is_dir():
                    continue
                for name in _EVIDENCE_FILES:
                    self._collect(found, f"evidence/{run.name}/{incident.name}/{name}", run=run.name, incident=incident.name)
        for file in self._children(self._eval):
            if _EVAL_FILE.fullmatch(file.name):
                self._collect(found, f"eval/{file.name}")
        found.sort(key=lambda pair: pair[0], reverse=True)
        return [item for _, item in found[:MAX_LISTED]]

    @staticmethod
    def _children(folder: Path) -> list[Path]:
        try:
            return sorted(folder.iterdir())
        except OSError:
            return []

    def _collect(self, found: list[tuple[float, dict[str, Any]]], path: str, **extra: str) -> None:
        try:
            located = self._locate(path)
            stat = located.path.stat()
        except (ReportError, OSError):
            return  # not there, or it leads outside the root: simply not listed
        found.append(
            (
                stat.st_mtime,
                {
                    "path": path,
                    "kind": located.kind,
                    "size": stat.st_size,
                    "modified": datetime.fromtimestamp(stat.st_mtime, UTC).isoformat(),
                    **extra,
                },
            )
        )

    # --- reading ---------------------------------------------------------------------

    def read(self, path: Any) -> dict[str, Any]:
        """The report at ``path`` (as listed), cut at ``MAX_REPORT_BYTES``."""
        located = self._locate(path)
        try:
            with located.path.open("rb") as handle:
                raw = handle.read(MAX_REPORT_BYTES + 1)
            size = located.path.stat().st_size
        except OSError:
            raise ReportError("report not found") from None
        truncated = len(raw) > MAX_REPORT_BYTES
        return {
            "path": path,
            "kind": located.kind,
            "size": size,
            "truncated": truncated,
            "content": raw[:MAX_REPORT_BYTES].decode("utf-8", "replace"),
        }

    # --- the guard -------------------------------------------------------------------

    def _locate(self, path: Any) -> _Located:
        if not isinstance(path, str) or not 0 < len(path) <= MAX_PATH_CHARS or ".." in path:
            raise ReportError("invalid report path")
        match = _EVIDENCE_PATH.fullmatch(path)
        if match:
            root = self._evidence
            relative = Path(match["run"], match["incident"], match["name"])
            kind = _EVIDENCE_FILES[match["name"]]
        else:
            match = _EVAL_PATH.fullmatch(path)
            if not match:
                raise ReportError("invalid report path")
            root, relative, kind = self._eval, Path(match["name"]), "eval"
        try:
            base = root.resolve()
            candidate = (root / relative).resolve()
        except (OSError, RuntimeError):
            raise ReportError("report not found") from None
        # A symlink (file or folder) that leads out of the root resolves outside it.
        if not candidate.is_relative_to(base):
            raise ReportError("invalid report path")
        if not candidate.is_file():
            raise ReportError("report not found")
        return _Located(candidate, kind)
