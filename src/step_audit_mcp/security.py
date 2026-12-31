"""Strict read-only filesystem sandbox for step-audit-mcp."""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import Iterable, List, Sequence, Tuple

# Include .stpz/.stpx so the parser can inspect magic bytes and return explicit
# unsupported-format diagnostic codes instead of generic sandbox errors.
STEP_EXTENSIONS: Tuple[str, ...] = (".step", ".stp", ".p21", ".stpz", ".stpx")
EBOM_EXTENSIONS: Tuple[str, ...] = (".csv", ".json")
DEFAULT_MAX_FILE_BYTES = 50 * 1024 * 1024  # 50 MiB safety ceiling


class SandboxViolationError(ValueError):
    """Raised when a path escapes allowed root directories or fails safety checks."""


class PathSandbox:
    """Enforces read-only access restricted to canonicalized allowed root directories."""

    def __init__(
        self,
        allowed_roots: Iterable[str | Path],
        max_file_size_bytes: int = DEFAULT_MAX_FILE_BYTES,
    ) -> None:
        roots: List[str] = []
        for raw in allowed_roots:
            resolved = os.path.realpath(os.path.abspath(os.fspath(raw)))
            if not os.path.isdir(resolved):
                raise ValueError(f"Allowed root is not an existing directory: {raw}")
            if resolved not in roots:
                roots.append(resolved)
        if not roots:
            raise ValueError("At least one allowed root directory must be configured.")
        self._roots: Tuple[str, ...] = tuple(roots)
        self._max_file_size_bytes = max(1, int(max_file_size_bytes))

    @property
    def allowed_roots(self) -> Tuple[str, ...]:
        return self._roots

    @property
    def max_file_size_bytes(self) -> int:
        return self._max_file_size_bytes

    def resolve_file(
        self,
        raw_path: str,
        allowed_extensions: Sequence[str] = STEP_EXTENSIONS,
    ) -> Path:
        """Resolve and validate a readable file strictly inside the configured sandbox."""
        if not isinstance(raw_path, str) or not raw_path.strip():
            raise SandboxViolationError("File path must be a non-empty string.")
        if "\x00" in raw_path:
            raise SandboxViolationError("File path contains invalid null byte.")
        if "://" in raw_path:
            raise SandboxViolationError(
                "Remote URIs are forbidden; only local files inside allowed roots are permitted."
            )

        candidate = Path(raw_path)
        if not candidate.is_absolute():
            candidate = Path(self._roots[0]) / candidate

        # Resolve symlinks and '..' segments before boundary validation.
        real_target = os.path.realpath(os.path.abspath(os.fspath(candidate)))

        inside = False
        for root in self._roots:
            try:
                if os.path.commonpath([root, real_target]) == root:
                    inside = True
                    break
            except ValueError:
                continue

        if not inside:
            raise SandboxViolationError(
                f"Access denied: path '{raw_path}' resolves outside the configured read-only workspace boundary."
            )

        if not os.path.exists(real_target):
            raise FileNotFoundError(f"File not found inside workspace: '{raw_path}'")

        st = os.stat(real_target)
        if not stat.S_ISREG(st.st_mode):
            raise SandboxViolationError(f"Access denied: '{raw_path}' is not a regular file.")

        ext = os.path.splitext(real_target)[1].lower()
        normalized_allowed = tuple(e.lower() for e in allowed_extensions)
        if normalized_allowed and ext not in normalized_allowed:
            raise SandboxViolationError(
                f"Unsupported file extension '{ext or '(none)'}'. Allowed extensions: {', '.join(normalized_allowed)}."
            )

        if st.st_size > self._max_file_size_bytes:
            raise SandboxViolationError(
                f"File '{raw_path}' exceeds maximum allowed size ({self._max_file_size_bytes} bytes)."
            )

        return Path(real_target)

    def display_path(self, resolved_path: Path) -> str:
        """Return a root-relative display path so responses never leak host directory prefixes."""
        real_target = os.path.realpath(os.fspath(resolved_path))
        for root in self._roots:
            try:
                if os.path.commonpath([root, real_target]) == root:
                    rel = os.path.relpath(real_target, root)
                    return rel.replace(os.sep, "/")
            except ValueError:
                continue
        return resolved_path.name
