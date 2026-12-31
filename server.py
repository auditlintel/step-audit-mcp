#!/usr/bin/env python3
"""Thin root wrapper for step-audit-mcp (pure Python 3.9+ stdlib, zero install required)."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent / "src"
if _SRC_DIR.is_dir():
    _src_str = str(_SRC_DIR)
    if _src_str not in sys.path:
        sys.path.insert(0, _src_str)

from step_audit_mcp.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
