"""Unified dual-mode CLI for step-audit-mcp: MCP stdio server + zero-LLM standalone CLI.

Exit codes for standalone CLI subcommands:
  0: Command succeeded (audit passed / BOM reconciled / inspect, tree, bom, diff completed)
  1: Blocking compliance defect(s) detected (audit) or BOM drift detected (reconcile)
  2: Invalid arguments, sandbox/file error, unsupported format (.stpz/XML), or STEP parse error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any, List, Optional, Sequence

from . import __version__
from .analyzer import (
    DEFAULT_MAX_BOM_ITEMS,
    DEFAULT_MAX_DIFF_ITEMS,
    DEFAULT_MAX_FINDINGS,
    DEFAULT_MAX_TREE_NODES,
    analyze_step,
    audit_compliance,
    diff_revisions,
    extract_bom,
    get_assembly_tree,
    inspect_summary,
    reconcile_bom,
)
from .mcp_server import StepAuditMcpServer, serve_stdio
from .security import (
    DEFAULT_MAX_FILE_BYTES,
    EBOM_EXTENSIONS,
    STEP_EXTENSIONS,
    PathSandbox,
    SandboxViolationError,
)
from .step_parser import StepParseError, parse_step_file

_SUBCOMMANDS = frozenset({"serve", "inspect", "tree", "bom", "audit", "diff", "reconcile"})


def _add_common_sandbox_args(parser: argparse.ArgumentParser, is_subparser: bool = False) -> None:
    root_kwargs: dict[str, Any] = {
        "action": "append",
        "dest": "sub_roots" if is_subparser else "roots",
        "help": "Allowed read-only workspace root directory (repeatable). Defaults to STEP_AUDIT_ALLOWED_ROOTS or cwd.",
    }
    mb_kwargs: dict[str, Any] = {
        "type": int,
        "dest": "sub_max_file_mb" if is_subparser else "max_file_mb",
        "default": argparse.SUPPRESS if is_subparser else (DEFAULT_MAX_FILE_BYTES // (1024 * 1024)),
        "help": "Maximum readable STEP/EBOM file size in MiB (default: 50).",
    }
    parser.add_argument("--root", **root_kwargs)
    parser.add_argument("--max-file-mb", **mb_kwargs)


def build_cli_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="step-audit-mcp",
        description=(
            "Zero-dependency read-only ISO 10303-21 STEP MCP stdio server and standalone CLI.\n"
            "Run without a subcommand (or with 'serve') to start the MCP stdio server; "
            "run 'inspect', 'tree', 'bom', 'audit', 'diff', or 'reconcile' for direct zero-LLM CLI usage."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    _add_common_sandbox_args(parser)

    sub = parser.add_subparsers(dest="command", metavar="<subcommand>")

    # serve (explicit MCP stdio mode)
    p_serve = sub.add_parser("serve", help="Run MCP JSON-RPC 2.0 server over stdio.")
    _add_common_sandbox_args(p_serve, is_subparser=True)

    # inspect
    p_inspect = sub.add_parser("inspect", help="Inspect STEP header, AP schema, units, geometry, and PMI summary.")
    p_inspect.add_argument("file_path", help="Path to a .step/.stp/.p21 file.")
    p_inspect.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output (default).")
    _add_common_sandbox_args(p_inspect, is_subparser=True)

    # tree
    p_tree = sub.add_parser("tree", help="Extract multi-level NAUO assembly hierarchy.")
    p_tree.add_argument("file_path", help="Path to a .step/.stp/.p21 file.")
    p_tree.add_argument("--max-depth", type=int, default=None, help="Optional maximum assembly depth (<= 64).")
    p_tree.add_argument("--query", default=None, help="Case-insensitive substring filter.")
    p_tree.add_argument(
        "--max-tree-nodes",
        type=int,
        default=DEFAULT_MAX_TREE_NODES,
        help=f"Maximum returned tree nodes (default: {DEFAULT_MAX_TREE_NODES}).",
    )
    p_tree.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output (default).")
    _add_common_sandbox_args(p_tree, is_subparser=True)

    # bom
    p_bom = sub.add_parser("bom", help="Extract rolled-up multi-level BOM in JSON or formula-safe CSV.")
    p_bom.add_argument("file_path", help="Path to a .step/.stp/.p21 file.")
    p_bom.add_argument(
        "--mode",
        choices=["flat_leaves", "flat_all", "indented"],
        default="flat_leaves",
        help="BOM rollup mode (default: flat_leaves).",
    )
    fmt_group = p_bom.add_mutually_exclusive_group()
    fmt_group.add_argument("--json", action="store_true", dest="as_json", help="Emit structured JSON output (default).")
    fmt_group.add_argument("--csv", action="store_true", dest="as_csv", help="Emit neutralized CSV directly to stdout.")
    p_bom.add_argument(
        "--max-items",
        type=int,
        default=DEFAULT_MAX_BOM_ITEMS,
        help=f"Maximum returned BOM rows (default: {DEFAULT_MAX_BOM_ITEMS}).",
    )
    _add_common_sandbox_args(p_bom, is_subparser=True)

    # audit
    p_audit = sub.add_parser("audit", help="Run 10-rule PDQ & AP242 compliance audit (exit 0=pass, 1=blocking error).")
    p_audit.add_argument("file_path", help="Path to a .step/.stp/.p21 file.")
    p_audit.add_argument(
        "--profile",
        choices=["standard", "strict_ap242"],
        default="standard",
        help="Compliance profile (default: standard).",
    )
    p_audit.add_argument(
        "--strict-ap242",
        action="store_true",
        help="Shorthand alias for --profile strict_ap242.",
    )
    p_audit.add_argument(
        "--part-number-pattern",
        default=None,
        help="Optional regex (<= 128 chars) that all part numbers must match.",
    )
    p_audit.add_argument(
        "--max-findings",
        type=int,
        default=DEFAULT_MAX_FINDINGS,
        help=f"Maximum returned findings (default: {DEFAULT_MAX_FINDINGS}).",
    )
    p_audit.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output (default).")
    _add_common_sandbox_args(p_audit, is_subparser=True)

    # diff
    p_diff = sub.add_parser("diff", help="Compute structural ECO revision diff between two STEP files.")
    p_diff.add_argument("baseline_path", help="Path to baseline (v1) STEP file.")
    p_diff.add_argument("revised_path", help="Path to revised (v2) STEP file.")
    p_diff.add_argument(
        "--max-diff-items",
        type=int,
        default=DEFAULT_MAX_DIFF_ITEMS,
        help=f"Maximum total diff items returned (default: {DEFAULT_MAX_DIFF_ITEMS}).",
    )
    p_diff.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output (default).")
    _add_common_sandbox_args(p_diff, is_subparser=True)

    # reconcile
    p_rec = sub.add_parser(
        "reconcile",
        help="Reconcile STEP BOM against external CSV/JSON EBOM (exit 0=match, 1=drift detected).",
    )
    p_rec.add_argument("step_path", help="Path to STEP assembly file.")
    p_rec.add_argument("ebom_path", help="Path to external CSV/JSON EBOM file.")
    p_rec.add_argument(
        "--include-assemblies",
        action="store_true",
        help="Include sub-assemblies alongside leaf parts.",
    )
    p_rec.add_argument(
        "--case-sensitive",
        action="store_true",
        help="Use case-sensitive matching on part numbers, revisions, and materials.",
    )
    p_rec.add_argument(
        "--max-diff-items",
        type=int,
        default=DEFAULT_MAX_DIFF_ITEMS,
        help=f"Maximum total mismatch items returned (default: {DEFAULT_MAX_DIFF_ITEMS}).",
    )
    p_rec.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output (default).")
    _add_common_sandbox_args(p_rec, is_subparser=True)

    return parser


def _resolve_roots(
    explicit_roots: Optional[Sequence[str]],
    cli_file_args: Sequence[str] = (),
    is_mcp_mode: bool = True,
) -> List[str]:
    roots: List[str] = []
    if explicit_roots:
        roots.extend(explicit_roots)
    elif os.environ.get("STEP_AUDIT_ALLOWED_ROOTS"):
        roots.extend(p for p in os.environ["STEP_AUDIT_ALLOWED_ROOTS"].split(os.pathsep) if p.strip())
    elif is_mcp_mode:
        roots.append(os.getcwd())
    else:
        # In standalone CLI mode without explicit --root, allow cwd and the parent directories
        # of the explicitly passed CLI target paths while still enforcing extension/size checks.
        roots.append(os.getcwd())
        for raw in cli_file_args:
            if not raw or "://" in raw or "\x00" in raw:
                continue
            parent = Path(raw).expanduser().resolve().parent
            if parent.is_dir() and str(parent) not in roots:
                roots.append(str(parent))
    return roots


def _emit_json(payload: Any) -> None:
    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _emit_cli_error(exc: Exception) -> int:
    err: dict[str, Any] = {
        "error_type": type(exc).__name__,
        "message": str(exc),
    }
    if isinstance(exc, StepParseError):
        err["error_code"] = exc.error_code
    sys.stderr.write(json.dumps(err, ensure_ascii=False) + "\n")
    return 2


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_cli_parser()
    args = parser.parse_args(argv)

    merged_roots: List[str] = list(args.roots or []) + list(getattr(args, "sub_roots", None) or [])
    effective_mb = getattr(args, "sub_max_file_mb", args.max_file_mb)
    max_bytes = max(1, int(effective_mb)) * 1024 * 1024

    # Default or explicit 'serve': run MCP stdio JSON-RPC 2.0 server
    if args.command is None or args.command == "serve":
        roots = _resolve_roots(merged_roots, is_mcp_mode=True)
        try:
            sandbox = PathSandbox(allowed_roots=roots, max_file_size_bytes=max_bytes)
        except ValueError as exc:
            sys.stderr.write(f"[step-audit-mcp] Configuration error: {exc}\n")
            return 2
        server = StepAuditMcpServer(sandbox=sandbox)
        return serve_stdio(server)

    # Standalone zero-LLM CLI subcommands
    try:
        if args.command in ("inspect", "tree", "bom", "audit"):
            target_files = [args.file_path]
        elif args.command == "diff":
            target_files = [args.baseline_path, args.revised_path]
        elif args.command == "reconcile":
            target_files = [args.step_path, args.ebom_path]
        else:  # pragma: no cover - defensive
            return 2

        roots = _resolve_roots(merged_roots, cli_file_args=target_files, is_mcp_mode=False)
        sandbox = PathSandbox(allowed_roots=roots, max_file_size_bytes=max_bytes)

        def load_step(raw_path: str):
            resolved = sandbox.resolve_file(raw_path, allowed_extensions=STEP_EXTENSIONS)
            doc = parse_step_file(resolved, display_name=sandbox.display_path(resolved))
            return analyze_step(doc)

        if args.command == "inspect":
            payload = inspect_summary(load_step(args.file_path))
            _emit_json(payload)
            return 0

        if args.command == "tree":
            if args.max_depth is not None and args.max_depth < 0:
                raise ValueError("--max-depth must be a non-negative integer.")
            payload = get_assembly_tree(
                load_step(args.file_path),
                max_depth=args.max_depth,
                query=args.query,
                max_tree_nodes=args.max_tree_nodes,
            )
            _emit_json(payload)
            return 0

        if args.command == "bom":
            out_fmt = "csv" if args.as_csv else "json"
            payload = extract_bom(
                load_step(args.file_path),
                mode=args.mode,
                output_format=out_fmt,
                max_items=args.max_items,
            )
            if args.as_csv:
                sys.stdout.write(payload["csv"])
            else:
                _emit_json(payload)
            return 0

        if args.command == "audit":
            profile = "strict_ap242" if args.strict_ap242 else args.profile
            payload = audit_compliance(
                load_step(args.file_path),
                profile=profile,
                part_number_pattern=args.part_number_pattern,
                max_findings=args.max_findings,
            )
            _emit_json(payload)
            return 0 if payload["passed"] else 1

        if args.command == "diff":
            payload = diff_revisions(
                load_step(args.baseline_path),
                load_step(args.revised_path),
                max_diff_items=args.max_diff_items,
            )
            _emit_json(payload)
            return 0

        if args.command == "reconcile":
            resolved_ebom = sandbox.resolve_file(args.ebom_path, allowed_extensions=EBOM_EXTENSIONS)
            payload = reconcile_bom(
                load_step(args.step_path),
                ebom_path=resolved_ebom,
                ebom_display_name=sandbox.display_path(resolved_ebom),
                include_assemblies=args.include_assemblies,
                case_sensitive=args.case_sensitive,
                max_diff_items=args.max_diff_items,
            )
            _emit_json(payload)
            return 0 if payload["reconciled"] else 1

        return 2  # pragma: no cover
    except (SandboxViolationError, FileNotFoundError, StepParseError, ValueError, OSError) as exc:
        return _emit_cli_error(exc)
