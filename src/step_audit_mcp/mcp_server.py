"""Standard MCP JSON-RPC 2.0 over stdio server for step-audit-mcp (pure Python 3.9+ stdlib)."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO, Callable, Dict, List, Optional, Tuple

from . import __version__
from .analyzer import (
    DEFAULT_MAX_BOM_ITEMS,
    DEFAULT_MAX_DIFF_ITEMS,
    DEFAULT_MAX_FINDINGS,
    DEFAULT_MAX_TREE_NODES,
    MAX_DEPTH,
    analyze_step,
    audit_compliance,
    diff_revisions,
    extract_bom,
    get_assembly_tree,
    inspect_summary,
    reconcile_bom,
)
from .security import (
    EBOM_EXTENSIONS,
    STEP_EXTENSIONS,
    PathSandbox,
    SandboxViolationError,
)
from .step_parser import StepParseError, parse_step_file

SUPPORTED_PROTOCOL_VERSIONS = ("2025-06-18", "2025-03-26", "2024-11-05")
DEFAULT_PROTOCOL_VERSION = "2025-03-26"

# Standard JSON-RPC 2.0 error codes
ERR_PARSE_ERROR = -32700
ERR_INVALID_REQUEST = -32600
ERR_METHOD_NOT_FOUND = -32601
ERR_INVALID_PARAMS = -32602
ERR_INTERNAL_ERROR = -32603

READ_ONLY_ANNOTATIONS = {
    "readOnlyHint": True,
    "destructiveHint": False,
    "idempotentHint": True,
    "openWorldHint": False,
}

TOOL_DEFINITIONS: List[Dict[str, Any]] = [
    {
        "name": "step_inspect_summary",
        "description": (
            "Inspect an ISO 10303-21 STEP (.step/.stp) file and return header metadata, detected AP schema "
            "(AP203/AP214/AP242), Part-21 Ed.3 DATA section counts, entity histogram, assembly/part counts, "
            "MAPPED_ITEM instantiation diagnostics, units, geometry coverage, bounding envelope, and semantic vs. graphical PMI inventory."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to a .step/.stp/.p21 file inside the allowed workspace root.",
                }
            },
            "required": ["file_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "step_get_assembly_tree",
        "description": (
            "Extract the multi-level hierarchical product assembly tree from a STEP file via "
            "NEXT_ASSEMBLY_USAGE_OCCURRENCE relationships, with built-in depth (MAX_DEPTH=64) and node truncation guardrails."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to a .step/.stp/.p21 file inside the allowed workspace root.",
                },
                "max_depth": {
                    "type": "integer",
                    "minimum": 0,
                    "maximum": MAX_DEPTH,
                    "description": f"Optional maximum tree depth to expand (0 = roots only, hard ceiling {MAX_DEPTH}).",
                },
                "query": {
                    "type": "string",
                    "description": "Optional case-insensitive substring filter matched against part number, name, description, material, or revision.",
                },
                "max_tree_nodes": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5000,
                    "default": DEFAULT_MAX_TREE_NODES,
                    "description": f"Maximum number of tree nodes returned before truncation (default: {DEFAULT_MAX_TREE_NODES}).",
                },
            },
            "required": ["file_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "step_extract_bom",
        "description": (
            "Generate a rolled-up Bill of Materials (BOM) from a STEP assembly with exact memoized DAG quantities "
            "across nested sub-assemblies. Supports flat leaf parts, flat all-nodes, or indented level BOM in JSON or "
            "formula-injection-neutralized CSV, plus MAPPED_ITEM diagnostics."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to a .step/.stp/.p21 file inside the allowed workspace root.",
                },
                "mode": {
                    "type": "string",
                    "enum": ["flat_leaves", "flat_all", "indented"],
                    "default": "flat_leaves",
                    "description": "Rollup mode: flat_leaves (leaf parts only), flat_all (assemblies + parts), or indented (level-numbered tree).",
                },
                "output_format": {
                    "type": "string",
                    "enum": ["json", "csv"],
                    "default": "json",
                    "description": "Return structured JSON rows only ('json') or also include a neutralized CSV payload ('csv').",
                },
                "max_items": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 5000,
                    "default": DEFAULT_MAX_BOM_ITEMS,
                    "description": f"Maximum number of BOM line items returned before truncation (default: {DEFAULT_MAX_BOM_ITEMS}).",
                },
            },
            "required": ["file_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "step_audit_compliance",
        "description": (
            "Run a 10-rule deterministic Product Data Quality (PDQ) & AP242 readiness audit on a STEP file: "
            "dangling refs, circular assemblies, schema version, missing/conflicting units, geometry-less leaf parts "
            "(recognizing solid, faceted, and surface models), placeholder part numbers/revisions, duplicate IDs, "
            "missing materials, orphan parts, and semantic vs. graphical PMI."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "file_path": {
                    "type": "string",
                    "description": "Path to a .step/.stp/.p21 file inside the allowed workspace root.",
                },
                "profile": {
                    "type": "string",
                    "enum": ["standard", "strict_ap242"],
                    "default": "standard",
                    "description": "Compliance rule severity profile ('standard' or 'strict_ap242').",
                },
                "part_number_pattern": {
                    "type": "string",
                    "maxLength": 128,
                    "description": "Optional ReDoS-checked regular expression (<= 128 chars) that all engineering part numbers must match.",
                },
                "max_findings": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 1000,
                    "default": DEFAULT_MAX_FINDINGS,
                    "description": f"Maximum number of findings returned before truncation (default: {DEFAULT_MAX_FINDINGS}).",
                },
            },
            "required": ["file_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "step_diff_revisions",
        "description": (
            "Compute a structured Engineering Change Order (ECO) diff between two STEP revisions (baseline v1 vs. revised v2): "
            "added/removed parts, quantity deltas, revision bumps, material changes, geometry solid count shifts, "
            "assembly edge reparenting, unit/schema changes, and semantic PMI changes."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {
                    "type": "string",
                    "description": "Path to the baseline (v1) .step/.stp/.p21 file inside the allowed workspace root.",
                },
                "revised_path": {
                    "type": "string",
                    "description": "Path to the revised (v2) .step/.stp/.p21 file inside the allowed workspace root.",
                },
                "max_diff_items": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2000,
                    "default": DEFAULT_MAX_DIFF_ITEMS,
                    "description": f"Maximum total diff items returned before truncation (default: {DEFAULT_MAX_DIFF_ITEMS}).",
                },
            },
            "required": ["baseline_path", "revised_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
    {
        "name": "step_reconcile_bom",
        "description": (
            "Reconcile a STEP assembly's rolled-up BOM against an external Engineering BOM (CSV or JSON), "
            "supporting UTF-8-BOM / Latin-1 encodings and automatic comma/semicolon/tab delimiter detection."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "step_path": {
                    "type": "string",
                    "description": "Path to the .step/.stp/.p21 assembly file inside the allowed workspace root.",
                },
                "ebom_path": {
                    "type": "string",
                    "description": "Path to the external .csv or .json Engineering BOM file inside the allowed workspace root.",
                },
                "include_assemblies": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, include sub-assemblies alongside leaf parts during reconciliation.",
                },
                "case_sensitive": {
                    "type": "boolean",
                    "default": False,
                    "description": "If true, perform case-sensitive matching on part numbers, revisions, and materials.",
                },
                "max_diff_items": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2000,
                    "default": DEFAULT_MAX_DIFF_ITEMS,
                    "description": f"Maximum total mismatch items returned before truncation (default: {DEFAULT_MAX_DIFF_ITEMS}).",
                },
            },
            "required": ["step_path", "ebom_path"],
            "additionalProperties": False,
        },
        "annotations": READ_ONLY_ANNOTATIONS,
    },
]


def _jsonrpc_result(req_id: Any, result: Any) -> Dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _jsonrpc_error(req_id: Any, code: int, message: str, data: Optional[Any] = None) -> Dict[str, Any]:
    err: Dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


class StepAuditMcpServer:
    """Protocol handler implementing MCP JSON-RPC 2.0 over stdio."""

    def __init__(self, sandbox: PathSandbox) -> None:
        self.sandbox = sandbox
        self.initialized = False
        self.negotiated_version = DEFAULT_PROTOCOL_VERSION
        self._tool_handlers: Dict[str, Callable[[Dict[str, Any]], Dict[str, Any]]] = {
            "step_inspect_summary": self._handle_inspect_summary,
            "step_get_assembly_tree": self._handle_get_assembly_tree,
            "step_extract_bom": self._handle_extract_bom,
            "step_audit_compliance": self._handle_audit_compliance,
            "step_diff_revisions": self._handle_diff_revisions,
            "step_reconcile_bom": self._handle_reconcile_bom,
        }

    def _load_and_analyze(self, raw_path: str):
        resolved = self.sandbox.resolve_file(raw_path, allowed_extensions=STEP_EXTENSIONS)
        doc = parse_step_file(resolved, display_name=self.sandbox.display_path(resolved))
        return analyze_step(doc)

    @staticmethod
    def _require_str(args: Dict[str, Any], key: str) -> str:
        val = args.get(key)
        if not isinstance(val, str) or not val.strip():
            raise ValueError(f"Parameter '{key}' must be a non-empty string.")
        return val

    @staticmethod
    def _opt_int(
        args: Dict[str, Any],
        key: str,
        default: int,
        minimum: int = 1,
        maximum: int = 5000,
    ) -> int:
        val = args.get(key, default)
        if not isinstance(val, int) or isinstance(val, bool) or val < minimum or val > maximum:
            raise ValueError(f"Parameter '{key}' must be an integer between {minimum} and {maximum}.")
        return val

    def _handle_inspect_summary(self, args: Dict[str, Any]) -> Dict[str, Any]:
        file_path = self._require_str(args, "file_path")
        return inspect_summary(self._load_and_analyze(file_path))

    def _handle_get_assembly_tree(self, args: Dict[str, Any]) -> Dict[str, Any]:
        file_path = self._require_str(args, "file_path")
        max_depth = args.get("max_depth")
        if max_depth is not None:
            if not isinstance(max_depth, int) or isinstance(max_depth, bool) or max_depth < 0:
                raise ValueError("Parameter 'max_depth' must be a non-negative integer.")
        query = args.get("query")
        if query is not None and not isinstance(query, str):
            raise ValueError("Parameter 'query' must be a string.")
        max_tree_nodes = self._opt_int(args, "max_tree_nodes", DEFAULT_MAX_TREE_NODES, minimum=1, maximum=5000)
        return get_assembly_tree(
            self._load_and_analyze(file_path),
            max_depth=max_depth,
            query=query,
            max_tree_nodes=max_tree_nodes,
        )

    def _handle_extract_bom(self, args: Dict[str, Any]) -> Dict[str, Any]:
        file_path = self._require_str(args, "file_path")
        mode = args.get("mode", "flat_leaves")
        output_format = args.get("output_format", "json")
        if not isinstance(mode, str) or not isinstance(output_format, str):
            raise ValueError("Parameters 'mode' and 'output_format' must be strings.")
        max_items = self._opt_int(args, "max_items", DEFAULT_MAX_BOM_ITEMS, minimum=1, maximum=5000)
        return extract_bom(
            self._load_and_analyze(file_path),
            mode=mode,
            output_format=output_format,
            max_items=max_items,
        )

    def _handle_audit_compliance(self, args: Dict[str, Any]) -> Dict[str, Any]:
        file_path = self._require_str(args, "file_path")
        profile = args.get("profile", "standard")
        pattern = args.get("part_number_pattern")
        if not isinstance(profile, str):
            raise ValueError("Parameter 'profile' must be a string.")
        if pattern is not None and not isinstance(pattern, str):
            raise ValueError("Parameter 'part_number_pattern' must be a string.")
        max_findings = self._opt_int(args, "max_findings", DEFAULT_MAX_FINDINGS, minimum=1, maximum=1000)
        return audit_compliance(
            self._load_and_analyze(file_path),
            profile=profile,
            part_number_pattern=pattern,
            max_findings=max_findings,
        )

    def _handle_diff_revisions(self, args: Dict[str, Any]) -> Dict[str, Any]:
        baseline_path = self._require_str(args, "baseline_path")
        revised_path = self._require_str(args, "revised_path")
        max_diff_items = self._opt_int(args, "max_diff_items", DEFAULT_MAX_DIFF_ITEMS, minimum=1, maximum=2000)
        return diff_revisions(
            self._load_and_analyze(baseline_path),
            self._load_and_analyze(revised_path),
            max_diff_items=max_diff_items,
        )

    def _handle_reconcile_bom(self, args: Dict[str, Any]) -> Dict[str, Any]:
        step_path = self._require_str(args, "step_path")
        ebom_path = self._require_str(args, "ebom_path")
        include_assemblies = args.get("include_assemblies", False)
        case_sensitive = args.get("case_sensitive", False)
        if not isinstance(include_assemblies, bool) or not isinstance(case_sensitive, bool):
            raise ValueError("Parameters 'include_assemblies' and 'case_sensitive' must be booleans.")
        max_diff_items = self._opt_int(args, "max_diff_items", DEFAULT_MAX_DIFF_ITEMS, minimum=1, maximum=2000)
        resolved_ebom = self.sandbox.resolve_file(ebom_path, allowed_extensions=EBOM_EXTENSIONS)
        return reconcile_bom(
            self._load_and_analyze(step_path),
            ebom_path=resolved_ebom,
            ebom_display_name=self.sandbox.display_path(resolved_ebom),
            include_assemblies=include_assemblies,
            case_sensitive=case_sensitive,
            max_diff_items=max_diff_items,
        )

    def handle_message(self, message: Any) -> Optional[Dict[str, Any]]:
        """Process one decoded JSON-RPC 2.0 object; return response dict or None for notifications."""
        if not isinstance(message, dict):
            return _jsonrpc_error(None, ERR_INVALID_REQUEST, "Invalid JSON-RPC request: expected JSON object.")

        if message.get("jsonrpc") != "2.0":
            return _jsonrpc_error(
                message.get("id"),
                ERR_INVALID_REQUEST,
                "Invalid JSON-RPC version: expected '2.0'.",
            )

        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _jsonrpc_error(
                message.get("id"),
                ERR_INVALID_REQUEST,
                "Invalid JSON-RPC request: missing string 'method'.",
            )

        is_notification = "id" not in message
        req_id = message.get("id")
        params = message.get("params")
        if params is not None and not isinstance(params, dict):
            if is_notification:
                return None
            return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Parameters must be a JSON object.")
        params = params or {}

        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method.startswith("notifications/"):
            return None
        if is_notification:
            return None

        if method == "initialize":
            client_version = params.get("protocolVersion")
            if isinstance(client_version, str) and client_version in SUPPORTED_PROTOCOL_VERSIONS:
                self.negotiated_version = client_version
            else:
                self.negotiated_version = DEFAULT_PROTOCOL_VERSION
            return _jsonrpc_result(
                req_id,
                {
                    "protocolVersion": self.negotiated_version,
                    "capabilities": {
                        "tools": {
                            "listChanged": False,
                        }
                    },
                    "serverInfo": {
                        "name": "step-audit-mcp",
                        "version": __version__,
                    },
                    "instructions": (
                        "Read-only ISO 10303-21 STEP (.step/.stp) inspection, assembly tree, BOM extraction, "
                        "PDQ/AP242 compliance auditing, ECO revision diffing, and EBOM reconciliation server."
                    ),
                },
            )

        if method == "ping":
            return _jsonrpc_result(req_id, {})

        if method == "tools/list":
            return _jsonrpc_result(req_id, {"tools": TOOL_DEFINITIONS})

        if method == "tools/call":
            tool_name = params.get("name")
            tool_args = params.get("arguments", {})
            if not isinstance(tool_name, str) or not tool_name:
                return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Missing required string parameter 'name'.")
            if not isinstance(tool_args, dict):
                return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, "Parameter 'arguments' must be a JSON object.")

            handler = self._tool_handlers.get(tool_name)
            if handler is None:
                return _jsonrpc_error(req_id, ERR_INVALID_PARAMS, f"Unknown tool: '{tool_name}'.")

            schema = next(t["inputSchema"] for t in TOOL_DEFINITIONS if t["name"] == tool_name)
            allowed_keys = set(schema.get("properties", {}).keys())
            extra_keys = sorted(set(tool_args.keys()) - allowed_keys)
            if extra_keys:
                return _jsonrpc_error(
                    req_id,
                    ERR_INVALID_PARAMS,
                    f"Unexpected argument(s) for tool '{tool_name}': {', '.join(extra_keys)}.",
                )

            try:
                payload = handler(tool_args)
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(payload, indent=2, ensure_ascii=False),
                            }
                        ],
                        "structuredContent": payload,
                        "isError": False,
                    },
                )
            except StepParseError as exc:
                err_payload = {
                    "error_type": type(exc).__name__,
                    "error_code": exc.error_code,
                    "message": str(exc),
                }
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": True,
                    },
                )
            except (SandboxViolationError, FileNotFoundError, ValueError) as exc:
                err_payload = {
                    "error_type": type(exc).__name__,
                    "message": str(exc),
                }
                return _jsonrpc_result(
                    req_id,
                    {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, indent=2, ensure_ascii=False),
                            }
                        ],
                        "isError": True,
                    },
                )
            except Exception as exc:  # pragma: no cover - defensive fallback
                return _jsonrpc_error(req_id, ERR_INTERNAL_ERROR, f"Internal server error: {type(exc).__name__}")

        return _jsonrpc_error(req_id, ERR_METHOD_NOT_FOUND, f"Method not found: '{method}'.")


def _read_framed_message(stream: BinaryIO) -> Tuple[Optional[bytes], Optional[str]]:
    """Read one MCP stdio message supporting both standard NDJSON and Content-Length framing."""
    while True:
        line = stream.readline()
        if not line:
            return None, None
        stripped = line.strip()
        if not stripped:
            continue

        lower = stripped.lower()
        if lower.startswith(b"content-length:"):
            try:
                content_length = int(stripped.split(b":", 1)[1].strip())
            except ValueError:
                return b"", "content_length"
            while True:
                hline = stream.readline()
                if not hline or hline in (b"\r\n", b"\n"):
                    break
            body = stream.read(content_length)
            return body, "content_length"

        return stripped, "ndjson"


def _write_framed_message(stream: BinaryIO, payload: Dict[str, Any], framing: str) -> None:
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "content_length":
        header = f"Content-Length: {len(encoded)}\r\n\r\n".encode("ascii")
        stream.write(header + encoded)
    else:
        stream.write(encoded + b"\n")
    stream.flush()


def serve_stdio(
    server: StepAuditMcpServer,
    in_stream: Optional[BinaryIO] = None,
    out_stream: Optional[BinaryIO] = None,
) -> int:
    """Run the stdio JSON-RPC 2.0 event loop until EOF."""
    inp = in_stream or sys.stdin.buffer
    out = out_stream or sys.stdout.buffer

    while True:
        raw, framing = _read_framed_message(inp)
        if raw is None or framing is None:
            break
        try:
            decoded = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            _write_framed_message(
                out,
                _jsonrpc_error(None, ERR_PARSE_ERROR, f"Parse error: {exc}"),
                framing,
            )
            continue

        response = server.handle_message(decoded)
        if response is not None:
            _write_framed_message(out, response, framing)

    return 0


def main(argv: Optional[List[str]] = None) -> int:
    """Backward-compatible entry point forwarding to unified MCP + CLI dispatcher."""
    from .cli import main as cli_main

    return cli_main(argv)
