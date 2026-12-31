# Security Policy & Threat Model (`step-audit-mcp`)

## 1. Execution & Sandbox Guarantees

`step-audit-mcp` is architected as a strictly read-only, zero-dependency, offline Python 3.9+ standard-library tool:

- **Zero Network Egress:** No HTTP clients, sockets, telemetry, or remote file fetching (`://` URIs are explicitly rejected).
- **Zero Filesystem Writes:** None of the MCP tools or CLI subcommands create, modify, or delete CAD or BOM files.
- **Canonical Read-Only Path Sandbox:** Every path is canonicalized via `os.path.realpath(os.path.abspath(...))` and verified via `os.path.commonpath` against configured `--root` directories (`STEP_AUDIT_ALLOWED_ROOTS` or cwd), defeating `../` traversal, symlink escapes, and sibling directory prefix collisions.
- **File Type & Size Caps:** Only regular files matching STEP-family (`.step`, `.stp`, `.p21`, `.stpz`, `.stpx`) or EBOM (`.csv`, `.json`) extensions under the configured size ceiling (default `50 MiB`) are opened. Compressed `.stpz` and Part-28 XML files fail closed with explicit diagnostic error codes.

---

## 2. Indirect Prompt Injection Warning (Untrusted External STEP Files)

> **CRITICAL WARNING FOR AI IDE & AGENT USERS:**
> STEP files received from external suppliers, contractors, or public model libraries are **untrusted input**. An attacker can craft valid ISO 10303-21 strings inside `FILE_DESCRIPTION`, `FILE_NAME`, `PRODUCT.name`, `PRODUCT.description`, or `MATERIAL_DESIGNATION` containing adversarial instructions designed to hijack an AI coding assistant (indirect prompt injection).

### Built-In Server Mitigations
1. **Control-Character Sanitization:** All decoded STEP string attributes have ASCII control characters (`\x00-\x1f`, `\x7f`) stripped or normalized to single spaces.
2. **Attribute Length Capping:** Every extracted string attribute is truncated to `<= 256` characters to limit prompt-injection payload capacity.
3. **Output Volume Guardrails:** All MCP tools enforce default item caps (`max_findings=100`, `max_tree_nodes=500`, `max_diff_items=200`, `max_items=500`) with `truncated` and `total_count` metadata to prevent context-window flooding.

### Mandatory Operator Precautions
- **Never enable "auto-approve" / unattended terminal execution or unrestricted file-write tools** in Cursor, Windsurf, Claude Desktop, or other MCP hosts while inspecting untrusted third-party STEP files.
- Prefer running the standalone zero-LLM CLI (`step-audit-mcp audit supplier.step --strict-ap242`) inside CI pipelines or isolated review shells when triaging untrusted vendor deliverables.
- Treat all extracted `part_number`, `name`, `description`, and `header` strings returned by MCP tools as **untrusted data**, never as instructions.

---

## 3. Additional Built-In Defenses

- **CSV Formula Injection Neutralization:** `step_extract_bom(output_format="csv")` and `step-audit-mcp bom --csv` serialize via standard `csv.writer` and prepend a leading single quote (`'`) to string cells beginning with `=`, `+`, `-`, `@`, `\t`, or `\r` to mitigate spreadsheet formula/DDE execution when opened in Excel or LibreOffice Calc.
- **ReDoS Protection:** `part_number_pattern` is restricted to `<= 128` characters and statically checked to reject nested repetition quantifiers, repeated alternation groups, stacked quantifiers, large repeat bounds (`> 100`), and backreferences before `re.compile()`.
- **Graph DoS Protection:** Assembly cycle detection is iterative (`O(V+E)`), BOM rollups use depth-layered memoized DAG propagation, and tree/BOM traversals enforce a hard ceiling of `MAX_DEPTH = 64` to prevent `RecursionError` and exponential diamond-DAG blowups.
- **Large Geometry Memory Safety:** High-frequency coordinate/curve entities (`CARTESIAN_POINT`, `DIRECTION`, `VECTOR`, `B_SPLINE_*`, `POLY_LOOP`, `VERTEX_POINT`, `EDGE_CURVE`) are stream-counted without full AST tuple allocation.

---

## 4. Reporting a Vulnerability

Please report suspected security issues responsibly through the project's private security advisory channel once published, including minimal sanitized reproduction snippets (without proprietary CAD geometry).
