<!-- mcp-name: io.github.auditlintel/step-audit-mcp -->

# step-audit-mcp

**Zero-dependency, read-only Model Context Protocol (MCP) server and standalone CLI for ISO 10303-21 STEP (`.step` / `.stp` / `.p21`) assembly trees, BOM rollups, PDQ/AP242 compliance auditing, ECO revision diffs, and external CSV/JSON EBOM reconciliation.**

> **Engineering Scope Disclaimer:** `step-audit-mcp` performs **semantic structure and metadata verification only** on the ISO 10303-21 Part-21 entity graph (product hierarchy, BOM rollups, units, materials, schema/PMI tags, and ECO/EBOM diffs). It does **not** perform 3D B-rep geometric clash detection, wall-thickness analysis, mass-property computation, or regulatory/safety certification. Engineers remain solely responsible for final manufacturing release sign-off.
>
> **Security Notice (Untrusted Supplier STEP Files):** STEP files from external vendors can embed arbitrary text inside `FILE_DESCRIPTION` or `PRODUCT` strings. While `step-audit-mcp` strips ASCII control characters (`\x00-\x1f`), caps individual string fields at 256 characters, and neutralizes CSV formula prefixes, **never enable auto-approve shell/file-write tools in your AI IDE when auditing untrusted STEP files.** See [SECURITY.md](SECURITY.md) for full threat-model guidance.

Runs locally on stock **Python 3.9+ standard library** (`dependencies = []`) — no CAD license seat, no 1 GB geometry kernel binaries, no Conda environment, and **zero network egress**.

---

## Why `step-audit-mcp`?

Mechanical, manufacturing, and quality engineers routinely catch costly silent export regressions between CAD exports and downstream procurement/manufacturing packages: dropped sub-parts, wrong fastener counts, metric/inch unit corruption, placeholder `Part1` names, missing materials, graphical-only PMI, and EBOM-vs-STEP drift.

| Capability | Heavy Kernel-Based CAD Bridges | **`step-audit-mcp` v0.1.0 (MIT)** |
| :--- | :---: | :---: |
| **Runtime Dependencies** | 500 MB – 1 GB C++ geometry kernel wheels | **0 third-party packages (pure Python 3.9+ stdlib)** |
| **Startup Latency** | Seconds (kernel initialization) | **< 40 ms** |
| **Standalone Zero-LLM CLI + CI Exit Codes** | Rare | **Built-in (`inspect`, `tree`, `bom`, `audit`, `diff`, `reconcile`; exit `0/1/2`)** |
| **Multi-Level NAUO BOM Rollup (JSON/CSV)** | Partial | **Memoized DAG rollup (`MAX_DEPTH=64`), formula-safe CSV** |
| **10-Rule PDQ & AP242 Metadata Linter** | No | **Deterministic entity-level checks (`STEP-001`..`STEP-010`)** |
| **Structural ECO Revision Diff (v1 vs v2)** | Geometry-focused | **Parts, qty, rev, material, geometry counts, hierarchy, semantic PMI** |
| **STEP vs. External CSV/JSON EBOM Reconciliation** | External script | **Built-in (`utf-8-sig`/`latin-1`, auto `,`/`;`/`\t` delimiter sniff)** |
| **Offline / Air-Gapped Read-Only Sandbox** | Varies | **Default (`--root` canonical sandbox, zero outbound calls)** |

---

## Quickstart (CLI or MCP)

### Option A: Install via `pip` / `uvx`

```bash
pip install step-audit-mcp
# or run directly without permanent install:
uvx step-audit-mcp --help
```

### Option B: Run Directly From Source (Zero Install)

```bash
python3 -W error -m unittest discover -s tests -v
python3 server.py --help
```

### Standalone Zero-LLM CLI Examples (Terminal & CI Pipelines)

All subcommands emit deterministic JSON (or formula-safe CSV via `bom --csv`) and return strict CI exit codes:
- **`0`**: Passed / reconciled / command completed
- **`1`**: Blocking compliance defect (`audit`) or BOM drift (`reconcile`) detected
- **`2`**: Invalid arguments, sandbox/file error, unsupported format (`.stpz`/Part-28 XML), or STEP syntax error

```bash
# Inspect header, AP schema, units, MAPPED_ITEM count, geometry coverage, and PMI
step-audit-mcp inspect fixtures/actuator_assembly_v1.step

# Extract assembly tree with depth and node bounds
step-audit-mcp tree fixtures/actuator_assembly_v1.step --max-depth 4

# Export formula-injection-safe flat leaf BOM to CSV
step-audit-mcp bom fixtures/actuator_assembly_v1.step --mode flat_leaves --csv > bom.csv

# Run strict AP242 PDQ audit gate (exits 0 on pass, 1 on blocking ERROR)
step-audit-mcp audit fixtures/actuator_assembly_v1.step --strict-ap242

# Compare baseline vs. revised STEP assemblies (ECO diff)
step-audit-mcp diff fixtures/actuator_assembly_v1.step fixtures/actuator_assembly_v2.step

# Reconcile STEP BOM against US or European ERP CSV/JSON EBOM (exits 0 on match, 1 on drift)
step-audit-mcp reconcile fixtures/actuator_assembly_v1.step fixtures/actuator_ebom_v1.csv
```

### Start the MCP `stdio` Server

```bash
step-audit-mcp --root /path/to/cad-releases
# equivalent explicit subcommand:
step-audit-mcp serve --root /path/to/cad-releases
# or zero-install root script:
python3 /path/to/step-audit-mcp/server.py --root /path/to/cad-releases
```

Pass `--root` multiple times or set `STEP_AUDIT_ALLOWED_ROOTS` (OS path-separator delimited).

---

## MCP Client Configuration

### Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "step-audit": {
      "command": "step-audit-mcp",
      "args": [
        "--root",
        "/path/to/your/cad-exports"
      ]
    }
  }
}
```

### Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "step-audit": {
      "command": "step-audit-mcp",
      "args": [
        "--root",
        "${workspaceFolder}"
      ]
    }
  }
}
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)

```json
{
  "mcpServers": {
    "step-audit": {
      "command": "step-audit-mcp",
      "args": [
        "--root",
        "/path/to/your/cad-exports"
      ]
    }
  }
}
```

---

## Available MCP Tools (All Strictly Read-Only)

All 6 tools advertise MCP annotations `readOnlyHint: true`, `destructiveHint: false`, `idempotentHint: true`, `openWorldHint: false`, and enforce default response truncation bounds (`max_findings=100`, `max_tree_nodes=500`, `max_diff_items=200`, `max_items=500`) with `truncated` and `total_count` metadata.

| Tool Name | What It Does | Key Parameters |
| :--- | :--- | :--- |
| **`step_inspect_summary`** | Extracts ISO 10303-21 header metadata, detected AP (`AP203`/`AP214`/`AP242`), Part-21 Ed.3 `DATA` section counts, entity histogram, `MAPPED_ITEM`/`REPRESENTATION_MAP` counts and notices, units, solid/surface coverage, coordinate envelope, and semantic vs. graphical PMI counts. | `file_path` |
| **`step_get_assembly_tree`** | Traverses `NEXT_ASSEMBLY_USAGE_OCCURRENCE` edges into a multi-level assembly tree with part numbers, revisions, materials, grouped sibling quantities, reference designators, placement origins, orphan detection, `MAX_DEPTH=64` cap, and `max_tree_nodes` truncation. | `file_path`, `max_depth?`, `query?`, `max_tree_nodes?` |
| **`step_extract_bom`** | Computes rolled-up multi-level BOM quantities via memoized DAG traversal (`MAX_DEPTH=64`). Supports `flat_leaves`, `flat_all`, and `indented` modes in `json` or formula-safe `csv`, plus explicit `mapped_item_count` / hybrid instantiation notices. | `file_path`, `mode?`, `output_format?`, `max_items?` |
| **`step_audit_compliance`** | Runs 10 deterministic PDQ & AP242 rules (`STEP-001`..`STEP-010`) with `standard` or `strict_ap242` profiles, ReDoS-guarded `part_number_pattern` (`<= 128` chars), and top-level `scope_disclaimer`. | `file_path`, `profile?`, `part_number_pattern?`, `max_findings?` |
| **`step_diff_revisions`** | Compares baseline (`v1`) vs. revised (`v2`) STEP assemblies for ECO review: added/removed parts, quantity deltas, revision bumps, material upgrades, geometry count shifts, assembly reparenting, and semantic PMI deltas. | `baseline_path`, `revised_path`, `max_diff_items?` |
| **`step_reconcile_bom`** | Cross-checks a STEP assembly's rolled-up BOM against an external `.csv` (`utf-8-sig`/`latin-1`, auto `,`/`;`/`\t` delimiter) or `.json` EBOM, flagging missing parts, unlisted parts, quantity mismatches, revision drift, and material mismatches. | `step_path`, `ebom_path`, `include_assemblies?`, `case_sensitive?`, `max_diff_items?` |

---

## Built-In PDQ & AP242 Audit Rules

| Rule ID | Check | Default Severity |
| :--- | :--- | :---: |
| `STEP-001` | Dangling `#entity` references pointing to undefined IDs | `ERROR` |
| `STEP-002` | Circular parent-child dependency cycles in `NEXT_ASSEMBLY_USAGE_OCCURRENCE` | `ERROR` |
| `STEP-003` | Missing `FILE_SCHEMA` or legacy AP203 schema (`ERROR` under `strict_ap242`) | `WARNING` / `ERROR` |
| `STEP-004` | Missing length unit or conflicting mixed length units (supports bracketed complex SI & imperial conversion units) | `ERROR` |
| `STEP-005` | Leaf part missing solid, faceted, or surface geometry representation (`MANIFOLD_SOLID_BREP`, `BREP_WITH_VOIDS`, `FACETED_BREP`, `SHELL_BASED_SURFACE_MODEL`, `MANIFOLD_SURFACE_SHAPE_REPRESENTATION`, etc.) | `ERROR` |
| `STEP-006` | Empty, placeholder (`Part1`, `Untitled`, `Solid1`), regex-failing part number, or missing revision | `WARNING` |
| `STEP-007` | Duplicate conflicting `PRODUCT` definitions sharing the same part number | `WARNING` |
| `STEP-008` | Leaf part missing material designation (`MATERIAL_DESIGNATION`, `MATERIAL_PROPERTY`, or material `PROPERTY_DEFINITION`) | `WARNING` |
| `STEP-009` | Orphan `PRODUCT_DEFINITION` nodes disconnected from root assembly hierarchy | `WARNING` |
| `STEP-010` | Graphical-only PMI (`DRAUGHTING_CALLOUT`) without machine-readable semantic PMI | `WARNING` / `ERROR` |

---

## Dialect Support & Known Boundaries (`v0.1.0`)

- **Supported:** ISO 10303-21 Clear Text (`.step`, `.stp`, `.p21`) AP203, AP214, and AP242 (including Part-21 Ed.3 multi-`DATA` sections, bracketed multi-supertype complex entities, `\X2\...\X0\` / `\X4\...\X0\` / `\X\hh` / `\S\` extended string escapes, solid/faceted/surface sheet-metal geometry, and streaming geometry-coordinate skipping for large assemblies).
- **Explicit Diagnostics (Not Supported in v0.1.0):** Compressed `.stpz` (gzip/zip) archives return `STEP_UNSUPPORTED_COMPRESSED_STPZ` and STEP Part-28 XML (`<?xml`) files return `STEP_UNSUPPORTED_PART28_XML`. `MAPPED_ITEM` / `REPRESENTATION_MAP` entities are counted and surfaced with explicit notices, without full 3D transform-matrix expansion.

---

## Security & Privacy Model

Designed for offline, air-gapped, and NDA-sensitive engineering workflows:

1. **Strictly Read-Only:** Never modifies, creates, or deletes CAD or BOM files.
2. **Canonical Path Sandboxing:** Every path is canonicalized with `os.path.realpath` and verified via `os.path.commonpath` against configured `--root` directories — preventing `../` traversal, symlink escapes, and prefix-collision attacks.
3. **Host-Safe Output Guardrails:** Control-character stripping (`\x00-\x1f`), 256-character attribute capping, CSV formula neutralization, ReDoS regex validation, `MAX_DEPTH = 64` DAG traversal bounds, and response item truncation.
4. **Zero Network Egress & Zero Telemetry:** Pure local `stdio` JSON-RPC 2.0 and CLI execution with zero outbound HTTP calls and zero external dependencies.

Full security guidance is documented in [SECURITY.md](SECURITY.md).

---

## Notices & License

Released under the **MIT License** (see [LICENSE](LICENSE)).

Third-party CAD, standard, and AI client names (ISO 10303, SolidWorks, NX, Creo, CATIA, FreeCAD, Onshape, Claude, Cursor, Windsurf) are trademarks of their respective owners and are referenced solely in a descriptive, nominative capacity with no implied affiliation or endorsement.
