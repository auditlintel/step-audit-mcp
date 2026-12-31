"""End-to-end live subprocess stdio MCP JSON-RPC 2.0 protocol tests."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict

SERVER_ROOT = Path(__file__).resolve().parent.parent
SRC_DIR = SERVER_ROOT / "src"
SERVER_SCRIPT = SERVER_ROOT / "server.py"
FIXTURES_DIR = SERVER_ROOT / "fixtures"


def _subprocess_env(extra: Dict[str, str] | None = None) -> Dict[str, str]:
    env = dict(os.environ)
    existing = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing}" if existing else str(SRC_DIR)
    if extra:
        env.update(extra)
    return env


class _NdjsonMcpClient:
    """Minimal real stdio JSON-RPC 2.0 client using standard MCP NDJSON framing."""

    def __init__(self, root_dir: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, str(SERVER_SCRIPT), "--root", str(root_dir)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(SERVER_ROOT),
        )
        assert self.proc.stdin is not None
        assert self.proc.stdout is not None

    def send_raw(self, raw_line: bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(raw_line)
        self.proc.stdin.flush()

    def send_json(self, obj: Dict[str, Any]) -> None:
        payload = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        self.send_raw(payload)

    def recv_json(self) -> Dict[str, Any]:
        assert self.proc.stdout is not None
        line = self.proc.stdout.readline()
        if not line:
            stderr_text = self.proc.stderr.read().decode("utf-8", errors="replace") if self.proc.stderr else ""
            raise RuntimeError(f"MCP server closed stdout unexpectedly. stderr={stderr_text!r}")
        return json.loads(line.decode("utf-8"))

    def request(self, req_id: int, method: str, params: Dict[str, Any] | None = None) -> Dict[str, Any]:
        msg: Dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
        if params is not None:
            msg["params"] = params
        self.send_json(msg)
        return self.recv_json()

    def close(self) -> tuple[int, str]:
        if self.proc.stdin and not self.proc.stdin.closed:
            self.proc.stdin.close()
        stderr_out = ""
        if self.proc.stderr and not self.proc.stderr.closed:
            stderr_out = self.proc.stderr.read().decode("utf-8", errors="replace")
            self.proc.stderr.close()
        if self.proc.stdout and not self.proc.stdout.closed:
            self.proc.stdout.close()
        rc = self.proc.wait(timeout=5)
        return rc, stderr_out


class TestMcpStdioE2E(unittest.TestCase):
    def test_full_ndjson_protocol_and_all_6_tools(self) -> None:
        client = _NdjsonMcpClient(FIXTURES_DIR)
        try:
            # 1. initialize
            init_resp = client.request(
                1,
                "initialize",
                {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "e2e-harness", "version": "1.0.0"},
                },
            )
            self.assertEqual(init_resp["id"], 1)
            self.assertEqual(init_resp["result"]["protocolVersion"], "2025-03-26")
            self.assertEqual(init_resp["result"]["serverInfo"]["name"], "step-audit-mcp")
            self.assertIn("tools", init_resp["result"]["capabilities"])

            # 2. notifications/initialized must emit ZERO response; verify next line is ping id=2
            client.send_json({"jsonrpc": "2.0", "method": "notifications/initialized"})
            ping_resp = client.request(2, "ping")
            self.assertEqual(ping_resp["id"], 2)
            self.assertEqual(ping_resp["result"], {})

            # 3. tools/list
            list_resp = client.request(3, "tools/list")
            tools = list_resp["result"]["tools"]
            tool_names = [t["name"] for t in tools]
            self.assertEqual(
                tool_names,
                [
                    "step_inspect_summary",
                    "step_get_assembly_tree",
                    "step_extract_bom",
                    "step_audit_compliance",
                    "step_diff_revisions",
                    "step_reconcile_bom",
                ],
            )
            for t in tools:
                self.assertTrue(t["annotations"]["readOnlyHint"])
                self.assertFalse(t["annotations"]["destructiveHint"])

            # 4. Call Tool 1: step_inspect_summary
            r4 = client.request(
                4,
                "tools/call",
                {"name": "step_inspect_summary", "arguments": {"file_path": "actuator_assembly_v1.step"}},
            )
            self.assertFalse(r4["result"]["isError"])
            s1 = r4["result"]["structuredContent"]
            self.assertEqual(s1["header"]["detected_ap"], "AP242")
            self.assertEqual(s1["statistics"]["leaf_part_nodes"], 5)

            # 5. Call Tool 2: step_get_assembly_tree
            r5 = client.request(
                5,
                "tools/call",
                {"name": "step_get_assembly_tree", "arguments": {"file_path": "actuator_assembly_v1.step"}},
            )
            self.assertFalse(r5["result"]["isError"])
            self.assertEqual(r5["result"]["structuredContent"]["roots"][0]["part_number"], "ASM-1000")

            # 6. Call Tool 3: step_extract_bom (CSV output)
            r6 = client.request(
                6,
                "tools/call",
                {
                    "name": "step_extract_bom",
                    "arguments": {
                        "file_path": "actuator_assembly_v1.step",
                        "mode": "flat_leaves",
                        "output_format": "csv",
                    },
                },
            )
            self.assertFalse(r6["result"]["isError"])
            bom = r6["result"]["structuredContent"]
            self.assertEqual(bom["total_part_instances"], 11)
            self.assertIn("PRT-1101,Planetary Gear 20T,A,part,3,4140 Alloy Steel", bom["csv"])

            # 7. Call Tool 4: step_audit_compliance (clean -> 0 findings, defective -> 10/10 findings)
            r7a = client.request(
                7,
                "tools/call",
                {
                    "name": "step_audit_compliance",
                    "arguments": {"file_path": "actuator_assembly_v1.step", "profile": "strict_ap242"},
                },
            )
            self.assertTrue(r7a["result"]["structuredContent"]["passed"])
            self.assertEqual(r7a["result"]["structuredContent"]["summary"]["rules_triggered"], 0)
            self.assertIn("scope_disclaimer", r7a["result"]["structuredContent"])

            r7b = client.request(
                8,
                "tools/call",
                {
                    "name": "step_audit_compliance",
                    "arguments": {"file_path": "defective_supplier_export.step", "profile": "strict_ap242"},
                },
            )
            self.assertFalse(r7b["result"]["structuredContent"]["passed"])
            self.assertEqual(r7b["result"]["structuredContent"]["summary"]["rules_triggered"], 10)

            # 8. Call Tool 5: step_diff_revisions (v1 vs v2)
            r9 = client.request(
                9,
                "tools/call",
                {
                    "name": "step_diff_revisions",
                    "arguments": {
                        "baseline_path": "actuator_assembly_v1.step",
                        "revised_path": "actuator_assembly_v2.step",
                    },
                },
            )
            self.assertFalse(r9["result"]["isError"])
            diff = r9["result"]["structuredContent"]
            self.assertTrue(diff["has_changes"])
            self.assertIn("scope_disclaimer", diff)
            self.assertEqual(diff["change_summary"]["added_parts"], 2)
            self.assertEqual(diff["change_summary"]["removed_parts"], 1)

            # 9. Call Tool 6: step_reconcile_bom (clean & drifted)
            r10 = client.request(
                10,
                "tools/call",
                {
                    "name": "step_reconcile_bom",
                    "arguments": {
                        "step_path": "actuator_assembly_v1.step",
                        "ebom_path": "actuator_ebom_v1.csv",
                    },
                },
            )
            self.assertTrue(r10["result"]["structuredContent"]["reconciled"])
            self.assertIn("scope_disclaimer", r10["result"]["structuredContent"])

            r11 = client.request(
                11,
                "tools/call",
                {
                    "name": "step_reconcile_bom",
                    "arguments": {
                        "step_path": "actuator_assembly_v1.step",
                        "ebom_path": "actuator_ebom_drift.csv",
                    },
                },
            )
            self.assertFalse(r11["result"]["structuredContent"]["reconciled"])
            self.assertEqual(r11["result"]["structuredContent"]["summary"]["missing_in_step"], 1)
            self.assertEqual(r11["result"]["structuredContent"]["summary"]["unlisted_in_ebom"], 1)

            # 10. Negative protocol & security tests
            # 10a. Parse error (-32700)
            client.send_raw(b"{not valid json\n")
            parse_err = client.recv_json()
            self.assertEqual(parse_err["error"]["code"], -32700)

            # 10b. Invalid request (-32600)
            client.send_json({"jsonrpc": "1.0", "id": 12, "method": "ping"})
            inv_req = client.recv_json()
            self.assertEqual(inv_req["error"]["code"], -32600)

            # 10c. Method not found (-32601)
            no_method = client.request(13, "resources/write")
            self.assertEqual(no_method["error"]["code"], -32601)

            # 10d. Unknown tool (-32602)
            bad_tool = client.request(14, "tools/call", {"name": "delete_everything", "arguments": {}})
            self.assertEqual(bad_tool["error"]["code"], -32602)

            # 10e. Unexpected extra argument (-32602)
            extra_arg = client.request(
                15,
                "tools/call",
                {
                    "name": "step_inspect_summary",
                    "arguments": {"file_path": "actuator_assembly_v1.step", "write_mode": True},
                },
            )
            self.assertEqual(extra_arg["error"]["code"], -32602)

            # 10f. Path traversal escape blocked cleanly via isError=True
            escape = client.request(
                16,
                "tools/call",
                {"name": "step_inspect_summary", "arguments": {"file_path": "../../etc/passwd"}},
            )
            self.assertTrue(escape["result"]["isError"])
            err_body = json.loads(escape["result"]["content"][0]["text"])
            self.assertEqual(err_body["error_type"], "SandboxViolationError")

            # 10g. Missing file handled cleanly
            missing = client.request(
                17,
                "tools/call",
                {"name": "step_inspect_summary", "arguments": {"file_path": "does_not_exist.step"}},
            )
            self.assertTrue(missing["result"]["isError"])
            err_body2 = json.loads(missing["result"]["content"][0]["text"])
            self.assertEqual(err_body2["error_type"], "FileNotFoundError")

            # 10h. Invalid regex parameter handled cleanly
            bad_regex = client.request(
                18,
                "tools/call",
                {
                    "name": "step_audit_compliance",
                    "arguments": {
                        "file_path": "actuator_assembly_v1.step",
                        "part_number_pattern": "[unclosed",
                    },
                },
            )
            self.assertTrue(bad_regex["result"]["isError"])
            err_body3 = json.loads(bad_regex["result"]["content"][0]["text"])
            self.assertEqual(err_body3["error_type"], "ValueError")
        finally:
            rc, stderr_out = client.close()
            self.assertEqual(rc, 0, f"Expected clean exit 0, got {rc}; stderr={stderr_out!r}")
            self.assertEqual(stderr_out.strip(), "", "Stdout/stderr must remain clean during normal stdio session.")

    def test_content_length_framed_stdio_compatibility(self) -> None:
        proc = subprocess.Popen(
            [sys.executable, "-m", "step_audit_mcp", "serve", "--root", str(FIXTURES_DIR)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(SERVER_ROOT),
            env=_subprocess_env(),
        )
        assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
        try:
            body = json.dumps({"jsonrpc": "2.0", "id": 99, "method": "ping"}).encode("utf-8")
            frame = f"Content-Length: {len(body)}\r\n\r\n".encode("ascii") + body
            proc.stdin.write(frame)
            proc.stdin.flush()
            proc.stdin.close()

            header = proc.stdout.readline().decode("ascii")
            self.assertTrue(header.lower().startswith("content-length:"))
            length = int(header.split(":", 1)[1].strip())
            sep = proc.stdout.readline()
            self.assertIn(sep, (b"\r\n", b"\n"))
            resp_bytes = proc.stdout.read(length)
            resp = json.loads(resp_bytes.decode("utf-8"))
            self.assertEqual(resp, {"jsonrpc": "2.0", "id": 99, "result": {}})
        finally:
            if not proc.stdin.closed:
                proc.stdin.close()
            proc.stdout.close()
            proc.stderr.close()
            rc = proc.wait(timeout=5)
            self.assertEqual(rc, 0)

    def test_env_allowed_roots_and_corrupt_stpz_xml_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            corrupt = Path(tmp) / "broken.step"
            corrupt.write_text("CORRUPT_HEADER_NOT_ISO_10303\n", encoding="utf-8")
            stpz = Path(tmp) / "compressed.stpz"
            stpz.write_bytes(b"\x1f\x8b\x08\x00fake-gzip-step")
            xml_step = Path(tmp) / "part28.stpx"
            xml_step.write_text('<?xml version="1.0" encoding="UTF-8"?><iso_10303_28/>', encoding="utf-8")

            env = _subprocess_env({"STEP_AUDIT_ALLOWED_ROOTS": tmp})
            proc = subprocess.Popen(
                [sys.executable, str(SERVER_SCRIPT)],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(SERVER_ROOT),
                env=env,
            )
            assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
            try:
                for idx, (fname, expected_code) in enumerate(
                    [
                        ("broken.step", "STEP_INVALID_HEADER"),
                        ("compressed.stpz", "STEP_UNSUPPORTED_COMPRESSED_STPZ"),
                        ("part28.stpx", "STEP_UNSUPPORTED_PART28_XML"),
                    ],
                    start=1,
                ):
                    req = {
                        "jsonrpc": "2.0",
                        "id": idx,
                        "method": "tools/call",
                        "params": {"name": "step_inspect_summary", "arguments": {"file_path": fname}},
                    }
                    proc.stdin.write((json.dumps(req) + "\n").encode("utf-8"))
                    proc.stdin.flush()
                    resp = json.loads(proc.stdout.readline().decode("utf-8"))
                    self.assertTrue(resp["result"]["isError"])
                    body = json.loads(resp["result"]["content"][0]["text"])
                    self.assertEqual(body["error_type"], "StepParseError")
                    self.assertEqual(body["error_code"], expected_code)
                proc.stdin.close()
            finally:
                proc.stdout.close()
                proc.stderr.close()
                self.assertEqual(proc.wait(timeout=5), 0)


if __name__ == "__main__":
    unittest.main()
