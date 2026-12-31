"""Comprehensive unit and integration tests for parser, analyzer, rules, and sandbox."""

from __future__ import annotations

import csv
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if _SRC_DIR.is_dir() and str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from step_audit_mcp.analyzer import (
    analyze_step,
    audit_compliance,
    diff_revisions,
    extract_bom,
    get_assembly_tree,
    inspect_summary,
    reconcile_bom,
)
from step_audit_mcp.security import EBOM_EXTENSIONS, STEP_EXTENSIONS, PathSandbox, SandboxViolationError
from step_audit_mcp.step_parser import StepParseError, parse_step_file, parse_step_text

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "fixtures"


class TestStepParserEdgeCases(unittest.TestCase):
    def test_comments_escaped_quotes_and_hash_inside_strings(self) -> None:
        sample = """ISO-10303-21;
HEADER;
/* comment outside string */
FILE_DESCRIPTION(('Part ''A'' /* not a comment */ ref #9999'),'2;1');
FILE_NAME('edge.step','2026-01-01T00:00:00Z',('O''Connor'),('Lab'),'v1','CAD','');
FILE_SCHEMA(('AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF'));
ENDSEC;
DATA;
#1 = ( LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.) );
#2 = PRODUCT('PRT-01','Bracket ''#9999'' /* literal */','Desc',(#1));
#3 = PRODUCT_DEFINITION_FORMATION('A','',#2);
#4 = PRODUCT_DEFINITION('PD-1','',#3,#1);
ENDSEC;
END-ISO-10303-21;
"""
        doc = parse_step_text(sample, "edge.step")
        self.assertEqual(doc.header.detected_ap, "AP242")
        self.assertEqual(doc.header.authors, ["O'Connor"])
        self.assertTrue(doc.entities[1].is_complex)
        self.assertIn("SI_UNIT", doc.entities[1].component_map())
        # '#9999' inside string literal must NOT appear in referenced_ids
        self.assertEqual(doc.entities[2].referenced_ids, (1,))
        self.assertEqual(doc.entities[2].args[1], "Bracket '#9999' /* literal */")

    def test_valid_imperial_inch_unit_has_no_false_unit_conflict(self) -> None:
        sample = """ISO-10303-21;
HEADER;
FILE_DESCRIPTION(('Imperial Part'),'2;1');
FILE_NAME('inch_part.step','2026-01-01T00:00:00Z',('Eng'),('Lab'),'v1','CAD','');
FILE_SCHEMA(('AP242_MANAGED_MODEL_BASED_3D_ENGINEERING_MIM_LF'));
ENDSEC;
DATA;
#10 = ( LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.) );
#11 = LENGTH_MEASURE_WITH_UNIT(LENGTH_MEASURE(25.4),#10);
#12 = ( CONVERSION_BASED_UNIT('INCH',#11) LENGTH_UNIT() NAMED_UNIT(#13) );
#13 = DIMENSIONAL_EXPONENTS(1.0,0.0,0.0,0.0,0.0,0.0,0.0);
#14 = ( GEOMETRIC_REPRESENTATION_CONTEXT(3) GLOBAL_UNIT_ASSIGNED_CONTEXT((#12)) REPRESENTATION_CONTEXT('Imperial','3D') );
#20 = PRODUCT('PRT-1000','Imperial Plate','',());
#21 = PRODUCT_DEFINITION_FORMATION('A','',#20);
#22 = PRODUCT_DEFINITION('PD','',#21,#14);
#23 = PRODUCT_DEFINITION_SHAPE('','',#22);
#24 = CLOSED_SHELL('S',());
#25 = MANIFOLD_SOLID_BREP('B',#24);
#26 = ADVANCED_BREP_SHAPE_REPRESENTATION('R',(#25),#14);
#27 = SHAPE_DEFINITION_REPRESENTATION(#23,#26);
#28 = MATERIAL_DESIGNATION('6061-T6',(#23));
ENDSEC;
END-ISO-10303-21;
"""
        analyzed = analyze_step(parse_step_text(sample, "inch_part.step"))
        self.assertEqual(analyzed.length_units, ["in"])
        audit = audit_compliance(analyzed, profile="standard")
        self.assertTrue(audit["passed"])
        self.assertEqual(audit["summary"]["rules_triggered"], 0)

    def test_nested_subassembly_bom_multiplication(self) -> None:
        # Root has 2x SUB-A; each SUB-A has 3x BOLT-1 => total 6x BOLT-1
        sample = """ISO-10303-21;
HEADER;
FILE_SCHEMA(('AUTOMOTIVE_DESIGN'));
ENDSEC;
DATA;
#1 = ( LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.) );
#10 = PRODUCT('ROOT','Top','',());
#11 = PRODUCT_DEFINITION_FORMATION('A','',#10);
#12 = PRODUCT_DEFINITION('R','',#11,#1);
#20 = PRODUCT('SUB-A','Module','',());
#21 = PRODUCT_DEFINITION_FORMATION('A','',#20);
#22 = PRODUCT_DEFINITION('S','',#21,#1);
#30 = PRODUCT('BOLT-1','M4 Bolt','',());
#31 = PRODUCT_DEFINITION_FORMATION('A','',#30);
#32 = PRODUCT_DEFINITION('B','',#31,#1);
#40 = NEXT_ASSEMBLY_USAGE_OCCURRENCE('1','S1','',#12,#22,'');
#41 = NEXT_ASSEMBLY_USAGE_OCCURRENCE('2','S2','',#12,#22,'');
#42 = NEXT_ASSEMBLY_USAGE_OCCURRENCE('3','B1','',#22,#32,'');
#43 = NEXT_ASSEMBLY_USAGE_OCCURRENCE('4','B2','',#22,#32,'');
#44 = NEXT_ASSEMBLY_USAGE_OCCURRENCE('5','B3','',#22,#32,'');
ENDSEC;
END-ISO-10303-21;
"""
        analyzed = analyze_step(parse_step_text(sample, "mult.step"))
        bom = extract_bom(analyzed, mode="flat_leaves", output_format="json")
        self.assertEqual(len(bom["items"]), 1)
        self.assertEqual(bom["items"][0]["part_number"], "BOLT-1")
        self.assertEqual(bom["items"][0]["total_quantity"], 6)

    def test_malformed_inputs_raise_step_parse_error(self) -> None:
        bad_samples = [
            "",
            "NOT A STEP FILE",
            "ISO-10303-21;\nHEADER;\nENDSEC;\nEND-ISO-10303-21;",  # missing DATA
            "ISO-10303-21;\nHEADER;\n/* unterminated comment\nDATA;\nENDSEC;",
            "ISO-10303-21;\nDATA;\n#1 = PRODUCT('unterminated);\nENDSEC;",
        ]
        for idx, text in enumerate(bad_samples):
            with self.subTest(case=idx):
                with self.assertRaises(StepParseError):
                    parse_step_text(text)


class TestIndustrialFixturesAnalysis(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.v1 = analyze_step(parse_step_file(FIXTURES_DIR / "actuator_assembly_v1.step", "actuator_assembly_v1.step"))
        cls.v2 = analyze_step(parse_step_file(FIXTURES_DIR / "actuator_assembly_v2.step", "actuator_assembly_v2.step"))
        cls.defective = analyze_step(
            parse_step_file(FIXTURES_DIR / "defective_supplier_export.step", "defective_supplier_export.step")
        )

    def test_inspect_summary_clean_v1(self) -> None:
        summary = inspect_summary(self.v1)
        self.assertEqual(summary["header"]["detected_ap"], "AP242")
        self.assertEqual(summary["units"]["length"], ["mm"])
        self.assertEqual(summary["units"]["angle"], ["rad"])
        self.assertEqual(summary["units"]["mass"], ["kg"])
        self.assertEqual(summary["statistics"]["assembly_nodes"], 2)
        self.assertEqual(summary["statistics"]["leaf_part_nodes"], 5)
        self.assertEqual(summary["statistics"]["max_assembly_depth"], 2)
        self.assertEqual(summary["statistics"]["dangling_reference_count"], 0)
        self.assertEqual(summary["geometry_coverage"]["leaf_parts_with_geometry"], 5)
        self.assertEqual(summary["geometry_coverage"]["leaf_parts_missing_geometry"], 0)
        self.assertEqual(summary["geometry_coverage"]["total_solid_breps"], 5)
        self.assertEqual(summary["pmi_inventory"]["semantic_pmi_total"], 4)
        self.assertEqual(summary["pmi_inventory"]["graphical_pmi_total"], 0)
        self.assertEqual(summary["geometry_coverage"]["coordinate_envelope"]["span"], [170.0, 120.0, 130.0])

    def test_get_assembly_tree_depth_and_query(self) -> None:
        full_tree = get_assembly_tree(self.v1)
        self.assertEqual(len(full_tree["roots"]), 1)
        root = full_tree["roots"][0]
        self.assertEqual(root["part_number"], "ASM-1000")
        self.assertEqual(len(root["children"]), 3)  # SUB-1100, PRT-1201, FST-1301
        gearbox = root["children"][0]
        self.assertEqual(gearbox["part_number"], "SUB-1100")
        gear_entry = gearbox["children"][0]
        self.assertEqual(gear_entry["part_number"], "PRT-1101")
        self.assertEqual(gear_entry["quantity_in_parent"], 3)
        self.assertEqual(len(gear_entry["placement_origins"]), 3)

        shallow = get_assembly_tree(self.v1, max_depth=1)
        self.assertNotIn("children", shallow["roots"][0]["children"][0])

        filtered = get_assembly_tree(self.v1, query="4140")
        self.assertEqual(len(filtered["roots"]), 1)
        self.assertEqual(len(filtered["roots"][0]["children"]), 1)
        self.assertEqual(filtered["roots"][0]["children"][0]["children"][0]["part_number"], "PRT-1101")

    def test_extract_bom_modes_and_csv(self) -> None:
        flat = extract_bom(self.v1, mode="flat_leaves", output_format="csv")
        self.assertEqual(flat["unique_line_items"], 5)
        self.assertEqual(flat["total_part_instances"], 11)
        qty_map = {item["part_number"]: item["total_quantity"] for item in flat["items"]}
        self.assertEqual(
            qty_map,
            {"FST-1301": 4, "PRT-1101": 3, "PRT-1102": 1, "PRT-1103": 2, "PRT-1201": 1},
        )
        # Validate CSV parses cleanly with matching row count and material extracted via PROPERTY_DEFINITION
        rows = list(csv.DictReader(io.StringIO(flat["csv"])))
        self.assertEqual(len(rows), 5)
        fst_row = next(r for r in rows if r["part_number"] == "FST-1301")
        self.assertEqual(fst_row["material"], "304 Stainless Steel")

        indented = extract_bom(self.v1, mode="indented", output_format="json")
        levels = {r["part_number"]: r["level"] for r in indented["items"]}
        self.assertEqual(levels["ASM-1000"], "1")
        self.assertEqual(levels["SUB-1100"], "1.1")
        self.assertEqual(levels["PRT-1101"], "1.1.1")

    def test_audit_compliance_zero_false_positives_on_clean_v1(self) -> None:
        for prof in ("standard", "strict_ap242"):
            with self.subTest(profile=prof):
                res = audit_compliance(
                    self.v1,
                    profile=prof,
                    part_number_pattern=r"^(ASM|SUB|PRT|FST)-\d{4}$",
                )
                self.assertTrue(res["passed"])
                self.assertEqual(res["summary"]["rules_triggered"], 0)
                self.assertEqual(res["summary"]["error_count"], 0)
                self.assertEqual(res["summary"]["warning_count"], 0)
                self.assertEqual(res["findings"], [])

    def test_audit_compliance_100pct_recall_on_defective_fixture(self) -> None:
        res = audit_compliance(self.defective, profile="strict_ap242")
        self.assertFalse(res["passed"])
        expected_rules = [f"STEP-{i:03d}" for i in range(1, 11)]
        self.assertEqual(res["summary"]["triggered_rule_ids"], expected_rules)
        self.assertEqual(res["summary"]["rules_triggered"], 10)

    def test_diff_revisions_v1_vs_v2_and_identity(self) -> None:
        same = diff_revisions(self.v1, self.v1)
        self.assertFalse(same["has_changes"])

        diff = diff_revisions(self.v1, self.v2)
        self.assertTrue(diff["has_changes"])
        self.assertEqual([p["part_number"] for p in diff["added_parts"]], ["PRT-1104", "PRT-1202"])
        self.assertEqual([p["part_number"] for p in diff["removed_parts"]], ["PRT-1201"])
        self.assertEqual(len(diff["quantity_changes"]), 1)
        self.assertEqual(diff["quantity_changes"][0]["part_number"], "FST-1301")
        self.assertEqual(diff["quantity_changes"][0]["delta"], 2)

        rev_pns = {r["part_number"] for r in diff["revision_changes"]}
        self.assertEqual(rev_pns, {"ASM-1000", "SUB-1100", "PRT-1101"})

        self.assertEqual(len(diff["material_changes"]), 1)
        self.assertEqual(diff["material_changes"][0]["part_number"], "PRT-1101")
        self.assertEqual(diff["material_changes"][0]["revised_material"], "4340 Alloy Steel")

        self.assertEqual(len(diff["semantic_pmi_changes"]), 1)
        self.assertEqual(diff["semantic_pmi_changes"][0]["pmi_type"], "PERPENDICULARITY_TOLERANCE")
        self.assertEqual(diff["semantic_pmi_changes"][0]["delta"], 1)

    def test_reconcile_bom_clean_drift_and_json(self) -> None:
        clean = reconcile_bom(
            self.v1,
            ebom_path=FIXTURES_DIR / "actuator_ebom_v1.csv",
            ebom_display_name="actuator_ebom_v1.csv",
        )
        self.assertTrue(clean["reconciled"])
        self.assertEqual(clean["summary"]["match_rate_pct"], 100.0)

        drift = reconcile_bom(
            self.v1,
            ebom_path=FIXTURES_DIR / "actuator_ebom_drift.csv",
            ebom_display_name="actuator_ebom_drift.csv",
        )
        self.assertFalse(drift["reconciled"])
        self.assertEqual([r["part_number"] for r in drift["missing_in_step"]], ["PRT-9999"])
        self.assertEqual([r["part_number"] for r in drift["unlisted_in_ebom"]], ["PRT-1103"])
        self.assertEqual([r["part_number"] for r in drift["quantity_mismatches"]], ["FST-1301"])
        self.assertEqual([r["part_number"] for r in drift["revision_mismatches"]], ["PRT-1101"])
        self.assertEqual([r["part_number"] for r in drift["material_mismatches"]], ["PRT-1102"])

        # Also validate JSON EBOM input format
        with tempfile.TemporaryDirectory() as tmp:
            jpath = Path(tmp) / "ebom.json"
            jpath.write_text(
                json.dumps(
                    {
                        "items": [
                            {"pn": "FST-1301", "qty": 4, "rev": "A", "material": "304 Stainless Steel"},
                            {"pn": "PRT-1101", "qty": 3, "rev": "A", "material": "4140 Alloy Steel"},
                            {"pn": "PRT-1102", "qty": 1, "rev": "A", "material": "6061-T6 Aluminum"},
                            {"pn": "PRT-1103", "qty": 2, "rev": "A", "material": "52100 Chrome Steel"},
                            {"pn": "PRT-1201", "qty": 1, "rev": "A", "material": "6061-T6 Aluminum"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            jres = reconcile_bom(self.v1, ebom_path=jpath, ebom_display_name="ebom.json")
            self.assertTrue(jres["reconciled"])


class TestPathSandboxSecurity(unittest.TestCase):
    def test_sandbox_blocks_traversal_symlinks_prefix_collision_and_extensions(self) -> None:
        with tempfile.TemporaryDirectory() as base_tmp:
            base = Path(base_tmp)
            root = base / "workspace"
            sibling = base / "workspace_evil"
            root.mkdir()
            sibling.mkdir()

            good_step = root / "ok.step"
            good_step.write_text("ISO-10303-21;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n", encoding="utf-8")

            secret_step = sibling / "secret.step"
            secret_step.write_text("ISO-10303-21;\nDATA;\nENDSEC;\nEND-ISO-10303-21;\n", encoding="utf-8")

            bad_ext = root / "script.py"
            bad_ext.write_text("print('hi')\n", encoding="utf-8")

            escape_link = root / "escape.step"
            os.symlink(secret_step, escape_link)

            sandbox = PathSandbox([root], max_file_size_bytes=1024)

            # Valid file resolves cleanly
            resolved = sandbox.resolve_file("ok.step", STEP_EXTENSIONS)
            self.assertEqual(resolved, good_step.resolve())
            self.assertEqual(sandbox.display_path(resolved), "ok.step")

            # Traversal blocked
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("../workspace_evil/secret.step", STEP_EXTENSIONS)

            # Prefix-collision sibling absolute path blocked
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file(str(secret_step), STEP_EXTENSIONS)

            # Symlink escape blocked
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("escape.step", STEP_EXTENSIONS)

            # Disallowed extension blocked
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("script.py", STEP_EXTENSIONS)

            # Null byte and remote URI blocked
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("ok.step\x00.csv", STEP_EXTENSIONS)
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("https://example.com/a.step", STEP_EXTENSIONS)

            # Oversized file blocked
            big_csv = root / "big.csv"
            big_csv.write_text("a" * 2048, encoding="utf-8")
            with self.assertRaises(SandboxViolationError):
                sandbox.resolve_file("big.csv", EBOM_EXTENSIONS)


if __name__ == "__main__":
    unittest.main()
