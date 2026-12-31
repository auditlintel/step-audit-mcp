"""Industrial STEP assembly analyzer, BOM extractor, PDQ auditor, ECO differ, and EBOM reconciler."""

from __future__ import annotations

import csv
import io
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

from .step_parser import (
    StepDocument,
    StepEntity,
    StepEnum,
    StepRef,
    sanitize_step_string,
)

# Hard traversal & output guardrails (D-P0-2)
MAX_DEPTH = 64
DEFAULT_MAX_FINDINGS = 100
DEFAULT_MAX_TREE_NODES = 500
DEFAULT_MAX_DIFF_ITEMS = 200
DEFAULT_MAX_BOM_ITEMS = 500
MAX_PART_NUMBER_PATTERN_LEN = 128
_MAX_FINDING_ENTITY_SAMPLE = 50
_MAX_SUMMARY_WARNINGS = 50

# Built-in engineering scope disclaimer (D-P0-5)
SCOPE_DISCLAIMER = (
    "Semantic structure and metadata verification only (ISO 10303-21 Part 21 entity graph). "
    "Does not perform 3D B-rep geometric clash, wall-thickness, mass-property, or regulatory/safety "
    "certification checks; engineers remain responsible for final manufacturing release sign-off."
)

# CSV formula injection prefixes neutralized by prepending a single quote (D-P0-3)
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@", "\t", "\r")

# Geometry entities indicating real solid or faceted/mesh body presence (D-P0-1).
SOLID_GEOMETRY_TYPES: Set[str] = {
    "MANIFOLD_SOLID_BREP",
    "BREP_WITH_VOIDS",
    "FACETED_BREP",
    "TESSELLATED_SOLID",
    "COMPLEX_TRIANGULATED_SOLID",
    "CSG_SOLID",
    "EXTRUDED_AREA_SOLID",
    "REVOLVED_AREA_SOLID",
    "SWEPT_AREA_SOLID",
    "FACETED_BREP_SHAPE_REPRESENTATION",
    "TESSELLATED_SHAPE_REPRESENTATION",
}

# Surface / sheet-metal geometry entities recognized as valid geometry (D-P0-1).
SURFACE_GEOMETRY_TYPES: Set[str] = {
    "SHELL_BASED_SURFACE_MODEL",
    "FACE_BASED_SURFACE_MODEL",
    "MANIFOLD_SURFACE_SHAPE_REPRESENTATION",
    "GEOMETRICALLY_BOUNDED_SURFACE_SHAPE_REPRESENTATION",
    "OPEN_SHELL",
    "CLOSED_SHELL",
    "ORIENTED_CLOSED_SHELL",
    "ADVANCED_FACE",
    "FACE_SURFACE",
    "GEOMETRIC_SET",
    "GEOMETRIC_CURVE_SET",
    "TESSELLATED_SURFACE_SET",
    "TESSELLATED_SHELL",
    "TRIANGULATED_FACE",
    "COMPLEX_TRIANGULATED_FACE",
}

# Machine-readable semantic PMI / GD&T entities (ISO 10303-242 MBD).
SEMANTIC_PMI_TYPES: Set[str] = {
    "GEOMETRIC_TOLERANCE",
    "FLATNESS_TOLERANCE",
    "STRAIGHTNESS_TOLERANCE",
    "ROUNDNESS_TOLERANCE",
    "CYLINDRICITY_TOLERANCE",
    "PERPENDICULARITY_TOLERANCE",
    "PARALLELISM_TOLERANCE",
    "ANGULARITY_TOLERANCE",
    "POSITION_TOLERANCE",
    "CONCENTRICITY_TOLERANCE",
    "SYMMETRY_TOLERANCE",
    "SURFACE_PROFILE_TOLERANCE",
    "LINE_PROFILE_TOLERANCE",
    "CIRCULAR_RUNOUT_TOLERANCE",
    "TOTAL_RUNOUT_TOLERANCE",
    "DIMENSIONAL_SIZE",
    "DIMENSIONAL_LOCATION",
    "ANGULAR_SIZE",
    "ANGULAR_LOCATION",
    "DATUM_FEATURE",
    "DATUM",
    "DATUM_SYSTEM",
    "PLUS_MINUS_TOLERANCE",
    "LIMITS_AND_FITS",
}

# Human-readable graphical/presentation PMI entities (not machine-interpretable by CMM/CAM).
GRAPHICAL_PMI_TYPES: Set[str] = {
    "DRAUGHTING_CALLOUT",
    "ANNOTATION_OCCURRENCE",
    "ANNOTATION_CURVE_OCCURRENCE",
    "ANNOTATION_FILL_AREA_OCCURRENCE",
    "ANNOTATION_TEXT_OCCURRENCE",
    "TESSELLATED_ANNOTATION_OCCURRENCE",
}

GENERIC_PART_RE = re.compile(
    r"^(part\s*\d*|solid\s*\d*|body\s*\d*|untitled|default|component\s*\d*|assembly\s*\d*|asm\s*\d*|none|n/?a|tbd|temp|new\s*part)$",
    re.IGNORECASE,
)

SI_PREFIX_MAP = {
    "MILLI": "m",
    "CENTI": "c",
    "DECI": "d",
    "KILO": "k",
    "MICRO": "u",
    "NANO": "n",
}

SI_BASE_MAP = {
    "METRE": "m",
    "GRAM": "g",
    "RADIAN": "rad",
    "STERADIAN": "sr",
    "SECOND": "s",
    "KELVIN": "K",
}

CONVERSION_UNIT_MAP = {
    "INCH": ("in", "length"),
    "INCHES": ("in", "length"),
    "IN": ("in", "length"),
    "FOOT": ("ft", "length"),
    "FEET": ("ft", "length"),
    "FT": ("ft", "length"),
    "MILLIMETRE": ("mm", "length"),
    "MILLIMETER": ("mm", "length"),
    "MM": ("mm", "length"),
    "CENTIMETRE": ("cm", "length"),
    "CENTIMETER": ("cm", "length"),
    "CM": ("cm", "length"),
    "METRE": ("m", "length"),
    "METER": ("m", "length"),
    "M": ("m", "length"),
    "DEGREE": ("deg", "angle"),
    "DEGREES": ("deg", "angle"),
    "DEG": ("deg", "angle"),
    "POUND": ("lb", "mass"),
    "POUNDS": ("lb", "mass"),
    "LB": ("lb", "mass"),
    "LBM": ("lb", "mass"),
}


@dataclass
class ProductNode:
    pd_id: int
    pdf_id: Optional[int]
    product_id: Optional[int]
    part_number: str
    name: str
    description: str
    revision: str
    material: str = ""
    solid_count: int = 0
    surface_count: int = 0
    has_geometry: bool = False
    is_assembly: bool = False


@dataclass
class AssemblyEdge:
    nauo_id: int
    parent_pd_id: int
    child_pd_id: int
    occurrence_id: str
    occurrence_name: str
    reference_designator: str
    placement_origin: Optional[Tuple[float, float, float]] = None


@dataclass
class AnalyzedStep:
    doc: StepDocument
    products: Dict[int, ProductNode]
    edges: List[AssemblyEdge]
    children_by_parent: Dict[int, List[AssemblyEdge]]
    parents_by_child: Dict[int, List[AssemblyEdge]]
    roots: List[int]
    orphans: List[int]
    cycles: List[List[int]]
    cycle_back_edges: Set[Tuple[int, int]]
    length_units: List[str]
    angle_units: List[str]
    mass_units: List[str]
    semantic_pmi: Dict[str, int]
    graphical_pmi: Dict[str, int]
    bounding_box: Optional[Dict[str, Any]]
    dangling_refs: List[Tuple[int, int]]
    mapped_item_count: int = 0
    representation_map_count: int = 0
    instantiation_mode: str = "single_part_or_flat"
    instantiation_notice: Optional[str] = None


def _str_arg(args: Sequence[Any], idx: int) -> str:
    if idx < len(args) and isinstance(args[idx], str):
        return sanitize_step_string(args[idx]).strip()
    return ""


def _ref_arg(args: Sequence[Any], idx: int) -> Optional[int]:
    if idx < len(args) and isinstance(args[idx], StepRef):
        return args[idx].entity_id
    return None


def _validate_safe_regex(pattern: str) -> re.Pattern[str]:
    """Validate and compile a part_number_pattern regex with ReDoS guardrails (D-P0-2)."""
    if len(pattern) > MAX_PART_NUMBER_PATTERN_LEN:
        raise ValueError(
            f"part_number_pattern exceeds maximum length of {MAX_PART_NUMBER_PATTERN_LEN} characters."
        )

    # Reject backreferences (\1..\9 or (?P=...)), which can trigger exponential backtracking.
    if re.search(r"(?<!\\)(?:\\\\)*\\[1-9]", pattern) or "(?P=" in pattern:
        raise ValueError("Unsafe part_number_pattern: backreferences are not permitted.")

    # Walk groups/quantifiers respecting escapes and [...] character classes to block nested repetition.
    n = len(pattern)
    i = 0
    in_char_class = False
    # Stack frames: [has_inner_repeater, has_alternation]
    group_stack: List[List[bool]] = [[False, False]]
    prev_was_quantifier = False

    def _read_quantifier(pos: int) -> Tuple[int, bool, bool]:
        """Return (new_pos, is_quantifier, is_repeater_gt_1)."""
        if pos >= n:
            return pos, False, False
        ch = pattern[pos]
        if ch in ("+", "*"):
            end = pos + 1
            if end < n and pattern[end] == "?":
                end += 1
            return end, True, True
        if ch == "?":
            end = pos + 1
            if end < n and pattern[end] == "?":
                end += 1
            return end, True, False
        if ch == "{":
            m = re.match(r"\{(\d+)(?:,(\d*))?\}\??", pattern[pos:])
            if m:
                min_rep = int(m.group(1))
                max_str = m.group(2)
                if min_rep > 100 or (max_str and int(max_str) > 100):
                    raise ValueError(
                        "Unsafe part_number_pattern: quantifier repetition bound exceeds 100."
                    )
                is_rep = (max_str is None and min_rep > 1) or (max_str == "") or (
                    max_str is not None and max_str != "" and int(max_str) > 1
                )
                return pos + m.end(), True, is_rep
        return pos, False, False

    while i < n:
        ch = pattern[i]
        if ch == "\\":
            i += 2
            prev_was_quantifier = False
            continue
        if in_char_class:
            if ch == "]":
                in_char_class = False
            i += 1
            continue
        if ch == "[":
            in_char_class = True
            prev_was_quantifier = False
            i += 1
            continue
        if ch == "(":
            # Skip extension prefix like (?:, (?P<name>, (?=
            i += 1
            if i < n and pattern[i] == "?":
                i += 1
                if i < n and pattern[i] in (":", "=", "!", "<"):
                    if pattern[i] == "<" and i + 1 < n and pattern[i + 1] in ("=", "!"):
                        i += 2
                    else:
                        i += 1
                elif i < n and pattern[i] == "P" and i + 1 < n and pattern[i + 1] == "<":
                    gt = pattern.find(">", i + 2)
                    if gt != -1:
                        i = gt + 1
            group_stack.append([False, False])
            prev_was_quantifier = False
            continue
        if ch == "|":
            group_stack[-1][1] = True
            prev_was_quantifier = False
            i += 1
            continue
        if ch == ")":
            if len(group_stack) > 1:
                inner_has_rep, inner_has_alt = group_stack.pop()
            else:
                inner_has_rep, inner_has_alt = False, False
            nxt_i, is_q, is_rep = _read_quantifier(i + 1)
            if is_rep:
                if inner_has_rep:
                    raise ValueError(
                        "Unsafe part_number_pattern: nested repetition quantifiers are blocked (ReDoS protection)."
                    )
                if inner_has_alt:
                    raise ValueError(
                        "Unsafe part_number_pattern: repeated alternation group is blocked (ReDoS protection)."
                    )
                group_stack[-1][0] = True
            elif inner_has_rep:
                group_stack[-1][0] = True
            prev_was_quantifier = is_q
            i = nxt_i
            continue

        nxt_i, is_q, is_rep = _read_quantifier(i)
        if is_q:
            if prev_was_quantifier:
                raise ValueError(
                    "Unsafe part_number_pattern: stacked consecutive quantifiers are blocked (ReDoS protection)."
                )
            if is_rep:
                group_stack[-1][0] = True
            prev_was_quantifier = True
            i = nxt_i
            continue

        prev_was_quantifier = False
        i += 1

    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"Invalid part_number_pattern regex: {exc}") from exc


def _neutralize_csv_cell(value: Any) -> Any:
    """Prevent spreadsheet formula injection by prepending a single quote to risky string cells (D-P0-3)."""
    if isinstance(value, str) and value and value[0] in _CSV_FORMULA_PREFIXES:
        return "'" + value
    return value


def _extract_units(doc: StepDocument) -> Tuple[List[str], List[str], List[str]]:
    length_units: List[str] = []
    angle_units: List[str] = []
    mass_units: List[str] = []

    def add_unique(lst: List[str], label: str) -> None:
        if label and label not in lst:
            lst.append(label)

    # Identify unit entity IDs explicitly assigned via GLOBAL_UNIT_ASSIGNED_CONTEXT when present,
    # so base SI units used purely inside CONVERSION_BASED_UNIT factors (e.g. 25.4 mm = 1 in)
    # do not trigger false mixed-unit conflicts.
    assigned_unit_ids: Set[int] = set()
    for ent in doc.entities.values():
        cmap = ent.component_map()
        if "GLOBAL_UNIT_ASSIGNED_CONTEXT" in cmap:
            uargs = cmap["GLOBAL_UNIT_ASSIGNED_CONTEXT"]
            if uargs and isinstance(uargs[0], (list, tuple)):
                for item in uargs[0]:
                    if isinstance(item, StepRef):
                        assigned_unit_ids.add(item.entity_id)

    # Track SI units referenced solely as conversion factors inside *MEASURE_WITH_UNIT
    conversion_base_ids: Set[int] = set()
    for ent in doc.entities.values():
        for etype, eargs in ent.component_map().items():
            if etype.endswith("MEASURE_WITH_UNIT") and len(eargs) >= 2 and isinstance(eargs[1], StepRef):
                conversion_base_ids.add(eargs[1].entity_id)

    if assigned_unit_ids:
        target_entities = [doc.entities[uid] for uid in sorted(assigned_unit_ids) if uid in doc.entities]
    else:
        target_entities = [
            ent
            for eid, ent in sorted(doc.entities.items())
            if eid not in conversion_base_ids
        ]

    for ent in target_entities:
        cmap = ent.component_map()
        is_len = "LENGTH_UNIT" in cmap
        is_ang = "PLANE_ANGLE_UNIT" in cmap
        is_mass = "MASS_UNIT" in cmap

        label = ""
        if "CONVERSION_BASED_UNIT" in cmap:
            c_args = cmap["CONVERSION_BASED_UNIT"]
            raw_name = _str_arg(c_args, 0).upper()
            mapped = CONVERSION_UNIT_MAP.get(raw_name)
            if mapped:
                label, inferred_kind = mapped
                if not (is_len or is_ang or is_mass):
                    if inferred_kind == "length":
                        is_len = True
                    elif inferred_kind == "angle":
                        is_ang = True
                    elif inferred_kind == "mass":
                        is_mass = True
            elif raw_name:
                label = raw_name.lower()
        elif "SI_UNIT" in cmap:
            s_args = cmap["SI_UNIT"]
            if len(s_args) >= 2:
                p_arg = s_args[0]
                n_arg = s_args[1]
                prefix_raw = p_arg.value if isinstance(p_arg, StepEnum) else ""
                base_raw = n_arg.value if isinstance(n_arg, StepEnum) else ""
                prefix = SI_PREFIX_MAP.get(prefix_raw, "")
                base = SI_BASE_MAP.get(base_raw, base_raw.lower())
                if base:
                    label = f"{prefix}{base}"
                    if not (is_len or is_ang or is_mass):
                        if base_raw == "METRE":
                            is_len = True
                        elif base_raw == "RADIAN":
                            is_ang = True
                        elif base_raw == "GRAM":
                            is_mass = True

        if label:
            if is_len:
                add_unique(length_units, label)
            if is_ang:
                add_unique(angle_units, label)
            if is_mass:
                add_unique(mass_units, label)

    return length_units, angle_units, mass_units


def _extract_point_coords(doc: StepDocument, point_ref: Optional[int]) -> Optional[Tuple[float, float, float]]:
    if point_ref is None:
        return None
    cached = doc.point_coords.get(point_ref)
    if cached is not None:
        return cached
    ent = doc.entities.get(point_ref)
    if ent is None or ent.entity_type != "CARTESIAN_POINT" or len(ent.args) < 2:
        return None
    coords = ent.args[1]
    if isinstance(coords, (list, tuple)) and len(coords) >= 3:
        try:
            return (round(float(coords[0]), 6), round(float(coords[1]), 6), round(float(coords[2]), 6))
        except (TypeError, ValueError):
            return None
    return None


def _compute_bounding_box(doc: StepDocument) -> Optional[Dict[str, Any]]:
    """Return coordinate envelope using streaming O(1) accumulator plus any parsed CARTESIAN_POINTs."""
    count = 0
    min_x = min_y = min_z = 0.0
    max_x = max_y = max_z = 0.0

    if doc.streaming_bbox is not None:
        count = int(doc.streaming_bbox["point_count"])
        min_x, min_y, min_z = (float(v) for v in doc.streaming_bbox["min"])
        max_x, max_y, max_z = (float(v) for v in doc.streaming_bbox["max"])

    for ent in doc.entities.values():
        if ent.entity_type == "CARTESIAN_POINT" and len(ent.args) >= 2:
            coords = ent.args[1]
            if isinstance(coords, (list, tuple)) and len(coords) >= 3:
                try:
                    x, y, z = float(coords[0]), float(coords[1]), float(coords[2])
                except (TypeError, ValueError):
                    continue
                if count == 0:
                    min_x = max_x = x
                    min_y = max_y = y
                    min_z = max_z = z
                    count = 1
                else:
                    if x < min_x:
                        min_x = x
                    elif x > max_x:
                        max_x = x
                    if y < min_y:
                        min_y = y
                    elif y > max_y:
                        max_y = y
                    if z < min_z:
                        min_z = z
                    elif z > max_z:
                        max_z = z
                    count += 1

    if count == 0:
        return None
    min_pt = [round(min_x, 4), round(min_y, 4), round(min_z, 4)]
    max_pt = [round(max_x, 4), round(max_y, 4), round(max_z, 4)]
    span = [round(max_pt[i] - min_pt[i], 4) for i in range(3)]
    return {
        "point_count": count,
        "min": min_pt,
        "max": max_pt,
        "span": span,
    }


def _find_cycles_iterative(
    nodes: Iterable[int],
    adj: Dict[int, List[AssemblyEdge]],
) -> Tuple[List[List[int]], Set[Tuple[int, int]]]:
    """Iterative 3-color DFS detecting cycles & back-edges in O(V+E) with zero recursion."""
    state: Dict[int, int] = {}  # 0=unvisited, 1=visiting, 2=done
    cycles: List[List[int]] = []
    back_edges: Set[Tuple[int, int]] = set()
    seen_canonical: Set[Tuple[int, ...]] = set()

    for start in sorted(nodes):
        if state.get(start, 0) != 0:
            continue
        state[start] = 1
        path: List[int] = [start]
        path_index: Dict[int, int] = {start: 0}
        # Explicit stack entries: (node_id, edge_cursor)
        stack: List[Tuple[int, int]] = [(start, 0)]

        while stack:
            u, idx = stack[-1]
            edges_u = adj.get(u, ())
            if idx < len(edges_u):
                stack[-1] = (u, idx + 1)
                v = edges_u[idx].child_pd_id
                st = state.get(v, 0)
                if st == 0:
                    state[v] = 1
                    path_index[v] = len(path)
                    path.append(v)
                    stack.append((v, 0))
                elif st == 1:
                    back_edges.add((u, v))
                    pos = path_index[v]
                    cyc = path[pos:] + [v]
                    canon = tuple(sorted(set(cyc[:-1])))
                    if canon not in seen_canonical:
                        seen_canonical.add(canon)
                        cycles.append(cyc)
            else:
                stack.pop()
                path.pop()
                del path_index[u]
                state[u] = 2

    return cycles, back_edges


def analyze_step(doc: StepDocument) -> AnalyzedStep:
    """Build full semantic assembly, geometry, material, unit, and PMI index from a StepDocument."""
    entities = doc.entities

    # 1. Dangling reference scan (recognizes fast-skipped geometry entity IDs via doc.has_entity_id)
    dangling_refs: List[Tuple[int, int]] = []
    for eid, ent in sorted(entities.items()):
        for ref_id in ent.referenced_ids:
            if not doc.has_entity_id(ref_id):
                dangling_refs.append((eid, ref_id))

    # 2. Index PRODUCT and PRODUCT_DEFINITION_FORMATION
    product_map: Dict[int, Tuple[str, str, str]] = {}
    for eid, ent in entities.items():
        if ent.has_type("PRODUCT"):
            args = ent.component_map()["PRODUCT"]
            pid = _str_arg(args, 0)
            pname = _str_arg(args, 1)
            pdesc = _str_arg(args, 2)
            product_map[eid] = (pid, pname, pdesc)

    formation_map: Dict[int, Tuple[str, str, Optional[int]]] = {}
    for eid, ent in entities.items():
        cmap = ent.component_map()
        for ftype in (
            "PRODUCT_DEFINITION_FORMATION",
            "PRODUCT_DEFINITION_FORMATION_WITH_SPECIFIED_SOURCE",
        ):
            if ftype in cmap:
                fargs = cmap[ftype]
                rev = _str_arg(fargs, 0)
                fdesc = _str_arg(fargs, 1)
                of_prod = _ref_arg(fargs, 2)
                formation_map[eid] = (rev, fdesc, of_prod)
                break

    # 3. Build ProductNode records keyed by PRODUCT_DEFINITION entity ID
    products: Dict[int, ProductNode] = {}
    for eid, ent in sorted(entities.items()):
        if not ent.has_type("PRODUCT_DEFINITION"):
            continue
        pargs = ent.component_map()["PRODUCT_DEFINITION"]
        pd_label = _str_arg(pargs, 0)
        pd_desc = _str_arg(pargs, 1)
        pdf_ref = _ref_arg(pargs, 2)

        rev = ""
        prod_ref: Optional[int] = None
        if pdf_ref is not None and pdf_ref in formation_map:
            rev, _, prod_ref = formation_map[pdf_ref]

        part_num = ""
        name = ""
        desc = pd_desc
        if prod_ref is not None and prod_ref in product_map:
            part_num, name, pdesc = product_map[prod_ref]
            if pdesc:
                desc = pdesc
        if not part_num:
            part_num = name or pd_label
        if not name:
            name = part_num

        products[eid] = ProductNode(
            pd_id=eid,
            pdf_id=pdf_ref,
            product_id=prod_ref,
            part_number=part_num,
            name=name,
            description=desc,
            revision=rev,
        )

    # 4. Map PRODUCT_DEFINITION_SHAPE -> PRODUCT_DEFINITION (and NAUO -> PDS)
    pds_to_pd: Dict[int, int] = {}
    nauo_to_pds: Dict[int, int] = {}
    for eid, ent in entities.items():
        if ent.has_type("PRODUCT_DEFINITION_SHAPE"):
            args = ent.component_map()["PRODUCT_DEFINITION_SHAPE"]
            target_ref = _ref_arg(args, 2)
            if target_ref in products:
                pds_to_pd[eid] = target_ref
            elif (
                target_ref is not None
                and target_ref in entities
                and entities[target_ref].has_type("NEXT_ASSEMBLY_USAGE_OCCURRENCE")
            ):
                nauo_to_pds[target_ref] = eid

    # 4b. Index MAPPED_ITEM and REPRESENTATION_MAP (D-P0-1)
    mapped_item_count = 0
    representation_map_count = 0
    rep_map_target: Dict[int, int] = {}
    for eid, ent in entities.items():
        if ent.has_type("MAPPED_ITEM"):
            mapped_item_count += 1
        if ent.has_type("REPRESENTATION_MAP"):
            representation_map_count += 1
            rm_args = ent.component_map()["REPRESENTATION_MAP"]
            mapped_rep = _ref_arg(rm_args, 1)
            if mapped_rep is not None:
                rep_map_target[eid] = mapped_rep

    # 5. Resolve geometry representation counts per PRODUCT_DEFINITION (including surface/mesh & MAPPED_ITEM)
    def _inspect_shape_rep(rep_id: int, visited: Set[int], depth: int = 0) -> Tuple[int, int]:
        if rep_id in visited or rep_id not in entities or depth > MAX_DEPTH:
            return (0, 0)
        visited.add(rep_id)
        rep = entities[rep_id]
        item_solids = 0
        item_surfaces = 0

        for sub_args in rep.component_map().values():
            if len(sub_args) >= 2 and isinstance(sub_args[1], (list, tuple)):
                for item in sub_args[1]:
                    if isinstance(item, StepRef) and item.entity_id in entities:
                        item_ent = entities[item.entity_id]
                        if any(item_ent.has_type(t) for t in SOLID_GEOMETRY_TYPES):
                            item_solids += 1
                        elif any(item_ent.has_type(t) for t in SURFACE_GEOMETRY_TYPES):
                            item_surfaces += 1
                        elif item_ent.has_type("MAPPED_ITEM"):
                            mi_args = item_ent.component_map()["MAPPED_ITEM"]
                            rm_ref = _ref_arg(mi_args, 1)
                            if rm_ref in rep_map_target:
                                ms, msurf = _inspect_shape_rep(rep_map_target[rm_ref], visited, depth + 1)
                                item_solids += ms
                                item_surfaces += msurf

        solids = item_solids
        surfaces = item_surfaces
        if solids == 0 and any(rep.has_type(t) for t in SOLID_GEOMETRY_TYPES):
            solids = 1
        if surfaces == 0 and solids == 0 and any(rep.has_type(t) for t in SURFACE_GEOMETRY_TYPES):
            surfaces = 1
        return solids, surfaces

    pd_shape_reps: Dict[int, List[int]] = defaultdict(list)
    for ent in entities.values():
        if ent.has_type("SHAPE_DEFINITION_REPRESENTATION"):
            args = ent.component_map()["SHAPE_DEFINITION_REPRESENTATION"]
            pds_ref = _ref_arg(args, 0)
            rep_ref = _ref_arg(args, 1)
            if pds_ref in pds_to_pd and rep_ref is not None:
                pd_shape_reps[pds_to_pd[pds_ref]].append(rep_ref)

    # Follow non-transform SHAPE_REPRESENTATION_RELATIONSHIP links (own shape -> brep/surface rep),
    # excluding REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION (parent-child assembly placement).
    rep_links: Dict[int, List[int]] = defaultdict(list)
    for ent in entities.values():
        if ent.has_type("REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION"):
            continue
        if ent.has_type("SHAPE_REPRESENTATION_RELATIONSHIP") or ent.has_type("REPRESENTATION_RELATIONSHIP"):
            cmap = ent.component_map()
            srr_args = cmap.get("SHAPE_REPRESENTATION_RELATIONSHIP") or ()
            rr_args = cmap.get("REPRESENTATION_RELATIONSHIP") or ()
            rargs = srr_args if len(srr_args) >= 4 else rr_args
            r1 = _ref_arg(rargs, 2)
            r2 = _ref_arg(rargs, 3)
            if r1 is not None and r2 is not None:
                rep_links[r1].append(r2)
                rep_links[r2].append(r1)

    for pd_id, node in products.items():
        total_solids = 0
        total_surfaces = 0
        visited_reps: Set[int] = set()
        queue = list(pd_shape_reps.get(pd_id, []))
        while queue:
            rid = queue.pop()
            if rid in visited_reps:
                continue
            s_cnt, surf_cnt = _inspect_shape_rep(rid, visited_reps, 0)
            total_solids += s_cnt
            total_surfaces += surf_cnt
            for linked in rep_links.get(rid, []):
                if linked not in visited_reps:
                    queue.append(linked)
        node.solid_count = total_solids
        node.surface_count = total_surfaces
        node.has_geometry = (total_solids + total_surfaces) > 0

    # 6. Extract materials via MATERIAL_DESIGNATION, PROPERTY_DEFINITION, and MATERIAL_PROPERTY chains
    for ent in entities.values():
        if ent.has_type("MATERIAL_DESIGNATION"):
            args = ent.component_map()["MATERIAL_DESIGNATION"]
            mat_name = _str_arg(args, 0)
            if mat_name and len(args) >= 2 and isinstance(args[1], (list, tuple)):
                for item in args[1]:
                    if isinstance(item, StepRef):
                        target = item.entity_id
                        pd_target = target if target in products else pds_to_pd.get(target)
                        if pd_target in products and not products[pd_target].material:
                            products[pd_target].material = mat_name

    prop_def_to_pd: Dict[int, int] = {}
    prop_def_label: Dict[int, str] = {}
    prop_def_is_material: Dict[int, bool] = {}
    for eid, ent in entities.items():
        cmap = ent.component_map()
        for ptype in ("MATERIAL_PROPERTY", "PROPERTY_DEFINITION"):
            if ptype in cmap:
                args = cmap[ptype]
                pname = _str_arg(args, 0)
                pdesc = _str_arg(args, 1)
                target_ref = _ref_arg(args, 2)
                pd_target = target_ref if target_ref in products else pds_to_pd.get(target_ref or -1)
                if pd_target in products:
                    prop_def_to_pd[eid] = pd_target
                    prop_def_label[eid] = f"{pname} {pdesc}".lower()
                    prop_def_is_material[eid] = (ptype == "MATERIAL_PROPERTY") or (
                        "material" in prop_def_label[eid]
                    )
                break

    for ent in entities.values():
        cmap = ent.component_map()
        for prtype in ("MATERIAL_PROPERTY_REPRESENTATION", "PROPERTY_DEFINITION_REPRESENTATION"):
            if prtype not in cmap:
                continue
            args = cmap[prtype]
            pdef_ref = _ref_arg(args, 0)
            rep_ref = _ref_arg(args, 1)
            if pdef_ref in prop_def_to_pd and rep_ref in entities:
                pd_target = prop_def_to_pd[pdef_ref]
                is_mat_prop = (prtype == "MATERIAL_PROPERTY_REPRESENTATION") or prop_def_is_material.get(
                    pdef_ref, False
                )
                rep_ent = entities[rep_ref]
                rep_args = rep_ent.component_map().get("REPRESENTATION") or rep_ent.args
                if len(rep_args) >= 2 and isinstance(rep_args[1], (list, tuple)):
                    for item in rep_args[1]:
                        if isinstance(item, StepRef) and item.entity_id in entities:
                            item_ent = entities[item.entity_id]
                            if item_ent.has_type("DESCRIPTIVE_REPRESENTATION_ITEM"):
                                dargs = item_ent.component_map()["DESCRIPTIVE_REPRESENTATION_ITEM"]
                                key = _str_arg(dargs, 0).lower()
                                val = _str_arg(dargs, 1)
                                if val and (is_mat_prop or "material" in key):
                                    if not products[pd_target].material:
                                        products[pd_target].material = val
            break

    # 7. Extract NAUO placement transforms via CONTEXT_DEPENDENT_SHAPE_REPRESENTATION
    pds_placement: Dict[int, Tuple[float, float, float]] = {}
    for ent in entities.values():
        if ent.has_type("CONTEXT_DEPENDENT_SHAPE_REPRESENTATION"):
            args = ent.component_map()["CONTEXT_DEPENDENT_SHAPE_REPRESENTATION"]
            rel_ref = _ref_arg(args, 0)
            pds_ref = _ref_arg(args, 1)
            if rel_ref in entities and pds_ref is not None:
                rel_ent = entities[rel_ref]
                cmap = rel_ent.component_map()
                if "REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION" in cmap:
                    targs = cmap["REPRESENTATION_RELATIONSHIP_WITH_TRANSFORMATION"]
                    trans_ref = _ref_arg(targs, 0)
                    if trans_ref in entities and entities[trans_ref].has_type("ITEM_DEFINED_TRANSFORMATION"):
                        it_args = entities[trans_ref].component_map()["ITEM_DEFINED_TRANSFORMATION"]
                        ax_ref = _ref_arg(it_args, 3) or _ref_arg(it_args, 2)
                        if ax_ref in entities and entities[ax_ref].has_type("AXIS2_PLACEMENT_3D"):
                            pt_ref = _ref_arg(entities[ax_ref].component_map()["AXIS2_PLACEMENT_3D"], 1)
                            origin = _extract_point_coords(doc, pt_ref)
                            if origin is not None:
                                pds_placement[pds_ref] = origin

    # 8. Build NAUO assembly graph
    edges: List[AssemblyEdge] = []
    children_by_parent: Dict[int, List[AssemblyEdge]] = defaultdict(list)
    parents_by_child: Dict[int, List[AssemblyEdge]] = defaultdict(list)

    for eid, ent in sorted(entities.items()):
        if not ent.has_type("NEXT_ASSEMBLY_USAGE_OCCURRENCE"):
            continue
        args = ent.component_map()["NEXT_ASSEMBLY_USAGE_OCCURRENCE"]
        occ_id = _str_arg(args, 0)
        occ_name = _str_arg(args, 1)
        parent_ref = _ref_arg(args, 3)
        child_ref = _ref_arg(args, 4)
        ref_des = _str_arg(args, 5)
        if parent_ref in products and child_ref in products:
            origin = pds_placement.get(nauo_to_pds.get(eid, -1))
            edge = AssemblyEdge(
                nauo_id=eid,
                parent_pd_id=parent_ref,
                child_pd_id=child_ref,
                occurrence_id=occ_id,
                occurrence_name=occ_name,
                reference_designator=ref_des,
                placement_origin=origin,
            )
            edges.append(edge)
            children_by_parent[parent_ref].append(edge)
            parents_by_child[child_ref].append(edge)
            products[parent_ref].is_assembly = True

    # 9. Roots, orphans, and cycles (iterative, zero recursion)
    cycles, cycle_back_edges = _find_cycles_iterative(products.keys(), children_by_parent)
    if edges:
        roots = sorted(
            pd_id for pd_id in products if pd_id not in parents_by_child and pd_id in children_by_parent
        )
        if not roots and products:
            roots = [min(products.keys())]
        reachable: Set[int] = set()
        stack = list(roots)
        while stack:
            cur = stack.pop()
            if cur in reachable:
                continue
            reachable.add(cur)
            for e in children_by_parent.get(cur, []):
                if e.child_pd_id not in reachable:
                    stack.append(e.child_pd_id)
        orphans = sorted(pd_id for pd_id in products if pd_id not in reachable)
    else:
        roots = sorted(products.keys())
        orphans = []

    # 9b. Instantiation mode & MAPPED_ITEM hybrid notice (D-P0-1)
    if edges and mapped_item_count > 0:
        instantiation_mode = "hybrid_nauo_and_mapped_item"
        instantiation_notice = (
            f"Hybrid instantiation detected: {len(edges)} NEXT_ASSEMBLY_USAGE_OCCURRENCE edge(s) and "
            f"{mapped_item_count} MAPPED_ITEM / {representation_map_count} REPRESENTATION_MAP entity(ies). "
            "v0.1.0 rolls up BOM quantities from explicit NAUO links only and does not solve MAPPED_ITEM "
            "transforms; verify instance multipliers if sub-parts are instanced exclusively via MAPPED_ITEM."
        )
    elif mapped_item_count > 0:
        instantiation_mode = "mapped_item_only"
        instantiation_notice = (
            f"Detected {mapped_item_count} MAPPED_ITEM / {representation_map_count} REPRESENTATION_MAP "
            "entity(ies) without NEXT_ASSEMBLY_USAGE_OCCURRENCE assembly links. v0.1.0 identifies and "
            "counts MAPPED_ITEM references but does not expand MAPPED_ITEM transforms into BOM multipliers."
        )
    elif edges:
        instantiation_mode = "nauo_only"
        instantiation_notice = None
    else:
        instantiation_mode = "single_part_or_flat"
        instantiation_notice = None

    # 10. Units, PMI, and bounding box
    length_units, angle_units, mass_units = _extract_units(doc)

    semantic_pmi: Counter[str] = Counter()
    graphical_pmi: Counter[str] = Counter()
    for ent in entities.values():
        for etype in ent.component_map().keys():
            if etype in SEMANTIC_PMI_TYPES:
                semantic_pmi[etype] += 1
            elif etype in GRAPHICAL_PMI_TYPES:
                graphical_pmi[etype] += 1

    bbox = _compute_bounding_box(doc)

    return AnalyzedStep(
        doc=doc,
        products=products,
        edges=edges,
        children_by_parent=dict(children_by_parent),
        parents_by_child=dict(parents_by_child),
        roots=roots,
        orphans=orphans,
        cycles=cycles,
        cycle_back_edges=cycle_back_edges,
        length_units=length_units,
        angle_units=angle_units,
        mass_units=mass_units,
        semantic_pmi=dict(sorted(semantic_pmi.items())),
        graphical_pmi=dict(sorted(graphical_pmi.items())),
        bounding_box=bbox,
        dangling_refs=dangling_refs,
        mapped_item_count=mapped_item_count,
        representation_map_count=representation_map_count,
        instantiation_mode=instantiation_mode,
        instantiation_notice=instantiation_notice,
    )


def _max_tree_depth(analyzed: AnalyzedStep) -> Tuple[int, bool]:
    """Memoized iterative DAG max depth computation bounded by MAX_DEPTH (D-P0-2)."""
    if not analyzed.roots:
        return 0, False

    memo_depth: Dict[int, int] = {}
    depth_limit_reached = False

    # Iterative post-order over DAG (ignoring cycle back-edges)
    for root in analyzed.roots:
        if root in memo_depth:
            continue
        stack: List[Tuple[int, bool]] = [(root, False)]
        visiting: Set[int] = set()
        while stack:
            u, expanded = stack.pop()
            if u in memo_depth:
                continue
            if expanded:
                visiting.discard(u)
                max_child = 0
                has_child = False
                for e in analyzed.children_by_parent.get(u, ()):
                    v = e.child_pd_id
                    if (u, v) in analyzed.cycle_back_edges or v in visiting:
                        continue
                    has_child = True
                    c_depth = memo_depth.get(v, 0)
                    if c_depth + 1 > max_child:
                        max_child = c_depth + 1
                if has_child and max_child > MAX_DEPTH:
                    depth_limit_reached = True
                    max_child = MAX_DEPTH
                memo_depth[u] = max_child
            else:
                if u in visiting:
                    continue
                visiting.add(u)
                stack.append((u, True))
                for e in analyzed.children_by_parent.get(u, ()):
                    v = e.child_pd_id
                    if (u, v) in analyzed.cycle_back_edges or v in visiting or v in memo_depth:
                        continue
                    stack.append((v, False))

    best = max((memo_depth.get(r, 0) for r in analyzed.roots), default=0)
    if best >= MAX_DEPTH:
        # Check if any path genuinely exceeded MAX_DEPTH
        for u, d in memo_depth.items():
            if d == MAX_DEPTH and any(
                (u, e.child_pd_id) not in analyzed.cycle_back_edges
                and memo_depth.get(e.child_pd_id, 0) >= MAX_DEPTH
                for e in analyzed.children_by_parent.get(u, ())
            ):
                depth_limit_reached = True
                break
    return best, depth_limit_reached


def _count_dag_tree_instances(analyzed: AnalyzedStep, effective_max_depth: int) -> int:
    """Count total unique-child-grouped tree nodes reachable up to effective_max_depth via DP."""
    if not analyzed.roots:
        return 0
    # Grouped-sibling children per parent (matching get_assembly_tree & indented BOM grouping)
    grouped_children: Dict[int, List[int]] = {}
    for pd_id, edge_list in analyzed.children_by_parent.items():
        seen: Set[int] = set()
        order: List[int] = []
        for e in edge_list:
            if (pd_id, e.child_pd_id) in analyzed.cycle_back_edges:
                continue
            if e.child_pd_id not in seen:
                seen.add(e.child_pd_id)
                order.append(e.child_pd_id)
        grouped_children[pd_id] = order

    # Layer DP: layer[node] = number of tree positions at current depth
    layer: Dict[int, int] = {r: 1 for r in analyzed.roots}
    total = 0
    for depth in range(effective_max_depth + 1):
        if not layer:
            break
        total += sum(layer.values())
        if depth == effective_max_depth:
            break
        nxt: Dict[int, int] = defaultdict(int)
        for u, cnt in layer.items():
            for cid in grouped_children.get(u, ()):
                nxt[cid] += cnt
        layer = nxt
    return total


def inspect_summary(analyzed: AnalyzedStep) -> Dict[str, Any]:
    """Tool 1: High-level structural overview of a STEP file."""
    doc = analyzed.doc
    type_counts: Counter[str] = Counter(doc.skipped_type_counts)
    for ent in doc.entities.values():
        if ent.is_complex:
            for c in ent.components:
                type_counts[c.entity_type] += 1
        else:
            type_counts[ent.entity_type] += 1

    leaf_nodes = [n for n in analyzed.products.values() if not n.is_assembly]
    asm_nodes = [n for n in analyzed.products.values() if n.is_assembly]
    leaves_with_geom = sum(1 for n in leaf_nodes if n.has_geometry)
    max_depth_val, depth_limit_reached = _max_tree_depth(analyzed)

    warnings_total = len(doc.parse_warnings)
    warnings_out = doc.parse_warnings[:_MAX_SUMMARY_WARNINGS]
    warnings_truncated = warnings_total > _MAX_SUMMARY_WARNINGS

    return {
        "file": doc.source_name,
        "file_size_bytes": doc.file_size_bytes,
        "iso_10303_21_framing": {
            "has_iso_header": doc.has_iso_header,
            "has_header_section": doc.has_header_section,
            "has_data_section": doc.has_data_section,
            "data_section_count": doc.data_section_count,
            "data_section_names": doc.data_section_names,
            "has_end_marker": doc.has_end_marker,
        },
        "header": {
            "file_name": doc.header.file_name,
            "timestamp": doc.header.timestamp,
            "authors": doc.header.authors,
            "organizations": doc.header.organizations,
            "preprocessor_version": doc.header.preprocessor_version,
            "originating_system": doc.header.originating_system,
            "schemas": doc.header.schemas,
            "detected_ap": doc.header.detected_ap,
            "description": doc.header.description,
        },
        "statistics": {
            "total_entities": doc.total_entity_count,
            "parsed_semantic_entities": len(doc.entities),
            "skipped_geometry_entities": doc.skipped_entity_count,
            "unique_entity_types": len(type_counts),
            "top_entity_types": dict(type_counts.most_common(12)),
            "total_product_definitions": len(analyzed.products),
            "assembly_nodes": len(asm_nodes),
            "leaf_part_nodes": len(leaf_nodes),
            "assembly_occurrence_links": len(analyzed.edges),
            "mapped_item_count": analyzed.mapped_item_count,
            "representation_map_count": analyzed.representation_map_count,
            "instantiation_mode": analyzed.instantiation_mode,
            "root_count": len(analyzed.roots),
            "orphan_product_count": len(analyzed.orphans),
            "max_assembly_depth": max_depth_val,
            "depth_limit_reached": depth_limit_reached,
            "dangling_reference_count": len(analyzed.dangling_refs),
            "circular_dependency_count": len(analyzed.cycles),
        },
        "mapped_item_count": analyzed.mapped_item_count,
        "instantiation_notice": analyzed.instantiation_notice,
        "units": {
            "length": analyzed.length_units,
            "angle": analyzed.angle_units,
            "mass": analyzed.mass_units,
        },
        "geometry_coverage": {
            "leaf_parts_with_geometry": leaves_with_geom,
            "leaf_parts_missing_geometry": len(leaf_nodes) - leaves_with_geom,
            "total_solid_breps": sum(n.solid_count for n in analyzed.products.values()),
            "total_surface_models": sum(n.surface_count for n in analyzed.products.values()),
            "coordinate_envelope": analyzed.bounding_box,
        },
        "pmi_inventory": {
            "semantic_pmi_total": sum(analyzed.semantic_pmi.values()),
            "semantic_pmi_by_type": analyzed.semantic_pmi,
            "graphical_pmi_total": sum(analyzed.graphical_pmi.values()),
            "graphical_pmi_by_type": analyzed.graphical_pmi,
        },
        "parse_warnings": warnings_out,
        "truncated": warnings_truncated,
        "total_count": doc.total_entity_count,
    }


def get_assembly_tree(
    analyzed: AnalyzedStep,
    max_depth: Optional[int] = None,
    query: Optional[str] = None,
    max_tree_nodes: int = DEFAULT_MAX_TREE_NODES,
) -> Dict[str, Any]:
    """Tool 2: Extract multi-level hierarchical assembly tree with depth, query, and node-cap guardrails."""
    if max_tree_nodes < 1:
        raise ValueError("Parameter 'max_tree_nodes' must be a positive integer.")

    q_lower = query.strip().lower() if query else ""
    effective_max_depth = MAX_DEPTH if max_depth is None else min(max_depth, MAX_DEPTH)
    depth_limit_reached = False
    truncated = False

    def matches(node: ProductNode) -> bool:
        if not q_lower:
            return True
        haystack = " ".join(
            [node.part_number, node.name, node.description, node.material, node.revision]
        ).lower()
        return q_lower in haystack

    # Memoize query reachability on the DAG so filtered queries on deep diamond DAGs stay O(V+E).
    subtree_match_memo: Dict[Tuple[int, int], bool] = {}

    def has_match_in_subtree(pd_id: int, rem_depth: int) -> bool:
        if not q_lower:
            return True
        key = (pd_id, rem_depth)
        if key in subtree_match_memo:
            return subtree_match_memo[key]
        node = analyzed.products[pd_id]
        if matches(node):
            subtree_match_memo[key] = True
            return True
        if rem_depth <= 0:
            subtree_match_memo[key] = False
            return False
        for edge in analyzed.children_by_parent.get(pd_id, ()):
            if (pd_id, edge.child_pd_id) in analyzed.cycle_back_edges:
                continue
            if has_match_in_subtree(edge.child_pd_id, rem_depth - 1):
                subtree_match_memo[key] = True
                return True
        subtree_match_memo[key] = False
        return False

    emitted_nodes = 0

    def build_subtree(
        pd_id: int,
        depth: int,
        visited: Set[int],
        edge_count: int = 1,
        ref_designators: Optional[List[str]] = None,
        placements: Optional[List[Tuple[float, float, float]]] = None,
    ) -> Optional[Dict[str, Any]]:
        nonlocal emitted_nodes, truncated, depth_limit_reached

        if emitted_nodes >= max_tree_nodes:
            truncated = True
            return None

        node = analyzed.products[pd_id]
        cycle_detected = pd_id in visited

        if q_lower and not cycle_detected:
            if not has_match_in_subtree(pd_id, effective_max_depth - depth):
                return None

        emitted_nodes += 1
        grouped_children: List[Dict[str, Any]] = []
        raw_children = analyzed.children_by_parent.get(pd_id, [])

        if not cycle_detected and raw_children:
            if depth >= effective_max_depth:
                if depth >= MAX_DEPTH:
                    depth_limit_reached = True
            else:
                next_visited = visited | {pd_id}
                by_child: Dict[int, List[AssemblyEdge]] = defaultdict(list)
                order: List[int] = []
                for edge in raw_children:
                    if edge.child_pd_id not in by_child:
                        order.append(edge.child_pd_id)
                    by_child[edge.child_pd_id].append(edge)

                for child_id in order:
                    if emitted_nodes >= max_tree_nodes:
                        truncated = True
                        break
                    c_edges = by_child[child_id]
                    rdes = [
                        e.reference_designator or e.occurrence_id
                        for e in c_edges
                        if (e.reference_designator or e.occurrence_id)
                    ]
                    plcs = [e.placement_origin for e in c_edges if e.placement_origin is not None]
                    sub = build_subtree(
                        child_id,
                        depth + 1,
                        next_visited,
                        edge_count=len(c_edges),
                        ref_designators=rdes,
                        placements=plcs,
                    )
                    if sub is not None:
                        grouped_children.append(sub)

        self_matches = matches(node)
        if q_lower and not self_matches and not grouped_children:
            return None

        entry: Dict[str, Any] = {
            "entity_id": f"#{node.pd_id}",
            "part_number": node.part_number,
            "name": node.name,
            "revision": node.revision,
            "type": "assembly" if node.is_assembly else "part",
            "quantity_in_parent": edge_count,
            "material": node.material or None,
            "description": node.description or None,
            "has_geometry": node.has_geometry,
            "solid_count": node.solid_count,
        }
        if ref_designators:
            entry["reference_designators"] = ref_designators[:50]
        if placements:
            entry["placement_origins"] = [list(p) for p in placements[:50]]
        if cycle_detected:
            entry["cycle_detected"] = True
        if depth >= MAX_DEPTH and raw_children and not cycle_detected:
            entry["depth_limit_reached"] = True
        if grouped_children:
            entry["children"] = grouped_children
        return entry

    trees: List[Dict[str, Any]] = []
    for root_id in analyzed.roots:
        if emitted_nodes >= max_tree_nodes:
            truncated = True
            break
        sub = build_subtree(root_id, depth=0, visited=set())
        if sub is not None:
            trees.append(sub)

    all_matching_orphans = [
        {
            "entity_id": f"#{analyzed.products[oid].pd_id}",
            "part_number": analyzed.products[oid].part_number,
            "name": analyzed.products[oid].name,
            "revision": analyzed.products[oid].revision,
        }
        for oid in analyzed.orphans
        if matches(analyzed.products[oid])
    ]
    orphan_cap = min(max_tree_nodes, DEFAULT_MAX_TREE_NODES)
    if len(all_matching_orphans) > orphan_cap:
        truncated = True
    orphan_list = all_matching_orphans[:orphan_cap]

    total_count = emitted_nodes if (not truncated and q_lower) else max(
        emitted_nodes,
        _count_dag_tree_instances(analyzed, effective_max_depth) if not q_lower else emitted_nodes,
    )

    return {
        "file": analyzed.doc.source_name,
        "detected_ap": analyzed.doc.header.detected_ap,
        "filter_query": query or None,
        "max_depth": max_depth,
        "max_tree_nodes": max_tree_nodes,
        "returned_count": emitted_nodes,
        "total_count": total_count,
        "truncated": truncated,
        "depth_limit_reached": depth_limit_reached,
        "roots": trees,
        "orphans": orphan_list,
    }


def extract_bom(
    analyzed: AnalyzedStep,
    mode: str = "flat_leaves",
    output_format: str = "json",
    max_items: int = DEFAULT_MAX_BOM_ITEMS,
    sanitize_csv_formulas: bool = True,
) -> Dict[str, Any]:
    """Tool 3: Roll up multi-level BOM with memoized DAG multiplication, depth cap, and safe CSV.

    mode:
      - "flat_leaves": leaf parts only, total extended quantities across all sub-assemblies
      - "flat_all": both assemblies and leaf parts with total extended quantities
      - "indented": hierarchical level-numbered BOM rows (1, 1.1, 1.1.1, ...)
    output_format: "json" or "csv"
    """
    if mode not in ("flat_leaves", "flat_all", "indented"):
        raise ValueError("Invalid mode; expected 'flat_leaves', 'flat_all', or 'indented'.")
    if output_format not in ("json", "csv"):
        raise ValueError("Invalid output_format; expected 'json' or 'csv'.")
    if max_items < 1:
        raise ValueError("Parameter 'max_items' must be a positive integer.")

    rows: List[Dict[str, Any]] = []
    depth_limit_reached = False
    truncated = False
    total_count = 0
    total_part_instances = 0

    if mode == "indented":
        # Iterative bounded stack traversal (depth <= MAX_DEPTH, emitted <= max_items)
        stack: List[Tuple[int, str, int, int, int, Set[int]]] = []
        for r_idx in range(len(analyzed.roots), 0, -1):
            root_id = analyzed.roots[r_idx - 1]
            stack.append((root_id, str(r_idx), 1, 1, 0, set()))

        while stack:
            if len(rows) >= max_items:
                truncated = True
                break
            pd_id, level_prefix, qty_per_parent, ext_qty, depth, visited = stack.pop()
            node = analyzed.products[pd_id]
            rows.append(
                {
                    "level": level_prefix,
                    "part_number": node.part_number,
                    "name": node.name,
                    "revision": node.revision,
                    "type": "assembly" if node.is_assembly else "part",
                    "qty_per_parent": qty_per_parent,
                    "total_quantity": ext_qty,
                    "material": node.material,
                    "has_geometry": node.has_geometry,
                    "solid_count": node.solid_count,
                    "entity_id": f"#{node.pd_id}",
                }
            )
            if pd_id in visited:
                continue
            raw_children = analyzed.children_by_parent.get(pd_id, [])
            if not raw_children:
                continue
            if depth >= MAX_DEPTH:
                depth_limit_reached = True
                continue

            by_child: Dict[int, int] = {}
            order: List[int] = []
            for e in raw_children:
                if e.child_pd_id not in by_child:
                    order.append(e.child_pd_id)
                    by_child[e.child_pd_id] = 0
                by_child[e.child_pd_id] += 1
            next_visited = visited | {pd_id}
            for idx in range(len(order), 0, -1):
                cid = order[idx - 1]
                c_qty = by_child[cid]
                stack.append((cid, f"{level_prefix}.{idx}", c_qty, ext_qty * c_qty, depth + 1, next_visited))

        total_count = max(len(rows), _count_dag_tree_instances(analyzed, MAX_DEPTH))
        total_part_instances = sum(r["total_quantity"] for r in rows if r["type"] == "part")
    else:
        # Depth-layered DP with cycle back-edge filtering + MAX_DEPTH=64 (O(MAX_DEPTH * (V + E)), zero recursion)
        qty_by_pd: Dict[int, int] = defaultdict(int)
        child_mult_cache: Dict[int, List[Tuple[int, int]]] = {}
        for pd_id, edge_list in analyzed.children_by_parent.items():
            counts: Counter[int] = Counter()
            for e in edge_list:
                if (pd_id, e.child_pd_id) in analyzed.cycle_back_edges:
                    continue
                counts[e.child_pd_id] += 1
            if counts:
                child_mult_cache[pd_id] = list(counts.items())

        layer: Dict[int, int] = {r: 1 for r in analyzed.roots}
        for depth in range(MAX_DEPTH + 1):
            if not layer:
                break
            nxt_layer: Dict[int, int] = defaultdict(int)
            for pd_id, mult in layer.items():
                node = analyzed.products[pd_id]
                if mode == "flat_all" or not node.is_assembly:
                    qty_by_pd[pd_id] += mult
                children_mult = child_mult_cache.get(pd_id)
                if not children_mult:
                    continue
                if depth == MAX_DEPTH:
                    depth_limit_reached = True
                    continue
                for cid, cnt in children_mult:
                    nxt_layer[cid] += mult * cnt
            layer = nxt_layer

        # Aggregate by (part_number, revision, name, material, type) in deterministic order
        grouped: Dict[Tuple[str, str, str, str, str], Dict[str, Any]] = {}
        for pd_id, total_qty in qty_by_pd.items():
            node = analyzed.products[pd_id]
            ntype = "assembly" if node.is_assembly else "part"
            key = (node.part_number, node.revision, node.name, node.material, ntype)
            if key not in grouped:
                grouped[key] = {
                    "part_number": node.part_number,
                    "name": node.name,
                    "revision": node.revision,
                    "type": ntype,
                    "total_quantity": 0,
                    "material": node.material,
                    "has_geometry": node.has_geometry,
                    "solid_count": node.solid_count,
                    "entity_ids": [],
                }
            grouped[key]["total_quantity"] += total_qty
            if len(grouped[key]["entity_ids"]) < _MAX_FINDING_ENTITY_SAMPLE:
                grouped[key]["entity_ids"].append(f"#{node.pd_id}")

        all_rows = sorted(
            grouped.values(), key=lambda r: (r["type"] != "assembly", r["part_number"], r["revision"])
        )
        total_count = len(all_rows)
        total_part_instances = sum(r["total_quantity"] for r in all_rows if r["type"] == "part")
        if total_count > max_items:
            truncated = True
            rows = all_rows[:max_items]
        else:
            rows = all_rows

    result: Dict[str, Any] = {
        "file": analyzed.doc.source_name,
        "mode": mode,
        "output_format": output_format,
        "unique_line_items": total_count,
        "returned_count": len(rows),
        "total_count": total_count,
        "max_items": max_items,
        "truncated": truncated,
        "depth_limit_reached": depth_limit_reached,
        "total_part_instances": total_part_instances,
        "mapped_item_count": analyzed.mapped_item_count,
        "representation_map_count": analyzed.representation_map_count,
        "instantiation_mode": analyzed.instantiation_mode,
        "instantiation_notice": analyzed.instantiation_notice,
        "items": rows,
    }

    if output_format == "csv":
        buf = io.StringIO()
        if mode == "indented":
            fieldnames = [
                "level",
                "part_number",
                "name",
                "revision",
                "type",
                "qty_per_parent",
                "total_quantity",
                "material",
                "has_geometry",
                "solid_count",
                "entity_id",
            ]
        else:
            fieldnames = [
                "part_number",
                "name",
                "revision",
                "type",
                "total_quantity",
                "material",
                "has_geometry",
                "solid_count",
            ]
        writer = csv.writer(buf)
        writer.writerow(fieldnames)
        for r in rows:
            out_row = []
            for col in fieldnames:
                val = r.get(col, "")
                if sanitize_csv_formulas:
                    val = _neutralize_csv_cell(val)
                out_row.append(val)
            writer.writerow(out_row)
        result["csv"] = buf.getvalue()

    return result


def audit_compliance(
    analyzed: AnalyzedStep,
    profile: str = "standard",
    part_number_pattern: Optional[str] = None,
    max_findings: int = DEFAULT_MAX_FINDINGS,
) -> Dict[str, Any]:
    """Tool 4: 10-rule deterministic PDQ & AP242 compliance linter."""
    if profile not in ("standard", "strict_ap242"):
        raise ValueError("Invalid profile; expected 'standard' or 'strict_ap242'.")
    if max_findings < 1:
        raise ValueError("Parameter 'max_findings' must be a positive integer.")

    compiled_pn_re: Optional[re.Pattern[str]] = None
    if part_number_pattern:
        compiled_pn_re = _validate_safe_regex(part_number_pattern)

    doc = analyzed.doc
    findings: List[Dict[str, Any]] = []

    def add_finding(
        rule_id: str,
        severity: str,
        title: str,
        message: str,
        entity_ids: Sequence[str] = (),
        part_numbers: Sequence[str] = (),
        remediation: str = "",
    ) -> None:
        eids_list = list(entity_ids)
        pns_list = list(part_numbers)
        entry: Dict[str, Any] = {
            "rule_id": rule_id,
            "severity": severity,
            "title": title,
            "message": message,
            "entity_ids": eids_list[:_MAX_FINDING_ENTITY_SAMPLE],
            "part_numbers": pns_list[:_MAX_FINDING_ENTITY_SAMPLE],
            "remediation": remediation,
        }
        if len(eids_list) > _MAX_FINDING_ENTITY_SAMPLE or len(pns_list) > _MAX_FINDING_ENTITY_SAMPLE:
            entry["affected_count"] = max(len(eids_list), len(pns_list))
            entry["details_truncated"] = True
        findings.append(entry)

    # STEP-001: Dangling entity references
    if analyzed.dangling_refs:
        sample = [f"#{src}->#{dst}" for src, dst in analyzed.dangling_refs[:20]]
        add_finding(
            "STEP-001",
            "ERROR",
            "Dangling Entity References",
            f"Found {len(analyzed.dangling_refs)} reference(s) pointing to undefined entity IDs: {', '.join(sample)}.",
            entity_ids=[f"#{src}" for src, _ in analyzed.dangling_refs],
            remediation="Re-export the STEP file from the native CAD system and verify no truncated entities exist.",
        )

    # STEP-002: Circular assembly dependencies
    if analyzed.cycles:
        cycle_desc = [
            " -> ".join(f"#{pid}({analyzed.products[pid].part_number})" for pid in cyc[:10])
            for cyc in analyzed.cycles[:10]
        ]
        add_finding(
            "STEP-002",
            "ERROR",
            "Circular Assembly Reference",
            f"Detected {len(analyzed.cycles)} circular parent-child cycle(s) in NEXT_ASSEMBLY_USAGE_OCCURRENCE: {'; '.join(cycle_desc)}.",
            entity_ids=[f"#{pid}" for cyc in analyzed.cycles for pid in cyc[:-1]],
            remediation="Break the cyclic sub-assembly link in CAD/PLM before generating a production BOM.",
        )

    # STEP-003: Missing or legacy STEP schema
    if not doc.header.schemas:
        add_finding(
            "STEP-003",
            "ERROR",
            "Missing FILE_SCHEMA Declaration",
            "HEADER section omits FILE_SCHEMA; downstream CAD/CAM translators cannot determine the Application Protocol.",
            remediation="Export with an explicit ISO 10303 schema (recommended: AP242 Edition 2/3).",
        )
    elif doc.header.detected_ap == "AP203":
        sev = "ERROR" if profile == "strict_ap242" else "WARNING"
        add_finding(
            "STEP-003",
            sev,
            "Legacy STEP AP203 Schema",
            f"File uses legacy AP203 schema ({doc.header.schemas[0]}), which lacks native color/layer/semantic PMI metadata.",
            remediation="Upgrade CAD export preset to AP214 or ISO 10303-242 (AP242).",
        )
    elif profile == "strict_ap242" and doc.header.detected_ap != "AP242":
        add_finding(
            "STEP-003",
            "ERROR",
            "Non-AP242 Schema Under Strict AP242 Profile",
            f"Detected schema {doc.header.detected_ap} ({doc.header.schemas[0]}), but 'strict_ap242' profile requires AP242.",
            remediation="Re-export using ISO 10303-242 Managed Model-Based 3D Engineering.",
        )

    # STEP-004: Missing or conflicting length units
    if not analyzed.length_units:
        add_finding(
            "STEP-004",
            "ERROR",
            "Missing Length Unit Declaration",
            "No LENGTH_UNIT / SI_UNIT / CONVERSION_BASED_UNIT length declaration found; dimensional scale is ambiguous.",
            remediation="Ensure the CAD translator emits explicit SI_UNIT(.MILLI., .METRE.) or CONVERSION_BASED_UNIT('INCH', ...).",
        )
    elif len(analyzed.length_units) > 1:
        add_finding(
            "STEP-004",
            "ERROR",
            "Conflicting Multiple Length Units",
            f"Detected multiple incompatible length units in a single STEP file: {', '.join(analyzed.length_units)}.",
            remediation="Normalize all sub-assemblies to a single unit system (mm or in) before supplier release.",
        )

    # STEP-005: Empty / geometry-less leaf parts
    empty_leaves = [n for n in analyzed.products.values() if not n.is_assembly and not n.has_geometry]
    if empty_leaves:
        add_finding(
            "STEP-005",
            "ERROR",
            "Geometry-Less Leaf Part",
            f"{len(empty_leaves)} leaf part(s) have no associated solid B-rep, faceted, or surface geometry representation.",
            entity_ids=[f"#{n.pd_id}" for n in empty_leaves],
            part_numbers=[n.part_number for n in empty_leaves],
            remediation="Verify suppressed bodies, hidden reference parts, or failed B-rep translation in the source CAD assembly.",
        )

    # STEP-006: Missing / placeholder part number or missing revision
    bad_naming: List[ProductNode] = []
    missing_rev: List[ProductNode] = []
    for n in analyzed.products.values():
        pn = n.part_number.strip()
        if not pn or GENERIC_PART_RE.match(pn) or (compiled_pn_re and not compiled_pn_re.match(pn)):
            bad_naming.append(n)
        if not n.revision.strip():
            missing_rev.append(n)

    if bad_naming or missing_rev:
        combined_ids = list(dict.fromkeys([f"#{n.pd_id}" for n in bad_naming + missing_rev]))
        combined_pns = list(dict.fromkeys([n.part_number or "(empty)" for n in bad_naming + missing_rev]))
        details: List[str] = []
        if bad_naming:
            details.append(f"{len(bad_naming)} part(s) have empty/placeholder/non-compliant part numbers")
        if missing_rev:
            details.append(f"{len(missing_rev)} part(s) are missing revision identifiers in PRODUCT_DEFINITION_FORMATION")
        add_finding(
            "STEP-006",
            "WARNING",
            "Non-Compliant Part Number or Missing Revision",
            "; ".join(details) + ".",
            entity_ids=combined_ids,
            part_numbers=combined_pns,
            remediation="Populate engineering part numbers and revision letters in CAD/PLM properties before STEP export.",
        )

    # STEP-007: Duplicate conflicting PRODUCT IDs
    prod_by_id: Dict[str, List[ProductNode]] = defaultdict(list)
    for n in analyzed.products.values():
        key = n.part_number.strip().upper()
        if key:
            prod_by_id[key].append(n)
    dup_conflicts: List[Tuple[str, List[ProductNode]]] = []
    for key, nodes in sorted(prod_by_id.items()):
        if len(nodes) > 1:
            distinct_sigs = {(n.name.strip(), n.revision.strip(), n.material.strip()) for n in nodes}
            if len(distinct_sigs) > 1 or len({n.product_id for n in nodes if n.product_id is not None}) > 1:
                dup_conflicts.append((key, nodes))
    if dup_conflicts:
        eids = [f"#{n.pd_id}" for _, nodes in dup_conflicts for n in nodes]
        pns = [k for k, _ in dup_conflicts]
        sample_pns = pns[:20]
        add_finding(
            "STEP-007",
            "WARNING",
            "Duplicate Conflicting Product Identifiers",
            f"{len(dup_conflicts)} part number(s) appear across multiple distinct PRODUCT definitions with conflicting metadata: {', '.join(sample_pns)}.",
            entity_ids=eids,
            part_numbers=pns,
            remediation="Deduplicate part master definitions or assign unique part numbers / revision tags.",
        )

    # STEP-008: Unassigned material on leaf parts
    no_material = [n for n in analyzed.products.values() if not n.is_assembly and not n.material.strip()]
    if no_material:
        add_finding(
            "STEP-008",
            "WARNING",
            "Unassigned Leaf Part Material",
            f"{len(no_material)} leaf part(s) have no material specification (MATERIAL_DESIGNATION or material PROPERTY_DEFINITION).",
            entity_ids=[f"#{n.pd_id}" for n in no_material],
            part_numbers=[n.part_number for n in no_material],
            remediation="Assign engineering materials in CAD and enable material/property export in the STEP translator.",
        )

    # STEP-009: Orphan product definitions disconnected from assembly root
    if analyzed.orphans:
        orphan_nodes = [analyzed.products[oid] for oid in analyzed.orphans]
        add_finding(
            "STEP-009",
            "WARNING",
            "Orphan Product Definitions",
            f"{len(orphan_nodes)} PRODUCT_DEFINITION(s) are disconnected from the assembly root hierarchy.",
            entity_ids=[f"#{n.pd_id}" for n in orphan_nodes],
            part_numbers=[n.part_number for n in orphan_nodes],
            remediation="Remove stray/hidden components or attach them properly via NEXT_ASSEMBLY_USAGE_OCCURRENCE.",
        )

    # STEP-010: Graphical-only PMI without semantic PMI (AP242 MBD check)
    sem_total = sum(analyzed.semantic_pmi.values())
    gfx_total = sum(analyzed.graphical_pmi.values())
    if gfx_total > 0 and sem_total == 0:
        sev = "ERROR" if profile == "strict_ap242" else "WARNING"
        add_finding(
            "STEP-010",
            sev,
            "Graphical-Only PMI Without Semantic PMI",
            f"Found {gfx_total} graphical/presentation annotation entity(ies) but 0 machine-readable semantic PMI entities (GD&T/datums/dimensions).",
            remediation="Enable 'Export Semantic PMI (AP242)' in the CAD translator so CMM/CAM automation can read tolerances.",
        )
    elif profile == "strict_ap242" and sem_total == 0 and gfx_total == 0:
        add_finding(
            "STEP-010",
            "WARNING",
            "No Semantic PMI Detected (AP242 MBD)",
            "Strict AP242 profile found zero semantic PMI / GD&T annotations in the model.",
            remediation="Attach semantic datums and dimensional/geometric tolerances for full Model-Based Definition (MBD) release.",
        )

    sev_counts = Counter(f["severity"] for f in findings)
    triggered_rules = sorted({f["rule_id"] for f in findings})
    passed = sev_counts["ERROR"] == 0

    total_findings = len(findings)
    truncated = total_findings > max_findings
    findings_out = findings[:max_findings]

    return {
        "scope_disclaimer": SCOPE_DISCLAIMER,
        "file": doc.source_name,
        "profile": profile,
        "passed": passed,
        "mapped_item_count": analyzed.mapped_item_count,
        "instantiation_notice": analyzed.instantiation_notice,
        "max_findings": max_findings,
        "returned_count": len(findings_out),
        "total_count": total_findings,
        "truncated": truncated,
        "summary": {
            "rules_evaluated": 10,
            "rules_triggered": len(triggered_rules),
            "triggered_rule_ids": triggered_rules,
            "error_count": sev_counts["ERROR"],
            "warning_count": sev_counts["WARNING"],
            "info_count": sev_counts["INFO"],
        },
        "findings": findings_out,
    }


def _truncate_named_lists(
    named_lists: Sequence[Tuple[str, List[Dict[str, Any]]]],
    budget: int,
) -> Tuple[Dict[str, List[Dict[str, Any]]], int, int, bool]:
    """Allocate a total item budget across multiple diff/mismatch lists cleanly."""
    total_count = sum(len(items) for _, items in named_lists)
    remaining = budget
    returned = 0
    out: Dict[str, List[Dict[str, Any]]] = {}
    for key, items in named_lists:
        if remaining <= 0:
            out[key] = []
        else:
            sliced = items[:remaining]
            out[key] = sliced
            returned += len(sliced)
            remaining -= len(sliced)
    return out, total_count, returned, total_count > returned


def diff_revisions(
    baseline: AnalyzedStep,
    revised: AnalyzedStep,
    max_diff_items: int = DEFAULT_MAX_DIFF_ITEMS,
) -> Dict[str, Any]:
    """Tool 5: Structured Engineering Change Order (ECO) diff between baseline (v1) and revised (v2) STEP files."""
    if max_diff_items < 1:
        raise ValueError("Parameter 'max_diff_items' must be a positive integer.")

    # Use uncapped internal flat_all rollup for accurate comparison, then truncate diff output cleanly.
    full_cap = max(len(baseline.products), len(revised.products), 1)
    bom_v1 = extract_bom(baseline, mode="flat_all", output_format="json", max_items=full_cap)["items"]
    bom_v2 = extract_bom(revised, mode="flat_all", output_format="json", max_items=full_cap)["items"]

    def index_by_pn(items: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for item in items:
            pn = item["part_number"]
            if pn not in out:
                out[pn] = dict(item)
            else:
                out[pn]["total_quantity"] += item["total_quantity"]
        return out

    idx1 = index_by_pn(bom_v1)
    idx2 = index_by_pn(bom_v2)

    pns1 = set(idx1.keys())
    pns2 = set(idx2.keys())

    added_parts = [idx2[pn] for pn in sorted(pns2 - pns1)]
    removed_parts = [idx1[pn] for pn in sorted(pns1 - pns2)]

    quantity_changes: List[Dict[str, Any]] = []
    revision_changes: List[Dict[str, Any]] = []
    material_changes: List[Dict[str, Any]] = []
    metadata_changes: List[Dict[str, Any]] = []
    geometry_changes: List[Dict[str, Any]] = []

    for pn in sorted(pns1 & pns2):
        a = idx1[pn]
        b = idx2[pn]
        if a["total_quantity"] != b["total_quantity"]:
            quantity_changes.append(
                {
                    "part_number": pn,
                    "name": b["name"],
                    "baseline_qty": a["total_quantity"],
                    "revised_qty": b["total_quantity"],
                    "delta": b["total_quantity"] - a["total_quantity"],
                }
            )
        if a["revision"] != b["revision"]:
            revision_changes.append(
                {
                    "part_number": pn,
                    "name": b["name"],
                    "baseline_revision": a["revision"],
                    "revised_revision": b["revision"],
                }
            )
        if a["material"] != b["material"]:
            material_changes.append(
                {
                    "part_number": pn,
                    "name": b["name"],
                    "baseline_material": a["material"],
                    "revised_material": b["material"],
                }
            )
        if a["name"] != b["name"] or a["type"] != b["type"]:
            metadata_changes.append(
                {
                    "part_number": pn,
                    "baseline_name": a["name"],
                    "revised_name": b["name"],
                    "baseline_type": a["type"],
                    "revised_type": b["type"],
                }
            )
        if a["solid_count"] != b["solid_count"] or a["has_geometry"] != b["has_geometry"]:
            geometry_changes.append(
                {
                    "part_number": pn,
                    "baseline_solid_count": a["solid_count"],
                    "revised_solid_count": b["solid_count"],
                    "baseline_has_geometry": a["has_geometry"],
                    "revised_has_geometry": b["has_geometry"],
                }
            )

    def edge_counts(an: AnalyzedStep) -> Counter[Tuple[str, str]]:
        c: Counter[Tuple[str, str]] = Counter()
        for e in an.edges:
            p_pn = an.products[e.parent_pd_id].part_number
            c_pn = an.products[e.child_pd_id].part_number
            c[(p_pn, c_pn)] += 1
        return c

    ec1 = edge_counts(baseline)
    ec2 = edge_counts(revised)
    hierarchy_changes: List[Dict[str, Any]] = []
    for pair in sorted(set(ec1.keys()) | set(ec2.keys())):
        if ec1[pair] != ec2[pair]:
            hierarchy_changes.append(
                {
                    "parent_part_number": pair[0],
                    "child_part_number": pair[1],
                    "baseline_count": ec1[pair],
                    "revised_count": ec2[pair],
                    "delta": ec2[pair] - ec1[pair],
                }
            )

    all_sem = sorted(set(baseline.semantic_pmi.keys()) | set(revised.semantic_pmi.keys()))
    pmi_changes: List[Dict[str, Any]] = []
    for ptype in all_sem:
        v1_c = baseline.semantic_pmi.get(ptype, 0)
        v2_c = revised.semantic_pmi.get(ptype, 0)
        if v1_c != v2_c:
            pmi_changes.append(
                {
                    "category": "semantic",
                    "pmi_type": ptype,
                    "baseline_count": v1_c,
                    "revised_count": v2_c,
                    "delta": v2_c - v1_c,
                }
            )

    header_changes: Dict[str, Any] = {}
    if baseline.doc.header.detected_ap != revised.doc.header.detected_ap:
        header_changes["detected_ap"] = {
            "baseline": baseline.doc.header.detected_ap,
            "revised": revised.doc.header.detected_ap,
        }
    if baseline.length_units != revised.length_units:
        header_changes["length_units"] = {
            "baseline": baseline.length_units,
            "revised": revised.length_units,
        }

    buckets, total_diff_items, returned_diff_items, truncated = _truncate_named_lists(
        [
            ("added_parts", added_parts),
            ("removed_parts", removed_parts),
            ("quantity_changes", quantity_changes),
            ("revision_changes", revision_changes),
            ("material_changes", material_changes),
            ("metadata_changes", metadata_changes),
            ("geometry_changes", geometry_changes),
            ("hierarchy_edge_changes", hierarchy_changes),
            ("semantic_pmi_changes", pmi_changes),
        ],
        max_diff_items,
    )

    has_changes = (total_diff_items + len(header_changes)) > 0

    return {
        "scope_disclaimer": SCOPE_DISCLAIMER,
        "baseline_file": baseline.doc.source_name,
        "revised_file": revised.doc.source_name,
        "has_changes": has_changes,
        "max_diff_items": max_diff_items,
        "returned_count": returned_diff_items,
        "total_count": total_diff_items,
        "truncated": truncated,
        "change_summary": {
            "added_parts": len(added_parts),
            "removed_parts": len(removed_parts),
            "quantity_changes": len(quantity_changes),
            "revision_changes": len(revision_changes),
            "material_changes": len(material_changes),
            "metadata_changes": len(metadata_changes),
            "geometry_changes": len(geometry_changes),
            "hierarchy_edge_changes": len(hierarchy_changes),
            "semantic_pmi_changes": len(pmi_changes),
        },
        "header_and_unit_changes": header_changes,
        "added_parts": buckets["added_parts"],
        "removed_parts": buckets["removed_parts"],
        "quantity_changes": buckets["quantity_changes"],
        "revision_changes": buckets["revision_changes"],
        "material_changes": buckets["material_changes"],
        "metadata_changes": buckets["metadata_changes"],
        "geometry_changes": buckets["geometry_changes"],
        "hierarchy_edge_changes": buckets["hierarchy_edge_changes"],
        "semantic_pmi_changes": buckets["semantic_pmi_changes"],
    }


def _decode_ebom_text(raw: bytes) -> str:
    """Decode CSV/JSON EBOM bytes preferring utf-8-sig and falling back to latin-1 (D-P0-3)."""
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("latin-1")


def _sniff_csv_delimiter(text: str) -> str:
    """Auto-detect ',', ';', or '\\t' delimiter for US and European ERP BOM CSV exports (D-P0-3)."""
    sample_lines = [ln for ln in text.splitlines() if ln.strip()][:10]
    if not sample_lines:
        return ","
    header_line = sample_lines[0]
    sample = "\n".join(sample_lines)

    # First try stdlib csv.Sniffer restricted to the three supported delimiters.
    sniffed: Optional[str] = None
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
        if dialect.delimiter in (",", ";", "\t"):
            sniffed = dialect.delimiter
    except csv.Error:
        sniffed = None

    # Validate candidate column counts on the header line (robust even on 1-row files or quoted fields).
    def col_count(delim: str) -> int:
        try:
            parsed = next(csv.reader([header_line], delimiter=delim))
            return len(parsed)
        except Exception:
            return 0

    best_delim = sniffed or ","
    best_cols = col_count(best_delim)
    for cand in (";", "\t", ","):
        c = col_count(cand)
        if c > best_cols:
            best_cols = c
            best_delim = cand
    return best_delim


def _load_ebom_records(ebom_path: Path) -> List[Dict[str, Any]]:
    """Load external Engineering BOM rows from a CSV or JSON file with flexible column aliases."""
    ext = ebom_path.suffix.lower()
    raw_bytes = ebom_path.read_bytes()
    text = _decode_ebom_text(raw_bytes)
    raw_rows: List[Dict[str, Any]] = []

    if ext == ".json":
        payload = json.loads(text)
        if isinstance(payload, dict):
            payload = payload.get("items") or payload.get("bom") or payload.get("rows") or []
        if not isinstance(payload, list):
            raise ValueError("JSON EBOM must be a list of objects or an object containing 'items'/'bom'.")
        raw_rows = [r for r in payload if isinstance(r, dict)]
    elif ext == ".csv":
        delimiter = _sniff_csv_delimiter(text)
        reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter)
        if not reader.fieldnames:
            raise ValueError("CSV EBOM file has no header row.")
        raw_rows = [r for r in reader if any(v is not None and str(v).strip() != "" for v in r.values())]
    else:
        raise ValueError(f"Unsupported EBOM format: {ext}")

    if not raw_rows:
        raise ValueError("EBOM file contains zero rows.")

    pn_keys = (
        "part_number",
        "part_no",
        "part_id",
        "pn",
        "item_number",
        "sku",
        "id",
        "teilenummer",
        "artikelnummer",
        "sachnummer",
    )
    qty_keys = (
        "total_quantity",
        "quantity",
        "qty",
        "count",
        "extended_qty",
        "menge",
        "anzahl",
        "stueckzahl",
        "stückzahl",
    )
    rev_keys = ("revision", "rev", "version", "index", "aenderungsstand", "änderungsstand")
    mat_keys = ("material", "mat", "material_spec", "werkstoff")
    name_keys = ("name", "part_name", "description", "title", "bezeichnung", "benennung")

    def pick(row: Dict[str, Any], candidates: Sequence[str]) -> str:
        lowered = {str(k).strip().lstrip("\ufeff").lower(): v for k, v in row.items() if k is not None}
        for c in candidates:
            if c in lowered and lowered[c] is not None and str(lowered[c]).strip() != "":
                return sanitize_step_string(str(lowered[c])).strip()
        return ""

    normalized: List[Dict[str, Any]] = []
    for idx, row in enumerate(raw_rows, start=1):
        pn = pick(row, pn_keys)
        if not pn:
            raise ValueError(f"EBOM row {idx} is missing a recognizable part number column.")
        qty_raw = pick(row, qty_keys)
        if not qty_raw:
            raise ValueError(f"EBOM row {idx} ('{pn}') is missing a quantity value.")
        try:
            qty = int(float(qty_raw.replace(",", ".")))
        except ValueError as exc:
            raise ValueError(f"EBOM row {idx} ('{pn}') has invalid quantity '{qty_raw}'.") from exc
        normalized.append(
            {
                "part_number": pn,
                "quantity": qty,
                "revision": pick(row, rev_keys),
                "material": pick(row, mat_keys),
                "name": pick(row, name_keys),
            }
        )
    return normalized


def reconcile_bom(
    analyzed: AnalyzedStep,
    ebom_path: Path,
    ebom_display_name: str,
    include_assemblies: bool = False,
    case_sensitive: bool = False,
    max_diff_items: int = DEFAULT_MAX_DIFF_ITEMS,
) -> Dict[str, Any]:
    """Tool 6: Reconcile STEP rolled-up BOM against an external CSV/JSON Engineering BOM."""
    if max_diff_items < 1:
        raise ValueError("Parameter 'max_diff_items' must be a positive integer.")

    ebom_rows = _load_ebom_records(ebom_path)
    step_mode = "flat_all" if include_assemblies else "flat_leaves"
    full_cap = max(len(analyzed.products), 1)
    step_items = extract_bom(analyzed, mode=step_mode, output_format="json", max_items=full_cap)["items"]

    def norm_key(val: str) -> str:
        return val.strip() if case_sensitive else val.strip().upper()

    def norm_attr(val: str) -> str:
        return val.strip() if case_sensitive else val.strip().lower()

    step_map: Dict[str, Dict[str, Any]] = {}
    for item in step_items:
        k = norm_key(item["part_number"])
        if k not in step_map:
            step_map[k] = dict(item)
        else:
            step_map[k]["total_quantity"] += item["total_quantity"]

    ebom_map: Dict[str, Dict[str, Any]] = {}
    for row in ebom_rows:
        k = norm_key(row["part_number"])
        if k not in ebom_map:
            ebom_map[k] = dict(row)
        else:
            ebom_map[k]["quantity"] += row["quantity"]

    step_keys = set(step_map.keys())
    ebom_keys = set(ebom_map.keys())

    missing_in_step = [ebom_map[k] for k in sorted(ebom_keys - step_keys)]
    unlisted_in_ebom = [step_map[k] for k in sorted(step_keys - ebom_keys)]

    quantity_mismatches: List[Dict[str, Any]] = []
    revision_mismatches: List[Dict[str, Any]] = []
    material_mismatches: List[Dict[str, Any]] = []
    exact_matches = 0

    for k in sorted(step_keys & ebom_keys):
        s = step_map[k]
        e = ebom_map[k]
        has_diff = False

        if s["total_quantity"] != e["quantity"]:
            has_diff = True
            quantity_mismatches.append(
                {
                    "part_number": e["part_number"],
                    "ebom_quantity": e["quantity"],
                    "step_quantity": s["total_quantity"],
                    "delta_step_minus_ebom": s["total_quantity"] - e["quantity"],
                }
            )
        if e["revision"] and norm_attr(s["revision"]) != norm_attr(e["revision"]):
            has_diff = True
            revision_mismatches.append(
                {
                    "part_number": e["part_number"],
                    "ebom_revision": e["revision"],
                    "step_revision": s["revision"],
                }
            )
        if e["material"] and norm_attr(s["material"]) != norm_attr(e["material"]):
            has_diff = True
            material_mismatches.append(
                {
                    "part_number": e["part_number"],
                    "ebom_material": e["material"],
                    "step_material": s["material"],
                }
            )
        if not has_diff:
            exact_matches += 1

    total_union = len(step_keys | ebom_keys)
    match_rate = round((exact_matches / total_union) * 100.0, 2) if total_union else 100.0
    reconciled = (
        not missing_in_step
        and not unlisted_in_ebom
        and not quantity_mismatches
        and not revision_mismatches
        and not material_mismatches
    )

    buckets, total_mismatches, returned_mismatches, truncated = _truncate_named_lists(
        [
            ("missing_in_step", missing_in_step),
            ("unlisted_in_ebom", unlisted_in_ebom),
            ("quantity_mismatches", quantity_mismatches),
            ("revision_mismatches", revision_mismatches),
            ("material_mismatches", material_mismatches),
        ],
        max_diff_items,
    )

    return {
        "scope_disclaimer": SCOPE_DISCLAIMER,
        "step_file": analyzed.doc.source_name,
        "ebom_file": ebom_display_name,
        "include_assemblies": include_assemblies,
        "reconciled": reconciled,
        "max_diff_items": max_diff_items,
        "returned_count": returned_mismatches,
        "total_count": total_mismatches,
        "truncated": truncated,
        "summary": {
            "ebom_line_items": len(ebom_map),
            "step_line_items": len(step_map),
            "exact_matches": exact_matches,
            "match_rate_pct": match_rate,
            "missing_in_step": len(missing_in_step),
            "unlisted_in_ebom": len(unlisted_in_ebom),
            "quantity_mismatches": len(quantity_mismatches),
            "revision_mismatches": len(revision_mismatches),
            "material_mismatches": len(material_mismatches),
        },
        "missing_in_step": buckets["missing_in_step"],
        "unlisted_in_ebom": buckets["unlisted_in_ebom"],
        "quantity_mismatches": buckets["quantity_mismatches"],
        "revision_mismatches": buckets["revision_mismatches"],
        "material_mismatches": buckets["material_mismatches"],
    }
