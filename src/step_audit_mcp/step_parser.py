"""Pure Python 3.9+ stdlib streaming ISO 10303-21 (STEP Part 21) parser.

Handles:
- ISO-10303-21 HEADER (FILE_DESCRIPTION, FILE_NAME, FILE_SCHEMA) and multiple
  Part-21 Ed.3 DATA(...) ... ENDSEC; sections (plus Ed.3 ANCHOR/REFERENCE/SIGNATURE)
- Block comments /* ... */ outside string literals
- Escaped single quotes ('') and Part-21 extended character escapes:
  \\X2\\...\\X0\\ (UTF-16BE), \\X4\\...\\X0\\ (UTF-32BE), \\X\\hh, \\S\\c, \\P[A-I]\\, \\N\\, \\T\\
- Simple entity instances (#10 = PRODUCT(...);)
- Complex multi-supertype entity instances (#15 = ( LENGTH_UNIT() NAMED_UNIT(*) SI_UNIT(.MILLI.,.METRE.) );)
- Two-tier streaming geometry skip for high-frequency coordinate/curve entities
  (CARTESIAN_POINT, DIRECTION, VECTOR, B_SPLINE_*, POLY_LOOP, VERTEX_POINT, EDGE_CURVE)
  with O(1)-memory bounding-box accumulation and compact bitset entity-ID tracking
- Explicit diagnostic error codes for compressed .stpz (gzip/zip) and Part-28 XML (<?xml)
- Control character sanitization (\\x00-\\x1f) and single-field length capping (<= 256 chars)
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, FrozenSet, Iterable, Iterator, List, Optional, Set, Tuple

# Explicit diagnostic error codes
ERR_STEP_PARSE = "STEP_PARSE_ERROR"
ERR_UNSUPPORTED_STPZ = "STEP_UNSUPPORTED_COMPRESSED_STPZ"
ERR_UNSUPPORTED_XML = "STEP_UNSUPPORTED_PART28_XML"
ERR_INVALID_HEADER = "STEP_INVALID_HEADER"
ERR_MISSING_DATA = "STEP_MISSING_DATA_SECTION"
ERR_SYNTAX = "STEP_SYNTAX_ERROR"

MAX_FIELD_LENGTH = 256
_MAX_CACHED_POINTS = 5000
_MAX_CACHED_UNNAMED_POINTS = 2000
_BITSET_MAX_ID = 16_777_216  # 2 MiB ceiling for dense bitset; higher IDs use overflow set
_STREAM_CHUNK_CHARS = 1024 * 1024  # 1 MiB chunking avoids StringIO UCS-4 copy overhead

# High-frequency pure geometry coordinate/curve/vertex entities skipped from full AST allocation.
SKIPPED_GEOMETRY_EXACT: FrozenSet[str] = frozenset(
    {
        "CARTESIAN_POINT",
        "DIRECTION",
        "VECTOR",
        "POLY_LOOP",
        "VERTEX_POINT",
        "EDGE_CURVE",
    }
)

# Complex curve/surface component allowlist: complex entities composed solely of these types
# (and containing at least one B_SPLINE_* component) are safely fast-skipped.
_COMPLEX_BSPLINE_COMPONENTS: FrozenSet[str] = frozenset(
    {
        "BOUNDED_CURVE",
        "B_SPLINE_CURVE",
        "B_SPLINE_CURVE_WITH_KNOTS",
        "RATIONAL_B_SPLINE_CURVE",
        "QUASI_UNIFORM_CURVE",
        "UNIFORM_CURVE",
        "BEZIER_CURVE",
        "BOUNDED_SURFACE",
        "B_SPLINE_SURFACE",
        "B_SPLINE_SURFACE_WITH_KNOTS",
        "RATIONAL_B_SPLINE_SURFACE",
        "QUASI_UNIFORM_SURFACE",
        "UNIFORM_SURFACE",
        "BEZIER_SURFACE",
        "CURVE",
        "SURFACE",
        "GEOMETRIC_REPRESENTATION_ITEM",
        "REPRESENTATION_ITEM",
    }
)

_ISO_8859_PAGES: Dict[str, str] = {
    "A": "iso-8859-1",
    "B": "iso-8859-2",
    "C": "iso-8859-3",
    "D": "iso-8859-4",
    "E": "iso-8859-5",
    "F": "iso-8859-6",
    "G": "iso-8859-7",
    "H": "iso-8859-8",
    "I": "iso-8859-9",
}

_CTRL_SPACE_RE = re.compile(r"[\r\n\t]+")
_CTRL_STRIP_RE = re.compile(r"[\x00-\x1f\x7f]")

_FAST_ENTITY_HEAD_RE = re.compile(
    r"^\s*#(\d+)\s*=\s*"
    r"(CARTESIAN_POINT|DIRECTION|VECTOR|POLY_LOOP|VERTEX_POINT|EDGE_CURVE|"
    r"B_SPLINE_[A-Z0-9_]+|RATIONAL_B_SPLINE_[A-Z0-9_]+)\s*\(",
    re.IGNORECASE,
)

_COMPLEX_ENTITY_HEAD_RE = re.compile(r"^\s*#(\d+)\s*=\s*\(", re.DOTALL)
_IDENT_BEFORE_LPAREN_RE = re.compile(r"([A-Z][A-Z0-9_]*)\s*\(", re.IGNORECASE)
_STRING_LIT_RE = re.compile(r"'(?:''|[^'])*'")


class StepParseError(ValueError):
    """Raised when an input file cannot be parsed as ISO 10303-21 STEP Clear Text."""

    def __init__(self, message: str, error_code: str = ERR_STEP_PARSE) -> None:
        super().__init__(message)
        self.error_code = error_code


class EntityIdSet:
    """Memory-efficient set of integer entity IDs using a dense bytearray bitset + overflow set."""

    __slots__ = ("_bits", "_overflow", "_count")

    def __init__(self) -> None:
        self._bits = bytearray(4096)
        self._overflow: Set[int] = set()
        self._count = 0

    def add(self, eid: int) -> bool:
        """Add entity ID. Returns True if already present (duplicate), False if newly inserted."""
        if 0 <= eid < _BITSET_MAX_ID:
            byte_idx = eid >> 3
            mask = 1 << (eid & 7)
            if byte_idx >= len(self._bits):
                new_len = max(byte_idx + 4096, len(self._bits) * 2)
                self._bits.extend(bytes(new_len - len(self._bits)))
            if self._bits[byte_idx] & mask:
                return True
            self._bits[byte_idx] |= mask
            self._count += 1
            return False
        if eid in self._overflow:
            return True
        self._overflow.add(eid)
        self._count += 1
        return False

    def __contains__(self, eid: object) -> bool:
        if not isinstance(eid, int):
            return False
        if 0 <= eid < _BITSET_MAX_ID:
            byte_idx = eid >> 3
            if byte_idx >= len(self._bits):
                return False
            return bool(self._bits[byte_idx] & (1 << (eid & 7)))
        return eid in self._overflow

    def __len__(self) -> int:
        return self._count


def decode_step_string(raw: str) -> str:
    """Decode ISO 10303-21 Part-21 string escape directives.

    Supports \\X2\\...\\X0\\ (UTF-16BE), \\X4\\...\\X0\\ (UTF-32BE), \\X\\hh, \\S\\c,
    \\P[A-I]\\ codepage switching, \\N\\, \\T\\, and \\\\.
    """
    if "\\" not in raw:
        return raw

    out: List[str] = []
    encoding = "iso-8859-1"
    i = 0
    n = len(raw)

    while i < n:
        ch = raw[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue

        if i + 1 < n and raw[i + 1] == "\\":
            out.append("\\")
            i += 2
            continue

        if i + 2 < n and raw[i + 2] == "\\" and raw[i + 1] in ("N", "T"):
            out.append("\n" if raw[i + 1] == "N" else "\t")
            i += 3
            continue

        if i + 3 < n and raw[i + 1] == "P" and raw[i + 3] == "\\" and raw[i + 2] in _ISO_8859_PAGES:
            encoding = _ISO_8859_PAGES[raw[i + 2]]
            i += 4
            continue

        if i + 3 < n and raw[i + 1] == "S" and raw[i + 2] == "\\":
            code_byte = (ord(raw[i + 3]) + 0x80) & 0xFF
            out.append(bytes([code_byte]).decode(encoding, errors="replace"))
            i += 4
            continue

        if i + 4 < n and raw[i + 1] == "X" and raw[i + 2] == "\\":
            hex_byte = raw[i + 3 : i + 5]
            try:
                bval = int(hex_byte, 16)
                out.append(bytes([bval]).decode(encoding, errors="replace"))
                i += 5
                continue
            except ValueError:
                pass

        if i + 3 < n and raw[i + 1 : i + 4] == "X2\\":
            end_idx = raw.find("\\X0\\", i + 4)
            if end_idx != -1:
                hex_payload = raw[i + 4 : end_idx]
                if len(hex_payload) > 0 and len(hex_payload) % 4 == 0:
                    try:
                        out.append(bytes.fromhex(hex_payload).decode("utf-16-be", errors="replace"))
                        i = end_idx + 4
                        continue
                    except ValueError:
                        pass

        if i + 3 < n and raw[i + 1 : i + 4] == "X4\\":
            end_idx = raw.find("\\X0\\", i + 4)
            if end_idx != -1:
                hex_payload = raw[i + 4 : end_idx]
                if len(hex_payload) > 0 and len(hex_payload) % 8 == 0:
                    try:
                        out.append(bytes.fromhex(hex_payload).decode("utf-32-be", errors="replace"))
                        i = end_idx + 4
                        continue
                    except ValueError:
                        pass

        out.append("\\")
        i += 1

    return "".join(out)


def sanitize_step_string(raw: str, max_length: int = MAX_FIELD_LENGTH) -> str:
    """Decode Part-21 string escapes, strip control characters (\\x00-\\x1f), and cap length."""
    decoded = decode_step_string(raw)
    cleaned = _CTRL_SPACE_RE.sub(" ", decoded)
    cleaned = _CTRL_STRIP_RE.sub("", cleaned)
    if len(cleaned) > max_length:
        cleaned = cleaned[:max_length]
    return cleaned


@dataclass(frozen=True)
class StepRef:
    """Reference to another entity instance (#id)."""

    entity_id: int

    def __repr__(self) -> str:
        return f"#{self.entity_id}"


@dataclass(frozen=True)
class StepEnum:
    """STEP enumeration / boolean literal such as .MILLI., .METRE., .T., .F."""

    value: str

    def __repr__(self) -> str:
        return f".{self.value}."


@dataclass(frozen=True)
class StepDerived:
    """STEP derived attribute placeholder (*)."""

    def __repr__(self) -> str:
        return "*"


DERIVED = StepDerived()


@dataclass(frozen=True)
class StepTypedValue:
    """Typed parameter wrapper such as LENGTH_MEASURE(12.5)."""

    type_name: str
    value: Any


@dataclass(frozen=True)
class StepSubEntity:
    """Single component inside a complex entity instance."""

    entity_type: str
    args: Tuple[Any, ...]


@dataclass
class StepEntity:
    """Parsed ISO 10303-21 DATA entity instance."""

    entity_id: int
    entity_type: str
    args: Tuple[Any, ...]
    is_complex: bool = False
    components: Tuple[StepSubEntity, ...] = ()
    referenced_ids: Tuple[int, ...] = ()

    def component_map(self) -> Dict[str, Tuple[Any, ...]]:
        """Map component entity type names to their argument tuples."""
        if self.is_complex:
            return {c.entity_type: c.args for c in self.components}
        return {self.entity_type: self.args}

    def has_type(self, type_name: str) -> bool:
        target = type_name.upper()
        if self.entity_type == target:
            return True
        if self.is_complex:
            return any(c.entity_type == target for c in self.components)
        return False


@dataclass
class StepHeader:
    """Structured representation of ISO 10303-21 HEADER metadata."""

    description: List[str] = field(default_factory=list)
    implementation_level: str = ""
    file_name: str = ""
    timestamp: str = ""
    authors: List[str] = field(default_factory=list)
    organizations: List[str] = field(default_factory=list)
    preprocessor_version: str = ""
    originating_system: str = ""
    authorization: str = ""
    schemas: List[str] = field(default_factory=list)
    detected_ap: str = "UNKNOWN"


@dataclass
class StepDocument:
    """Full parsed ISO 10303-21 document model."""

    source_name: str
    file_size_bytes: int
    has_iso_header: bool
    has_end_marker: bool
    has_header_section: bool
    has_data_section: bool
    header: StepHeader
    entities: Dict[int, StepEntity]
    duplicate_entity_ids: List[int] = field(default_factory=list)
    parse_warnings: List[str] = field(default_factory=list)
    data_section_count: int = 1
    data_section_names: List[str] = field(default_factory=list)
    skipped_entity_count: int = 0
    skipped_type_counts: Dict[str, int] = field(default_factory=dict)
    defined_entity_ids: EntityIdSet = field(default_factory=EntityIdSet)
    point_coords: Dict[int, Tuple[float, float, float]] = field(default_factory=dict)
    streaming_bbox: Optional[Dict[str, Any]] = None

    def has_entity_id(self, entity_id: int) -> bool:
        return entity_id in self.entities or entity_id in self.defined_entity_ids

    @property
    def total_entity_count(self) -> int:
        return len(self.entities) + self.skipped_entity_count


@dataclass(frozen=True)
class _Token:
    kind: str  # IDENT, REF, ENUM, STRING, NUMBER, OMITTED, DERIVED, LPAREN, RPAREN, COMMA, SEMI, EQUALS
    value: Any


def _tokenize_step(text: str) -> List[_Token]:
    """Single-pass lexical scanner for ISO 10303-21 Clear Text statements."""
    tokens: List[_Token] = []
    n = len(text)
    i = 0

    while i < n:
        ch = text[i]

        if ch in " \t\r\n\f\v":
            i += 1
            continue

        if ch == "/" and i + 1 < n and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            if end == -1:
                raise StepParseError("Unterminated block comment '/*' in STEP file.", error_code=ERR_SYNTAX)
            i = end + 2
            continue

        if ch == "(":
            tokens.append(_Token("LPAREN", "("))
            i += 1
            continue
        if ch == ")":
            tokens.append(_Token("RPAREN", ")"))
            i += 1
            continue
        if ch == ",":
            tokens.append(_Token("COMMA", ","))
            i += 1
            continue
        if ch == ";":
            tokens.append(_Token("SEMI", ";"))
            i += 1
            continue
        if ch == "=":
            tokens.append(_Token("EQUALS", "="))
            i += 1
            continue
        if ch == "$":
            tokens.append(_Token("OMITTED", None))
            i += 1
            continue
        if ch == "*":
            tokens.append(_Token("DERIVED", DERIVED))
            i += 1
            continue

        if ch == "'":
            i += 1
            buf: List[str] = []
            closed = False
            while i < n:
                if text[i] == "'":
                    if i + 1 < n and text[i + 1] == "'":
                        buf.append("'")
                        i += 2
                        continue
                    closed = True
                    i += 1
                    break
                buf.append(text[i])
                i += 1
            if not closed:
                raise StepParseError("Unterminated string literal in STEP file.", error_code=ERR_SYNTAX)
            tokens.append(_Token("STRING", sanitize_step_string("".join(buf))))
            continue

        if ch == "#":
            j = i + 1
            while j < n and text[j].isdigit():
                j += 1
            if j == i + 1:
                raise StepParseError(f"Invalid entity reference near offset {i}.", error_code=ERR_SYNTAX)
            tokens.append(_Token("REF", StepRef(int(text[i + 1 : j]))))
            i = j
            continue

        if ch == ".":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_-"):
                j += 1
            if j < n and text[j] == "." and j > i + 1:
                tokens.append(_Token("ENUM", StepEnum(text[i + 1 : j].upper())))
                i = j + 1
                continue
            if j == i + 1 and i + 1 < n and text[i + 1].isdigit():
                pass
            else:
                raise StepParseError(f"Malformed enumeration literal near offset {i}.", error_code=ERR_SYNTAX)

        if ch.isdigit() or (ch in "+-" and i + 1 < n and (text[i + 1].isdigit() or text[i + 1] == ".")) or ch == ".":
            j = i
            if text[j] in "+-":
                j += 1
            has_dot = False
            has_exp = False
            while j < n and text[j].isdigit():
                j += 1
            if j < n and text[j] == ".":
                has_dot = True
                j += 1
                while j < n and text[j].isdigit():
                    j += 1
            if j < n and text[j] in "eE":
                has_exp = True
                j += 1
                if j < n and text[j] in "+-":
                    j += 1
                exp_start = j
                while j < n and text[j].isdigit():
                    j += 1
                if j == exp_start:
                    raise StepParseError(f"Malformed scientific notation near offset {i}.", error_code=ERR_SYNTAX)
            raw_num = text[i:j]
            try:
                val: Any = float(raw_num) if (has_dot or has_exp) else int(raw_num)
            except ValueError as exc:
                raise StepParseError(f"Invalid numeric literal '{raw_num}'.", error_code=ERR_SYNTAX) from exc
            tokens.append(_Token("NUMBER", val))
            i = j
            continue

        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_-"):
                j += 1
            tokens.append(_Token("IDENT", text[i:j].upper()))
            i = j
            continue

        if ch == '"':
            j = text.find('"', i + 1)
            if j == -1:
                raise StepParseError("Unterminated binary string literal in STEP file.", error_code=ERR_SYNTAX)
            tokens.append(_Token("STRING", sanitize_step_string(text[i + 1 : j])))
            i = j + 1
            continue

        raise StepParseError(f"Unexpected character {ch!r} at offset {i} in STEP file.", error_code=ERR_SYNTAX)

    return tokens


def _collect_refs(value: Any, out: Set[int]) -> None:
    if isinstance(value, StepRef):
        out.add(value.entity_id)
    elif isinstance(value, (list, tuple)):
        for item in value:
            _collect_refs(item, out)
    elif isinstance(value, StepTypedValue):
        _collect_refs(value.value, out)
    elif isinstance(value, StepSubEntity):
        for item in value.args:
            _collect_refs(item, out)


class _TokenParser:
    def __init__(self, tokens: List[_Token]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.length = len(tokens)

    def peek(self, offset: int = 0) -> Optional[_Token]:
        idx = self.pos + offset
        if 0 <= idx < self.length:
            return self.tokens[idx]
        return None

    def consume(self, expected_kind: Optional[str] = None) -> _Token:
        tok = self.peek()
        if tok is None:
            raise StepParseError(
                f"Unexpected end of STEP statement (expected {expected_kind or 'token'}).",
                error_code=ERR_SYNTAX,
            )
        if expected_kind is not None and tok.kind != expected_kind:
            raise StepParseError(
                f"Expected {expected_kind}, got {tok.kind} ({tok.value!r}).",
                error_code=ERR_SYNTAX,
            )
        self.pos += 1
        return tok

    def parse_arg_list(self) -> Tuple[Any, ...]:
        self.consume("LPAREN")
        items: List[Any] = []
        tok = self.peek()
        if tok is not None and tok.kind == "RPAREN":
            self.consume("RPAREN")
            return ()
        while True:
            items.append(self.parse_value())
            nxt = self.peek()
            if nxt is None:
                raise StepParseError("Unexpected EOF while parsing argument list.", error_code=ERR_SYNTAX)
            if nxt.kind == "COMMA":
                self.consume("COMMA")
                continue
            if nxt.kind == "RPAREN":
                self.consume("RPAREN")
                break
            raise StepParseError(
                f"Expected ',' or ')' in argument list, got {nxt.kind} ({nxt.value!r}).",
                error_code=ERR_SYNTAX,
            )
        return tuple(items)

    def parse_value(self) -> Any:
        tok = self.peek()
        if tok is None:
            raise StepParseError("Unexpected EOF while parsing parameter value.", error_code=ERR_SYNTAX)

        if tok.kind in ("STRING", "NUMBER", "REF", "ENUM", "OMITTED", "DERIVED"):
            self.pos += 1
            return tok.value

        if tok.kind == "LPAREN":
            return self.parse_arg_list()

        if tok.kind == "IDENT":
            type_name = self.consume("IDENT").value
            nxt = self.peek()
            if nxt is not None and nxt.kind == "LPAREN":
                inner = self.parse_arg_list()
                unwrapped = inner[0] if len(inner) == 1 else inner
                return StepTypedValue(type_name=type_name, value=unwrapped)
            return type_name

        raise StepParseError(
            f"Unexpected token {tok.kind} ({tok.value!r}) in parameter value.",
            error_code=ERR_SYNTAX,
        )


def _detect_ap(schemas: List[str]) -> str:
    joined = " ".join(s.upper() for s in schemas)
    if not joined:
        return "UNKNOWN"
    if "AP242" in joined or "MANAGED_MODEL_BASED_3D_ENGINEERING" in joined:
        return "AP242"
    if "AUTOMOTIVE_DESIGN" in joined or "AP214" in joined:
        return "AP214"
    if "CONFIG_CONTROL_DESIGN" in joined or "AP203" in joined:
        return "AP203"
    if "IFC" in joined:
        return "IFC"
    return "OTHER"


def _as_str_list(val: Any) -> List[str]:
    if isinstance(val, (list, tuple)):
        return [sanitize_step_string(str(v)) for v in val if v is not None]
    if isinstance(val, str):
        return [sanitize_step_string(val)]
    return []


def _check_magic_bytes(raw_prefix: bytes) -> None:
    """Detect unsupported compressed (.stpz) and Part-28 XML STEP containers before parsing."""
    if not raw_prefix:
        raise StepParseError("STEP file is empty.", error_code=ERR_INVALID_HEADER)
    if raw_prefix[:2] == b"\x1f\x8b":
        raise StepParseError(
            "Unsupported compressed STEP archive (.stpz / gzip header 0x1f 0x8b detected). "
            "Decompress to ISO 10303-21 Clear Text (.step/.stp) before auditing.",
            error_code=ERR_UNSUPPORTED_STPZ,
        )
    if raw_prefix[:4] == b"PK\x03\x04":
        raise StepParseError(
            "Unsupported compressed archive (ZIP header detected, e.g. zipped .stpz). "
            "Extract ISO 10303-21 Clear Text (.step/.stp) before auditing.",
            error_code=ERR_UNSUPPORTED_STPZ,
        )
    stripped = raw_prefix.lstrip(b"\xef\xbb\xbf \t\r\n")
    lower_head = stripped[:64].lower()
    if lower_head.startswith(b"<?xml") or lower_head.startswith(b"<iso_10303_28") or lower_head.startswith(b"<uos"):
        raise StepParseError(
            "Unsupported STEP Part-28 XML format (<?xml detected). "
            "Only ISO 10303-21 Clear Text (.step/.stp) is supported.",
            error_code=ERR_UNSUPPORTED_XML,
        )


def _check_text_prefix(text: str) -> None:
    """Detect gzip/XML markers when parsing from an in-memory string."""
    if not text:
        raise StepParseError("STEP file is empty.", error_code=ERR_INVALID_HEADER)
    if text.startswith("\x1f\x8b") or text.startswith("PK\x03\x04"):
        raise StepParseError(
            "Unsupported compressed STEP archive (.stpz / gzip detected). "
            "Decompress to ISO 10303-21 Clear Text (.step/.stp) before auditing.",
            error_code=ERR_UNSUPPORTED_STPZ,
        )
    stripped = text.lstrip("\ufeff \t\r\n")
    if not stripped:
        raise StepParseError("STEP file is empty.", error_code=ERR_INVALID_HEADER)
    lower_head = stripped[:64].lower()
    if lower_head.startswith("<?xml") or lower_head.startswith("<iso_10303_28") or lower_head.startswith("<uos"):
        raise StepParseError(
            "Unsupported STEP Part-28 XML format (<?xml detected). "
            "Only ISO 10303-21 Clear Text (.step/.stp) is supported.",
            error_code=ERR_UNSUPPORTED_XML,
        )


def _try_fast_skip_complex_bspline(
    stmt: str,
    defined_ids: EntityIdSet,
    duplicate_ids: List[int],
    parse_warnings: List[str],
    skipped_type_counts: Dict[str, int],
) -> bool:
    """Fast-skip complex B-spline curve/surface entities without building full AST tuples."""
    upper_stmt = stmt.upper()
    if "B_SPLINE_" not in upper_stmt:
        return False
    m_head = _COMPLEX_ENTITY_HEAD_RE.match(stmt)
    if not m_head:
        return False

    no_strings = _STRING_LIT_RE.sub("''", upper_stmt[m_head.end() :])
    comp_names = _IDENT_BEFORE_LPAREN_RE.findall(no_strings)
    if not comp_names or not any(c.startswith("B_SPLINE_") for c in comp_names):
        return False
    if not all(c in _COMPLEX_BSPLINE_COMPONENTS for c in comp_names):
        return False

    eid = int(m_head.group(1))
    if defined_ids.add(eid):
        duplicate_ids.append(eid)
        if len(parse_warnings) < 200:
            parse_warnings.append(f"Duplicate entity ID #{eid}; later definition overwrote earlier one.")
    for cname in comp_names:
        skipped_type_counts[cname] = skipped_type_counts.get(cname, 0) + 1
    return True


def _parse_header_statement(tokens: List[_Token], header: StepHeader) -> None:
    parser = _TokenParser(tokens)
    cur = parser.peek()
    if cur is None or cur.kind == "SEMI":
        return
    if cur.kind != "IDENT":
        raise StepParseError(
            f"Unexpected token in HEADER section: {cur.kind} ({cur.value!r}).",
            error_code=ERR_SYNTAX,
        )
    h_name = parser.consume("IDENT").value
    h_args = parser.parse_arg_list()
    parser.consume("SEMI")
    if h_name == "FILE_DESCRIPTION":
        if len(h_args) >= 1:
            header.description = _as_str_list(h_args[0])
        if len(h_args) >= 2 and isinstance(h_args[1], str):
            header.implementation_level = sanitize_step_string(h_args[1])
    elif h_name == "FILE_NAME":
        if len(h_args) >= 1 and isinstance(h_args[0], str):
            header.file_name = sanitize_step_string(h_args[0])
        if len(h_args) >= 2 and isinstance(h_args[1], str):
            header.timestamp = sanitize_step_string(h_args[1])
        if len(h_args) >= 3:
            header.authors = _as_str_list(h_args[2])
        if len(h_args) >= 4:
            header.organizations = _as_str_list(h_args[3])
        if len(h_args) >= 5 and isinstance(h_args[4], str):
            header.preprocessor_version = sanitize_step_string(h_args[4])
        if len(h_args) >= 6 and isinstance(h_args[5], str):
            header.originating_system = sanitize_step_string(h_args[5])
        if len(h_args) >= 7 and isinstance(h_args[6], str):
            header.authorization = sanitize_step_string(h_args[6])
    elif h_name == "FILE_SCHEMA":
        if len(h_args) >= 1:
            header.schemas = _as_str_list(h_args[0])


def _parse_data_entity_statement(
    tokens: List[_Token],
    entities: Dict[int, StepEntity],
    defined_ids: EntityIdSet,
    duplicate_ids: List[int],
    parse_warnings: List[str],
) -> None:
    parser = _TokenParser(tokens)
    cur = parser.peek()
    if cur is None or cur.kind == "SEMI":
        return
    if cur.kind != "REF":
        raise StepParseError(
            f"Expected entity instance '#id' or 'ENDSEC' in DATA section, got {cur.kind} ({cur.value!r}).",
            error_code=ERR_SYNTAX,
        )
    eid = parser.consume("REF").value.entity_id
    parser.consume("EQUALS")

    nxt = parser.peek()
    if nxt is None:
        raise StepParseError(f"Unexpected EOF after '#{eid} ='.", error_code=ERR_SYNTAX)

    refs: Set[int] = set()
    if nxt.kind == "LPAREN":
        parser.consume("LPAREN")
        components: List[StepSubEntity] = []
        while parser.peek() is not None and parser.peek().kind != "RPAREN":
            c_type = parser.consume("IDENT").value
            c_args = parser.parse_arg_list()
            sub = StepSubEntity(entity_type=c_type, args=c_args)
            components.append(sub)
            _collect_refs(sub, refs)
        parser.consume("RPAREN")
        parser.consume("SEMI")
        comp_names = "+".join(c.entity_type for c in components)
        entity = StepEntity(
            entity_id=eid,
            entity_type=f"COMPLEX({comp_names})",
            args=(),
            is_complex=True,
            components=tuple(components),
            referenced_ids=tuple(sorted(refs)),
        )
    elif nxt.kind == "IDENT":
        e_type = parser.consume("IDENT").value
        e_args = parser.parse_arg_list()
        parser.consume("SEMI")
        _collect_refs(e_args, refs)
        entity = StepEntity(
            entity_id=eid,
            entity_type=e_type,
            args=e_args,
            is_complex=False,
            components=(),
            referenced_ids=tuple(sorted(refs)),
        )
    else:
        raise StepParseError(
            f"Invalid entity definition for #{eid}: unexpected {nxt.kind}.",
            error_code=ERR_SYNTAX,
        )

    if defined_ids.add(eid):
        duplicate_ids.append(eid)
        if len(parse_warnings) < 200:
            parse_warnings.append(f"Duplicate entity ID #{eid}; later definition overwrote earlier one.")
    entities[eid] = entity


def _parse_step_chunks(
    chunk_iter: Iterable[List[str]],
    source_name: str,
    file_size_bytes: int,
) -> StepDocument:
    """Core zero-copy chunked streaming parser with inlined C-speed geometry fast-skip."""
    has_iso_header = False
    has_end_marker = False
    has_header_section = False
    has_data_section = False
    data_section_count = 0
    data_section_names: List[str] = []

    header = StepHeader()
    entities: Dict[int, StepEntity] = {}
    defined_ids = EntityIdSet()
    duplicate_ids: List[int] = []
    parse_warnings: List[str] = []
    skipped_type_counts: Dict[str, int] = {}
    skipped_entity_count = 0
    point_coords: Dict[int, Tuple[float, float, float]] = {}
    unnamed_cached = 0

    # Local scalar bbox accumulators for hot-loop speed
    pt_count = 0
    min_x = min_y = min_z = 0.0
    max_x = max_y = max_z = 0.0

    # Local bindings for hot loop
    skip_exact = SKIPPED_GEOMETRY_EXACT
    bitset = defined_ids._bits
    bitset_len = len(bitset)
    bitset_max = _BITSET_MAX_ID
    overflow_ids = defined_ids._overflow

    section: Optional[str] = None  # None, "HEADER", "DATA", "IGNORED_ED3", "DONE"
    buf_parts: List[str] = []
    in_string = False
    in_comment = False

    def _record_cartesian_point(line: str, lp_outer: int, eid: int) -> None:
        nonlocal pt_count, min_x, min_y, min_z, max_x, max_y, max_z, unnamed_cached
        lp2 = line.rfind("(")
        if lp2 <= lp_outer:
            return
        rp2 = line.find(")", lp2 + 1)
        if rp2 == -1:
            return
        parts = line[lp2 + 1 : rp2].split(",")
        if len(parts) < 3:
            return
        try:
            x = float(parts[0])
            y = float(parts[1])
            z = float(parts[2])
        except ValueError:
            return
        if pt_count == 0:
            min_x = max_x = x
            min_y = max_y = y
            min_z = max_z = z
            pt_count = 1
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
            pt_count += 1

        if len(point_coords) < _MAX_CACHED_POINTS:
            # Check if point has a non-empty name ('Origin' vs '')
            q1 = line.find("'", lp_outer + 1, lp2)
            q2 = line.find("'", q1 + 1, lp2) if q1 != -1 else -1
            is_named = q1 != -1 and q2 > q1 + 1 and bool(line[q1 + 1 : q2].strip())
            if is_named:
                point_coords[eid] = (round(x, 6), round(y, 6), round(z, 6))
            elif unnamed_cached < _MAX_CACHED_UNNAMED_POINTS:
                point_coords[eid] = (round(x, 6), round(y, 6), round(z, 6))
                unnamed_cached += 1

    def _handle_statement(stmt: str) -> None:
        nonlocal has_iso_header, has_end_marker, has_header_section, has_data_section
        nonlocal data_section_count, section, skipped_entity_count, bitset_len

        if section == "DATA":
            if "/*" not in stmt:
                m_fast = _FAST_ENTITY_HEAD_RE.match(stmt)
                if m_fast is not None:
                    eid = int(m_fast.group(1))
                    etype = m_fast.group(2).upper()
                    if defined_ids.add(eid):
                        duplicate_ids.append(eid)
                        if len(parse_warnings) < 200:
                            parse_warnings.append(
                                f"Duplicate entity ID #{eid}; later definition overwrote earlier one."
                            )
                    bitset_len = len(defined_ids._bits)
                    skipped_type_counts[etype] = skipped_type_counts.get(etype, 0) + 1
                    skipped_entity_count += 1
                    if etype == "CARTESIAN_POINT":
                        _record_cartesian_point(stmt, m_fast.end() - 1, eid)
                    return

            if _try_fast_skip_complex_bspline(
                stmt, defined_ids, duplicate_ids, parse_warnings, skipped_type_counts
            ):
                bitset_len = len(defined_ids._bits)
                skipped_entity_count += 1
                return

        if section == "IGNORED_ED3":
            if stmt.strip().upper().startswith("ENDSEC"):
                section = None
            return

        tokens = _tokenize_step(stmt)
        if not tokens:
            return

        first = tokens[0]

        if not has_iso_header:
            if first.kind == "IDENT" and first.value == "ISO-10303-21":
                has_iso_header = True
                return
            raise StepParseError(
                "File does not begin with mandatory 'ISO-10303-21;' STEP Part 21 header.",
                error_code=ERR_INVALID_HEADER,
            )

        if section is None:
            if first.kind == "SEMI":
                return
            if first.kind == "IDENT":
                kw = first.value
                if kw == "HEADER":
                    has_header_section = True
                    section = "HEADER"
                    return
                if kw == "DATA":
                    has_data_section = True
                    data_section_count += 1
                    section = "DATA"
                    p = _TokenParser(tokens)
                    p.consume("IDENT")
                    if p.peek() and p.peek().kind == "LPAREN":
                        d_args = p.parse_arg_list()
                        if len(d_args) >= 1 and isinstance(d_args[0], str) and d_args[0]:
                            data_section_names.append(d_args[0])
                        if len(d_args) >= 2 and not header.schemas:
                            header.schemas = _as_str_list(d_args[1])
                    p.consume("SEMI")
                    return
                if kw in ("ANCHOR", "REFERENCE", "SIGNATURE"):
                    section = "IGNORED_ED3"
                    return
                if kw == "END-ISO-10303-21":
                    has_end_marker = True
                    section = "DONE"
                    return
            raise StepParseError(
                f"Unexpected top-level token in STEP file: {first.kind} ({first.value!r}).",
                error_code=ERR_SYNTAX,
            )

        if section == "HEADER":
            if first.kind == "IDENT" and first.value == "ENDSEC":
                section = None
                return
            _parse_header_statement(tokens, header)
            return

        if section == "DATA":
            if first.kind == "IDENT" and first.value == "ENDSEC":
                section = None
                return
            _parse_data_entity_statement(tokens, entities, defined_ids, duplicate_ids, parse_warnings)
            bitset_len = len(defined_ids._bits)

    for lines in chunk_iter:
        if section == "DONE":
            break
        for raw_line in lines:
            if section == "DONE":
                break

            # Ultra-fast inlined path for single-line pure geometry entities inside DATA
            if section == "DATA" and not buf_parts and not in_string and not in_comment:
                line = raw_line
                if line and line[0] == "#" and line[-1] == ";" and "/*" not in line and "*/" not in line:
                    eq = line.find("=")
                    if eq > 1:
                        lp = line.find("(", eq + 1)
                        if lp != -1:
                            et = line[eq + 1 : lp]
                            is_skip = et in skip_exact
                            if not is_skip:
                                et_u = et.strip().upper()
                                if (
                                    et_u in skip_exact
                                    or et_u.startswith("B_SPLINE_")
                                    or et_u.startswith("RATIONAL_B_SPLINE_")
                                ):
                                    et = et_u
                                    is_skip = True
                            if is_skip and line.find(";") == len(line) - 1 and (line.count("'") & 1) == 0:
                                eid_str = line[1:eq].strip()
                                if eid_str.isdigit():
                                    eid = int(eid_str)
                                    if eid < bitset_max:
                                        bi = eid >> 3
                                        mask = 1 << (eid & 7)
                                        if bi >= bitset_len:
                                            new_len = max(bi + 4096, bitset_len * 2)
                                            bitset.extend(bytes(new_len - bitset_len))
                                            bitset_len = new_len
                                        if bitset[bi] & mask:
                                            duplicate_ids.append(eid)
                                            if len(parse_warnings) < 200:
                                                parse_warnings.append(
                                                    f"Duplicate entity ID #{eid}; later definition overwrote earlier one."
                                                )
                                        else:
                                            bitset[bi] |= mask
                                            defined_ids._count += 1
                                    else:
                                        if eid in overflow_ids:
                                            duplicate_ids.append(eid)
                                            if len(parse_warnings) < 200:
                                                parse_warnings.append(
                                                    f"Duplicate entity ID #{eid}; later definition overwrote earlier one."
                                                )
                                        else:
                                            overflow_ids.add(eid)
                                            defined_ids._count += 1

                                    skipped_type_counts[et] = skipped_type_counts.get(et, 0) + 1
                                    skipped_entity_count += 1
                                    if et == "CARTESIAN_POINT":
                                        _record_cartesian_point(line, lp, eid)
                                    continue

            # General spec-compliant statement accumulator (comments, strings, multiline, multi-stmt)
            i = 0
            n = len(raw_line)
            chunk_start = 0

            while i < n:
                if in_comment:
                    end = raw_line.find("*/", i)
                    if end == -1:
                        i = n
                        break
                    in_comment = False
                    i = end + 2
                    continue

                if in_string:
                    q = raw_line.find("'", i)
                    if q == -1:
                        i = n
                        break
                    if q + 1 < n and raw_line[q + 1] == "'":
                        i = q + 2
                        continue
                    in_string = False
                    i = q + 1
                    continue

                ch = raw_line[i]
                if ch == "'":
                    in_string = True
                    i += 1
                    continue
                if ch == "/" and i + 1 < n and raw_line[i + 1] == "*":
                    in_comment = True
                    i += 2
                    continue
                if ch == ";":
                    buf_parts.append(raw_line[chunk_start : i + 1])
                    stmt = "".join(buf_parts)
                    buf_parts.clear()
                    _handle_statement(stmt)
                    if section == "DONE":
                        chunk_start = n
                        break
                    chunk_start = i + 1
                    i += 1
                    continue
                i += 1

            if chunk_start < n:
                buf_parts.append(raw_line[chunk_start:])
                buf_parts.append("\n")

    if in_comment:
        raise StepParseError("Unterminated block comment '/*' in STEP file.", error_code=ERR_SYNTAX)
    if in_string:
        raise StepParseError("Unterminated string literal in STEP file.", error_code=ERR_SYNTAX)

    tail = "".join(buf_parts).strip()
    if tail and section != "DONE":
        _handle_statement(tail)

    if not has_iso_header:
        raise StepParseError(
            "File does not begin with mandatory 'ISO-10303-21;' STEP Part 21 header.",
            error_code=ERR_INVALID_HEADER,
        )
    if not has_data_section:
        raise StepParseError("STEP file is missing mandatory 'DATA;' section.", error_code=ERR_MISSING_DATA)
    if not has_end_marker:
        parse_warnings.append("Missing terminating 'END-ISO-10303-21;' marker.")

    header.detected_ap = _detect_ap(header.schemas)

    streaming_bbox: Optional[Dict[str, Any]] = None
    if pt_count > 0:
        min_pt = [round(min_x, 4), round(min_y, 4), round(min_z, 4)]
        max_pt = [round(max_x, 4), round(max_y, 4), round(max_z, 4)]
        span = [round(max_pt[k] - min_pt[k], 4) for k in range(3)]
        streaming_bbox = {
            "point_count": pt_count,
            "min": min_pt,
            "max": max_pt,
            "span": span,
        }

    return StepDocument(
        source_name=source_name,
        file_size_bytes=file_size_bytes,
        has_iso_header=has_iso_header,
        has_end_marker=has_end_marker,
        has_header_section=has_header_section,
        has_data_section=has_data_section,
        header=header,
        entities=entities,
        duplicate_entity_ids=duplicate_ids,
        parse_warnings=parse_warnings,
        data_section_count=data_section_count,
        data_section_names=data_section_names,
        skipped_entity_count=skipped_entity_count,
        skipped_type_counts=skipped_type_counts,
        defined_entity_ids=defined_ids,
        point_coords=point_coords,
        streaming_bbox=streaming_bbox,
    )


def _iter_text_chunks(text: str) -> Iterator[List[str]]:
    """Yield 1 MiB line batches from an in-memory string without copying the full buffer."""
    n = len(text)
    pos = 0
    while pos < n:
        end = pos + _STREAM_CHUNK_CHARS
        if end < n:
            nl = text.find("\n", end)
            end = n if nl == -1 else nl + 1
        else:
            end = n
        yield text[pos:end].splitlines()
        pos = end


def _iter_file_chunks(path: Path) -> Iterator[List[str]]:
    """Yield 1 MiB decoded line batches from disk with UTF-8 -> Latin-1 fallback."""
    first = True
    remainder = b""
    with path.open("rb") as fh:
        while True:
            block = fh.read(_STREAM_CHUNK_CHARS)
            if not block:
                break
            if first:
                first = False
                if block.startswith(b"\xef\xbb\xbf"):
                    block = block[3:]
            data = remainder + block
            last_nl = data.rfind(b"\n")
            if last_nl == -1:
                remainder = data
                continue
            chunk_bytes = data[: last_nl + 1]
            remainder = data[last_nl + 1 :]
            try:
                chunk_text = chunk_bytes.decode("utf-8")
            except UnicodeDecodeError:
                chunk_text = chunk_bytes.decode("latin-1")
            yield chunk_text.splitlines()

    if remainder:
        try:
            tail_text = remainder.decode("utf-8")
        except UnicodeDecodeError:
            tail_text = remainder.decode("latin-1")
        yield tail_text.splitlines()


def parse_step_text(text: str, source_name: str = "<memory>") -> StepDocument:
    """Parse ISO 10303-21 STEP Clear Text content into a StepDocument."""
    _check_text_prefix(text)
    if text.startswith("\ufeff"):
        text = text[1:]
    size = len(text.encode("utf-8")) if len(text) < 1_000_000 else len(text)
    return _parse_step_chunks(
        _iter_text_chunks(text),
        source_name=source_name,
        file_size_bytes=size,
    )


def parse_step_bytes(raw: bytes, source_name: str = "<memory>") -> StepDocument:
    """Parse raw bytes as ISO 10303-21 STEP Clear Text with binary/XML format diagnostics."""
    _check_magic_bytes(raw[:512])
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    return _parse_step_chunks(
        _iter_text_chunks(text),
        source_name=source_name,
        file_size_bytes=len(raw),
    )


def parse_step_file(path: Path, display_name: Optional[str] = None) -> StepDocument:
    """Stream-read and parse a STEP file from disk (read-only)."""
    file_size = path.stat().st_size
    with path.open("rb") as fh:
        prefix = fh.read(512)
    _check_magic_bytes(prefix)

    return _parse_step_chunks(
        _iter_file_chunks(path),
        source_name=display_name or path.name,
        file_size_bytes=file_size,
    )
