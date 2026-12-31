"""Zero-dependency pure-stdlib PEP 517 / PEP 660 build backend for step-audit-mcp.

Reads standard PEP 621 metadata from pyproject.toml and builds compliant py3-none-any
wheels and sdist tarballs using only the Python 3.9+ standard library.
"""

from __future__ import annotations

import base64
import hashlib
import io
import os
import re
import tarfile
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parent
SRC_DIR = ROOT / "src"
PKG_NAME = "step_audit_mcp"


def _load_pyproject() -> Dict[str, Any]:
    raw = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    try:
        import tomllib  # type: ignore[import-not-found]

        return tomllib.loads(raw)
    except ImportError:
        return _minimal_parse_pyproject(raw)


def _minimal_parse_pyproject(text: str) -> Dict[str, Any]:
    """Minimal TOML subset parser for Python 3.9/3.10 covering [project] and [project.scripts]."""
    data: Dict[str, Any] = {}
    section_path: List[str] = []
    lines = text.splitlines()
    i = 0

    def target_dict() -> Dict[str, Any]:
        cur = data
        for part in section_path:
            cur = cur.setdefault(part, {})
        return cur

    while i < len(lines):
        line = lines[i].strip()
        i += 1
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            header = line[1:-1].strip()
            section_path = [p.strip() for p in header.split(".")]
            target_dict()
            continue
        if "=" not in line:
            continue
        key, val = line.split("=", 1)
        key = key.strip().strip('"')
        val = val.strip()

        # Multi-line list [...]
        if val.startswith("[") and not val.endswith("]"):
            buf = [val]
            while i < len(lines):
                nxt = lines[i].strip()
                i += 1
                buf.append(nxt)
                if nxt.endswith("]"):
                    break
            val = " ".join(buf)

        if val.startswith('"') and val.endswith('"'):
            parsed: Any = val[1:-1]
        elif val.startswith("[") and val.endswith("]"):
            parsed = re.findall(r'"([^"]*)"', val)
        elif val.startswith("{") and val.endswith("}"):
            parsed = {}
            for m in re.finditer(r'([A-Za-z0-9_-]+)\s*=\s*"([^"]*)"', val):
                parsed[m.group(1)] = m.group(2)
        else:
            parsed = val
        target_dict()[key] = parsed
    return data


def _dist_name(name: str) -> str:
    return re.sub(r"[-_.]+", "_", name)


def _build_metadata_bytes(meta: Dict[str, Any]) -> bytes:
    proj = meta["project"]
    lines = [
        "Metadata-Version: 2.1",
        f"Name: {proj['name']}",
        f"Version: {proj['version']}",
        f"Summary: {proj.get('description', '')}",
    ]
    lic = proj.get("license")
    if isinstance(lic, dict) and lic.get("text"):
        lines.append(f"License: {lic['text']}")
    elif isinstance(lic, str):
        lines.append(f"License: {lic}")
    if proj.get("requires-python"):
        lines.append(f"Requires-Python: {proj['requires-python']}")
    keywords = proj.get("keywords") or []
    if keywords:
        lines.append(f"Keywords: {','.join(keywords)}")
    for clf in proj.get("classifiers") or []:
        lines.append(f"Classifier: {clf}")
    for dep in proj.get("dependencies") or []:
        lines.append(f"Requires-Dist: {dep}")
    readme_rel = proj.get("readme")
    readme_body = ""
    if isinstance(readme_rel, str):
        readme_path = ROOT / readme_rel
        if readme_path.is_file():
            lines.append("Description-Content-Type: text/markdown")
            readme_body = readme_path.read_text(encoding="utf-8")
    header_block = "\n".join(lines) + "\n\n"
    return (header_block + readme_body).encode("utf-8")


def _build_wheel_file_bytes() -> bytes:
    return (
        "Wheel-Version: 1.0\n"
        "Generator: step-audit-mcp-stdlib-backend\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode("utf-8")


def _build_entry_points_bytes(meta: Dict[str, Any]) -> bytes:
    scripts = meta.get("project", {}).get("scripts") or {}
    if not scripts:
        return b""
    lines = ["[console_scripts]"]
    for name, target in sorted(scripts.items()):
        lines.append(f"{name} = {target}")
    return ("\n".join(lines) + "\n").encode("utf-8")


def _record_entry(path: str, content: bytes) -> str:
    digest = hashlib.sha256(content).digest()
    b64 = base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")
    return f"{path},sha256={b64},{len(content)}"


def get_requires_for_build_wheel(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return []


def get_requires_for_build_sdist(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return []


def get_requires_for_build_editable(config_settings: Optional[Dict[str, Any]] = None) -> List[str]:
    return []


def prepare_metadata_for_build_wheel(
    metadata_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
) -> str:
    meta = _load_pyproject()
    proj = meta["project"]
    dist_info = f"{_dist_name(proj['name'])}-{proj['version']}.dist-info"
    out_dir = Path(metadata_directory) / dist_info
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "METADATA").write_bytes(_build_metadata_bytes(meta))
    (out_dir / "WHEEL").write_bytes(_build_wheel_file_bytes())
    ep = _build_entry_points_bytes(meta)
    if ep:
        (out_dir / "entry_points.txt").write_bytes(ep)
    lic_path = ROOT / "LICENSE"
    if lic_path.is_file():
        (out_dir / "LICENSE").write_bytes(lic_path.read_bytes())
    return dist_info


def _write_wheel(
    wheel_directory: str,
    files: List[Tuple[str, bytes]],
    meta: Dict[str, Any],
) -> str:
    proj = meta["project"]
    dist = _dist_name(proj["name"])
    ver = proj["version"]
    whl_name = f"{dist}-{ver}-py3-none-any.whl"
    dist_info = f"{dist}-{ver}.dist-info"
    whl_path = Path(wheel_directory) / whl_name

    records: List[str] = []
    with zipfile.ZipFile(whl_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, content in files:
            zf.writestr(arcname, content)
            records.append(_record_entry(arcname, content))

        meta_files: List[Tuple[str, bytes]] = [
            (f"{dist_info}/METADATA", _build_metadata_bytes(meta)),
            (f"{dist_info}/WHEEL", _build_wheel_file_bytes()),
        ]
        ep = _build_entry_points_bytes(meta)
        if ep:
            meta_files.append((f"{dist_info}/entry_points.txt", ep))
        lic_path = ROOT / "LICENSE"
        if lic_path.is_file():
            meta_files.append((f"{dist_info}/LICENSE", lic_path.read_bytes()))

        for arcname, content in meta_files:
            zf.writestr(arcname, content)
            records.append(_record_entry(arcname, content))

        record_arc = f"{dist_info}/RECORD"
        records.append(f"{record_arc},,")
        zf.writestr(record_arc, ("\n".join(records) + "\n").encode("utf-8"))

    return whl_name


def build_wheel(
    wheel_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    meta = _load_pyproject()
    pkg_dir = SRC_DIR / PKG_NAME
    files: List[Tuple[str, bytes]] = []
    for path in sorted(pkg_dir.rglob("*.py")):
        rel = path.relative_to(SRC_DIR).as_posix()
        files.append((rel, path.read_bytes()))
    return _write_wheel(wheel_directory, files, meta)


def build_editable(
    wheel_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
    metadata_directory: Optional[str] = None,
) -> str:
    meta = _load_pyproject()
    pth_name = f"{_dist_name(meta['project']['name'])}.pth"
    files = [(pth_name, (str(SRC_DIR) + "\n").encode("utf-8"))]
    return _write_wheel(wheel_directory, files, meta)


def build_sdist(
    sdist_directory: str,
    config_settings: Optional[Dict[str, Any]] = None,
) -> str:
    meta = _load_pyproject()
    proj = meta["project"]
    dist = _dist_name(proj["name"])
    ver = proj["version"]
    base = f"{dist}-{ver}"
    sdist_name = f"{base}.tar.gz"
    sdist_path = Path(sdist_directory) / sdist_name

    include_files: List[Path] = []
    for name in ("pyproject.toml", "_build_backend.py", "README.md", "SECURITY.md", "LICENSE", "server.py", "server.json"):
        p = ROOT / name
        if p.is_file():
            include_files.append(p)
    for folder in ("src", "tests", "fixtures"):
        d = ROOT / folder
        if d.is_dir():
            for p in sorted(d.rglob("*")):
                if p.is_file() and "__pycache__" not in p.parts and p.suffix != ".pyc":
                    include_files.append(p)

    with tarfile.open(sdist_path, "w:gz") as tf:
        pkg_info = _build_metadata_bytes(meta)
        info = tarfile.TarInfo(name=f"{base}/PKG-INFO")
        info.size = len(pkg_info)
        tf.addfile(info, io.BytesIO(pkg_info))

        for p in include_files:
            rel = p.relative_to(ROOT).as_posix()
            tf.add(os.fspath(p), arcname=f"{base}/{rel}")

    return sdist_name
