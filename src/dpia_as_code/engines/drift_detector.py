"""Policy-Architecture Drift Detection engine (`dpia drift`).

Detects undeclared sensitive data fields across:
1. OpenAPI / Swagger / JSON Schema `properties`
2. Python AST structured model fields (Pydantic / dataclass / TypedDict / ORM Columns)
3. Git changed file paths touching sensitive API/model directories without updating `dataflow.yaml`
"""

from __future__ import annotations

import ast
import fnmatch
import json
import re
from pathlib import Path, PurePosixPath
from typing import Any

import yaml

from dpia_as_code.models import (
    DataCategory,
    DataFlowModel,
    DriftFinding,
    DriftReport,
)
from dpia_as_code.rules_loader import DriftSignaturesPack, RulePackBundle, load_rule_bundle

_CAMEL_RE_1 = re.compile(r"(.)([A-Z][a-z]+)")
_CAMEL_RE_2 = re.compile(r"([a-z0-9])([A-Z])")


def _normalize_identifier(name: str) -> str:
    s1 = _CAMEL_RE_1.sub(r"\1_\2", name.strip())
    s2 = _CAMEL_RE_2.sub(r"\1_\2", s1)
    return re.sub(r"[^a-z0-9_]+", "_", s2.lower()).strip("_")


def _match_field_category(
    field_name: str,
    signatures: dict[DataCategory, list[str]],
) -> DataCategory | None:
    """Match a field name on token boundaries to prevent substring false positives."""
    norm = _normalize_identifier(field_name)
    if not norm:
        return None
    for category, tokens in signatures.items():
        for raw_tok in tokens:
            tok = _normalize_identifier(raw_tok)
            if not tok:
                continue
            if (
                norm == tok
                or norm.startswith(f"{tok}_")
                or norm.endswith(f"_{tok}")
                or f"_{tok}_" in norm
            ):
                return category
    return None


def _matches_any_glob(rel_posix: str, globs: list[str]) -> bool:
    for pattern in globs:
        candidates = [pattern]
        if pattern.startswith("**/"):
            candidates.append(pattern[3:])
        for pat in candidates:
            if fnmatch.fnmatch(rel_posix, pat) or PurePosixPath(rel_posix).match(pat):
                return True
    return False


def _extract_python_model_fields(path: Path) -> list[tuple[int, str, str]]:
    """Parse Python file via AST and extract `(lineno, class_name, field_name)` tuples."""
    try:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
    except (OSError, SyntaxError, UnicodeDecodeError):
        return []

    fields: list[tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.ClassDef):
            continue
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields.append((stmt.lineno, node.name, stmt.target.id))
            elif isinstance(stmt, ast.Assign) and isinstance(stmt.value, ast.Call):
                call_name = ""
                if isinstance(stmt.value.func, ast.Name):
                    call_name = stmt.value.func.id
                elif isinstance(stmt.value.func, ast.Attribute):
                    call_name = stmt.value.func.attr
                if call_name.endswith(("Column", "Field")) or call_name == "field":
                    for tgt in stmt.targets:
                        if isinstance(tgt, ast.Name):
                            fields.append((stmt.lineno, node.name, tgt.id))
    return fields


def _walk_schema_properties(
    obj: Any,
    prefix: str = "",
) -> list[tuple[str, str]]:
    """Recursively yield `(schema_path, property_name)` from OpenAPI / JSON Schema mappings."""
    results: list[tuple[str, str]] = []
    if isinstance(obj, dict):
        props = obj.get("properties")
        if isinstance(props, dict):
            for prop_name, prop_val in props.items():
                if isinstance(prop_name, str):
                    loc = prefix or "<root>"
                    results.append((loc, prop_name))
                if isinstance(prop_val, dict):
                    child_prefix = f"{prefix}.{prop_name}" if prefix else str(prop_name)
                    results.extend(_walk_schema_properties(prop_val, child_prefix))
        for key, val in obj.items():
            if key == "properties":
                continue
            if isinstance(val, (dict, list)):
                next_prefix = f"{prefix}.{key}" if prefix else str(key)
                results.extend(_walk_schema_properties(val, next_prefix))
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            if isinstance(item, (dict, list)):
                results.extend(_walk_schema_properties(item, f"{prefix}[{idx}]"))
    return results


def _extract_schema_fields(path: Path) -> list[tuple[str, str]]:
    """Extract `(schema_path, property_name)` from OpenAPI/Swagger/JSON Schema files."""
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw) if path.suffix.lower() == ".json" else yaml.safe_load(raw)
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, yaml.YAMLError):
        return []

    if not isinstance(data, dict):
        return []
    # Skip DPIA-as-Code dataflow specifications and rule packs
    if "data_assets" in data and "flows" in data:
        return []
    looks_like_schema = any(
        k in data for k in ("openapi", "swagger", "components", "$schema", "properties", "definitions")
    )
    if not looks_like_schema:
        return []
    return _walk_schema_properties(data)


def _collect_scan_files(
    scan_paths: list[Path],
    exclude_globs: list[str],
    skip_resolved: set[Path],
) -> list[Path]:
    collected: list[Path] = []
    seen: set[Path] = set()
    allowed_suffixes = {".py", ".yaml", ".yml", ".json"}

    for target in scan_paths:
        if target.is_file():
            candidates = [target]
            anchor = target.parent
        elif target.is_dir():
            candidates = sorted(p for p in target.rglob("*") if p.is_file())
            anchor = target
        else:
            continue

        for item in candidates:
            resolved = item.resolve()
            if resolved in seen or resolved in skip_resolved:
                continue
            if item.suffix.lower() not in allowed_suffixes:
                continue
            try:
                rel = item.resolve().relative_to(anchor.resolve()).as_posix()
            except ValueError:
                rel = item.as_posix()
            if _matches_any_glob(rel, exclude_globs):
                continue
            seen.add(resolved)
            collected.append(item)
    return collected


def _check_path_drift(
    changed_files: list[str],
    sig_pack: DriftSignaturesPack,
) -> list[str]:
    if not changed_files:
        return []
    normalized = [p.replace("\\", "/").lstrip("./") for p in changed_files if p.strip()]
    touched_sensitive_code = [
        p
        for p in normalized
        if not _matches_any_glob(p, sig_pack.default_exclude_globs)
        and _matches_any_glob(p, sig_pack.sensitive_code_path_globs)
    ]
    if not touched_sensitive_code:
        return []
    touched_dataflow_yaml = any(
        ("dataflow" in Path(p).name.lower() or p.startswith("examples/"))
        and p.endswith((".yaml", ".yml"))
        for p in normalized
    )
    if touched_dataflow_yaml:
        return []
    preview = ", ".join(touched_sensitive_code[:5])
    suffix = f" 等 {len(touched_sensitive_code)} 个文件" if len(touched_sensitive_code) > 5 else ""
    return [
        f"本次变更修改了敏感业务/接口路径（{preview}{suffix}），但未同步更新 dataflow.yaml 架构声明，请核查是否存在架构漂移。"
    ]


def detect_drift(
    model: DataFlowModel,
    scan_paths: list[Path] | None = None,
    changed_files: list[str] | None = None,
    rule_bundle: RulePackBundle | None = None,
    skip_paths: set[Path] | None = None,
) -> DriftReport:
    """Detect undeclared sensitive data categories and path drift against `DataFlowModel`."""
    bundle = rule_bundle or load_rule_bundle()
    sig_pack = bundle.drift_signatures
    if sig_pack is None:
        raise ValueError("Rule bundle is missing `drift_signatures.yaml`.")

    declared = sorted(
        {cat for asset in model.data_assets for cat in asset.categories},
        key=lambda c: c.value,
    )
    declared_set = set(declared)

    files = _collect_scan_files(
        scan_paths=scan_paths or [],
        exclude_globs=sig_pack.default_exclude_globs,
        skip_resolved={p.resolve() for p in (skip_paths or set())},
    )

    findings: list[DriftFinding] = []
    seen_findings: set[tuple[str, int | None, str, DataCategory]] = set()
    undeclared_set: set[DataCategory] = set()

    for file_path in files:
        display_path = file_path.as_posix()
        if file_path.suffix.lower() == ".py":
            for lineno, cls_name, field_name in _extract_python_model_fields(file_path):
                inferred = _match_field_category(field_name, sig_pack.sensitive_field_signatures)
                if inferred and inferred not in declared_set:
                    key = (display_path, lineno, field_name, inferred)
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    undeclared_set.add(inferred)
                    findings.append(
                        DriftFinding(
                            drift_type="undeclared_data_category",
                            severity="high",
                            file_path=display_path,
                            line_number=lineno,
                            symbol_or_schema=f"class {cls_name}",
                            matched_field=field_name,
                            inferred_category=inferred,
                            message=(
                                f"Python 模型 `{cls_name}.{field_name}` 疑似涉及敏感数据 `{inferred.value}`，"
                                "但当前 dataflow.yaml 的 data_assets 未声明该类别。"
                            ),
                        )
                    )
        else:
            for schema_path, prop_name in _extract_schema_fields(file_path):
                inferred = _match_field_category(prop_name, sig_pack.sensitive_field_signatures)
                if inferred and inferred not in declared_set:
                    key = (display_path, None, f"{schema_path}.{prop_name}", inferred)
                    if key in seen_findings:
                        continue
                    seen_findings.add(key)
                    undeclared_set.add(inferred)
                    findings.append(
                        DriftFinding(
                            drift_type="undeclared_data_category",
                            severity="high",
                            file_path=display_path,
                            line_number=None,
                            symbol_or_schema=schema_path,
                            matched_field=prop_name,
                            inferred_category=inferred,
                            message=(
                                f"OpenAPI/Schema `{schema_path}.{prop_name}` 疑似涉及敏感数据 `{inferred.value}`，"
                                "但当前 dataflow.yaml 的 data_assets 未声明该类别。"
                            ),
                        )
                    )

    path_warnings = _check_path_drift(changed_files or [], sig_pack)
    for warn_msg in path_warnings:
        findings.append(
            DriftFinding(
                drift_type="path_drift",
                severity="warn",
                file_path=", ".join((changed_files or [])[:3]),
                symbol_or_schema="changed_files",
                message=warn_msg,
            )
        )

    undeclared = sorted(undeclared_set, key=lambda c: c.value)
    return DriftReport(
        system_id=model.metadata.system_id,
        system_name=model.metadata.name,
        declared_categories=declared,
        undeclared_categories=undeclared,
        findings=findings,
        path_drift_warnings=path_warnings,
        scanned_files_count=len(files),
        has_drift=bool(undeclared),
        has_any_alert=bool(undeclared or path_warnings),
    )
