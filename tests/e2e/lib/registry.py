# SPDX-License-Identifier: GPL-3.0-only
"""Test registry, discovery, filtering, and coverage auditing for SIS-COMOS E2E."""
from __future__ import annotations

import ast
import importlib.util
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

FEATURES_16: tuple[str, ...] = (
    "F1.0",
    "F1.1",
    "F1.2",
    "F1.3",
    "F2.1",
    "F2.2",
    "F3.1",
    "F3.2",
    "F3.3",
    "F3.4",
    "F4.1",
    "F4.2",
    "F4.3",
    "F5.1",
    "F5.2",
    "F6.1",
)

PILLARS: tuple[str, ...] = ("R1", "R2", "R3", "R4", "R5", "AC")
MODES: tuple[str, ...] = ("host", "qemu", "live")

FORBIDDEN_INTERNAL_MODULES: frozenset[str] = frozenset({
    "foundation",
    "pkg_manager",
    "system_generations",
    "installation",
    "install_plan",
    "server_runtime",
    "elf_closure",
    "dev_workspace",
    "part_contracts",
})

TIER_MIN_PER_FEATURE = 5
TIER3_MIN_CASES = 16
TIER4_MIN_CASES = 8


class CoverageError(AssertionError):
    """Raised when E2E test suite coverage does not meet threshold contracts."""


@dataclass(frozen=True)
class TestCase:
    id: str
    tier: int
    feature: str
    pillar: str
    modes: tuple[str, ...]
    title: str
    fn: Callable[[Any], None]
    related_features: tuple[str, ...] = ()


def validate_test_case(case: TestCase) -> None:
    if not isinstance(case, TestCase):
        raise ValueError(f"Expected TestCase instance, got {type(case).__name__}")
    if not isinstance(case.id, str) or not case.id.strip():
        raise ValueError("TestCase.id must be a non-empty string")
    if case.tier not in (1, 2, 3, 4):
        raise ValueError(f"TestCase {case.id}: invalid tier {case.tier!r} (expected 1..4)")
    expected_prefix = f"T{case.tier}-"
    if not case.id.startswith(expected_prefix):
        raise ValueError(f"TestCase {case.id}: id must start with {expected_prefix!r}")
    if case.feature not in FEATURES_16:
        raise ValueError(f"TestCase {case.id}: unknown feature {case.feature!r}")
    if case.pillar not in PILLARS:
        raise ValueError(f"TestCase {case.id}: unknown pillar {case.pillar!r}")
    if not isinstance(case.modes, tuple) or not case.modes:
        raise ValueError(f"TestCase {case.id}: modes must be a non-empty tuple")
    invalid_modes = [m for m in case.modes if m not in MODES]
    if invalid_modes:
        raise ValueError(f"TestCase {case.id}: invalid modes {invalid_modes!r}")
    if len(set(case.modes)) != len(case.modes):
        raise ValueError(f"TestCase {case.id}: duplicate entries in modes {case.modes!r}")
    if not isinstance(case.title, str) or not case.title.strip():
        raise ValueError(f"TestCase {case.id}: title must be a non-empty string")
    if not callable(case.fn):
        raise ValueError(f"TestCase {case.id}: fn must be callable")
    if not isinstance(case.related_features, tuple):
        raise ValueError(f"TestCase {case.id}: related_features must be a tuple")
    for rel in case.related_features:
        if rel not in FEATURES_16:
            raise ValueError(f"TestCase {case.id}: unknown related_feature {rel!r}")


def validate_unique_ids(cases: Sequence[TestCase]) -> None:
    seen: set[str] = set()
    for case in cases:
        validate_test_case(case)
        if case.id in seen:
            raise ValueError(f"Duplicate TestCase id: {case.id}")
        seen.add(case.id)


def check_no_foundation_imports(e2e_root: Path) -> list[str]:
    """Scan all Python files under e2e_root for forbidden white-box imports."""
    violations: list[str] = []
    if not e2e_root.exists():
        return violations
    for py_file in sorted(e2e_root.rglob("*.py")):
        try:
            source = py_file.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(py_file))
        except (OSError, SyntaxError) as exc:
            violations.append(f"{py_file}: failed to parse ({exc})")
            continue
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    top = alias.name.split(".", 1)[0]
                    if top in FORBIDDEN_INTERNAL_MODULES:
                        violations.append(f"{py_file}:{node.lineno}: forbidden import {alias.name!r}")
            elif isinstance(node, ast.ImportFrom):
                if node.module:
                    top = node.module.split(".", 1)[0]
                    if top in FORBIDDEN_INTERNAL_MODULES:
                        violations.append(f"{py_file}:{node.lineno}: forbidden from-import {node.module!r}")
    return violations


def _extract_cases_from_module(module: Any, path: Path, expected_tier: int) -> list[TestCase]:
    raw: Iterable[TestCase]
    if hasattr(module, "get_tests") and callable(module.get_tests):
        raw = module.get_tests()
    elif hasattr(module, "TESTS"):
        raw = module.TESTS
    else:
        return []
    cases = list(raw)
    for case in cases:
        validate_test_case(case)
        if case.tier != expected_tier:
            raise ValueError(
                f"{path}: TestCase {case.id} has tier={case.tier}, expected {expected_tier}"
            )
    return cases


def discover_tests(e2e_root: Path) -> list[TestCase]:
    """Discover TestCase definitions in e2e_root/tier{1..4}/*.py cleanly."""
    e2e_root = Path(e2e_root)
    import_violations = check_no_foundation_imports(e2e_root)
    if import_violations:
        raise ImportError(
            "Opaque-box violation in tests/e2e: " + "; ".join(import_violations)
        )

    discovered: list[TestCase] = []
    for tier in (1, 2, 3, 4):
        tier_dir = e2e_root / f"tier{tier}"
        if not tier_dir.is_dir():
            continue
        for py_path in sorted(tier_dir.glob("*.py")):
            if py_path.name.startswith("_"):
                continue
            mod_name = f"_comos_e2e_tier{tier}_{py_path.stem}_{abs(hash(str(py_path.resolve())))}"
            spec = importlib.util.spec_from_file_location(mod_name, py_path)
            if spec is None or spec.loader is None:
                raise ImportError(f"Could not load test module {py_path}")
            module = importlib.util.module_from_spec(spec)
            sys.modules[mod_name] = module
            try:
                spec.loader.exec_module(module)
            finally:
                sys.modules.pop(mod_name, None)
            discovered.extend(_extract_cases_from_module(module, py_path, tier))

    validate_unique_ids(discovered)
    discovered.sort(key=lambda c: (c.tier, c.feature, c.id))
    return discovered


def filter_tests(
    cases: Sequence[TestCase],
    *,
    tier: int | str | None = None,
    mode: str | None = None,
    feature: str | None = None,
) -> list[TestCase]:
    tier_int: int | None = None
    if tier is not None and str(tier) != "all":
        try:
            tier_int = int(tier)
        except ValueError as exc:
            raise ValueError(f"Invalid tier filter: {tier!r}") from exc
        if tier_int not in (1, 2, 3, 4):
            raise ValueError(f"Invalid tier filter: {tier!r}")

    if mode is not None and mode not in MODES:
        raise ValueError(f"Invalid mode filter: {mode!r}")
    if feature is not None and feature not in FEATURES_16:
        raise ValueError(f"Unknown feature filter: {feature!r}")

    out: list[TestCase] = []
    for case in cases:
        if tier_int is not None and case.tier != tier_int:
            continue
        if mode is not None and mode not in case.modes:
            continue
        if feature is not None and case.feature != feature and feature not in case.related_features:
            continue
        out.append(case)
    return out


def audit_coverage(cases: Sequence[TestCase], *, raise_on_deficit: bool = False) -> dict[str, Any]:
    validate_unique_ids(cases)
    tier1_counts: dict[str, int] = {f: 0 for f in FEATURES_16}
    tier2_counts: dict[str, int] = {f: 0 for f in FEATURES_16}
    tier3_cases: list[TestCase] = []
    tier3_covered: set[str] = set()
    tier4_cases: list[TestCase] = []

    for case in cases:
        if case.tier == 1:
            tier1_counts[case.feature] += 1
        elif case.tier == 2:
            tier2_counts[case.feature] += 1
        elif case.tier == 3:
            tier3_cases.append(case)
            tier3_covered.add(case.feature)
            tier3_covered.update(case.related_features)
        elif case.tier == 4:
            tier4_cases.append(case)

    deficits: list[str] = []
    for feat in FEATURES_16:
        if tier1_counts[feat] < TIER_MIN_PER_FEATURE:
            deficits.append(
                f"Tier 1 {feat}: {tier1_counts[feat]}/{TIER_MIN_PER_FEATURE} tests"
            )
    for feat in FEATURES_16:
        if tier2_counts[feat] < TIER_MIN_PER_FEATURE:
            deficits.append(
                f"Tier 2 {feat}: {tier2_counts[feat]}/{TIER_MIN_PER_FEATURE} tests"
            )

    if len(tier3_cases) < TIER3_MIN_CASES:
        deficits.append(f"Tier 3 total: {len(tier3_cases)}/{TIER3_MIN_CASES} tests")
    tier3_missing = [f for f in FEATURES_16 if f not in tier3_covered]
    if tier3_missing:
        deficits.append(f"Tier 3 missing features: {', '.join(tier3_missing)}")

    if len(tier4_cases) < TIER4_MIN_CASES:
        deficits.append(f"Tier 4 total: {len(tier4_cases)}/{TIER4_MIN_CASES} scenarios")

    report = {
        "ok": len(deficits) == 0,
        "tier1_counts": tier1_counts,
        "tier2_counts": tier2_counts,
        "tier3_count": len(tier3_cases),
        "tier3_covered_features": sorted(tier3_covered, key=FEATURES_16.index),
        "tier3_missing_features": tier3_missing,
        "tier4_count": len(tier4_cases),
        "deficits": deficits,
    }
    if raise_on_deficit and deficits:
        raise CoverageError("Coverage deficits detected: " + "; ".join(deficits))
    return report
