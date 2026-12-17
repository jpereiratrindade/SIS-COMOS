#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""Opaque-box E2E test runner for SIS-COMOS (Tiers 1-4 + selftest)."""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

E2E_ROOT = Path(__file__).resolve().parent
REPO_ROOT = E2E_ROOT.parents[1]
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from lib.harness import (  # noqa: E402
    HostRunner,
    LiveSshRunner,
    RunContext,
    SdaInvariantError,
    verify_sda_invariant,
)
from lib.registry import (  # noqa: E402
    FEATURES_16,
    MODES,
    TestCase,
    audit_coverage,
    discover_tests,
    filter_tests,
)


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _atomic_write_json(path: Path, payload: Any) -> None:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    raw = (json.dumps(payload, indent=2, ensure_ascii=True) + "\n").encode("utf-8")
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(6)}.tmp"
    try:
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        try:
            os.write(fd, raw)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)


def _build_report(
    *,
    mode: str,
    tier_filter: str,
    feature_filter: str | None,
    target: str,
    repo_url: str,
    summary: dict[str, int],
    sda_invariant: dict[str, Any],
    results: list[dict[str, Any]],
) -> dict[str, Any]:
    return {
        "schema": "comos.e2e.report.v1",
        "timestamp_utc": _utc_now_iso(),
        "mode": mode,
        "tier_filter": tier_filter,
        "feature_filter": feature_filter,
        "target": target,
        "repo_url": repo_url,
        "summary": summary,
        "sda_invariant": sda_invariant,
        "results": results,
    }


def _run_selftest(e2e_root: Path, json_path: Path | None) -> int:
    selftest_dir = e2e_root / "selftest"
    loader = unittest.defaultTestLoader
    suite = loader.discover(start_dir=str(selftest_dir), pattern="test_*.py", top_level_dir=str(e2e_root))
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    res = runner.run(suite)
    total = res.testsRun
    failed = len(res.failures)
    errors = len(res.errors)
    skipped = len(res.skipped)
    passed = max(0, total - failed - errors - skipped)
    if json_path is not None:
        report = _build_report(
            mode="host",
            tier_filter="selftest",
            feature_filter=None,
            target="",
            repo_url="",
            summary={
                "total": total,
                "passed": passed,
                "failed": failed,
                "skipped": skipped,
                "errors": errors,
            },
            sda_invariant={"checked": False, "passed": None, "violations": []},
            results=[],
        )
        _atomic_write_json(json_path, report)
    return 0 if res.wasSuccessful() else 1


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="run_e2e.py",
        description="SIS-COMOS opaque-box 4-tier E2E test runner",
    )
    parser.add_argument(
        "--tier",
        choices=("1", "2", "3", "4", "all"),
        default="all",
        help="Select test tier to run (default: all)",
    )
    parser.add_argument(
        "--mode",
        choices=MODES,
        default=None,
        help="Execution mode (host, qemu, live; defaults to host for execution)",
    )
    parser.add_argument(
        "--feature",
        choices=FEATURES_16,
        default=None,
        help="Filter tests by feature ID (F1.0..F6.1)",
    )
    parser.add_argument(
        "--target",
        default="10.163.80.169",
        help="Live SSH target host/IP (default: 10.163.80.169)",
    )
    parser.add_argument(
        "--repo-url",
        default="http://10.163.80.169:8080",
        help="Official COMOS-PKG HTTP repository URL",
    )
    parser.add_argument(
        "--qemu-disk",
        "--qemu-image",
        dest="qemu_disk",
        type=Path,
        default=None,
        help="Path to base QEMU disk image (never modified; wrapped in qcow2 overlay)",
    )
    parser.add_argument(
        "--qemu-vars",
        type=Path,
        default=None,
        help="Path to OVMF_VARS.fd template",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List matching TestCase metadata without executing tests",
    )
    parser.add_argument(
        "--json",
        dest="json_path",
        type=Path,
        default=None,
        help="Write comos.e2e.report.v1 JSON report to path",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="Run E2E infrastructure self-tests",
    )
    parser.add_argument(
        "--audit-coverage",
        action="store_true",
        help="Audit discovered tests against 4-tier 16-feature coverage thresholds",
    )
    parser.add_argument(
        "--tests-root",
        type=Path,
        default=E2E_ROOT,
        help=argparse.SUPPRESS,
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    e2e_root = Path(args.tests_root).resolve()

    if args.selftest:
        return _run_selftest(e2e_root, args.json_path)

    try:
        all_cases = discover_tests(e2e_root)
    except (ImportError, ValueError) as exc:
        print(f"E2E discovery error: {exc}", file=sys.stderr)
        return 2

    if args.audit_coverage:
        cov = audit_coverage(all_cases)
        print(json.dumps(cov, indent=2, ensure_ascii=True))
        if args.json_path is not None:
            _atomic_write_json(args.json_path, cov)
        return 0 if cov["ok"] else 2

    if args.list:
        selected = filter_tests(
            all_cases,
            tier=args.tier,
            mode=args.mode,
            feature=args.feature,
        )
        eff_mode = args.mode or "host"
        results = [
            {
                "id": c.id,
                "tier": c.tier,
                "feature": c.feature,
                "pillar": c.pillar,
                "modes": list(c.modes),
                "title": c.title,
                "status": "LISTED",
                "duration_ms": 0,
                "detail": "",
            }
            for c in selected
        ]
        report = _build_report(
            mode=eff_mode,
            tier_filter=args.tier,
            feature_filter=args.feature,
            target=args.target,
            repo_url=args.repo_url,
            summary={
                "total": len(selected),
                "passed": 0,
                "failed": 0,
                "skipped": 0,
                "errors": 0,
            },
            sda_invariant={"checked": False, "passed": None, "violations": []},
            results=results,
        )
        for c in selected:
            print(f"{c.id}\tT{c.tier}\t{c.feature}\t{c.pillar}\t{','.join(c.modes)}\t{c.title}")
        print(f"Listed {len(selected)} test(s).")
        if args.json_path is not None:
            _atomic_write_json(args.json_path, report)
        return 0

    eff_mode = args.mode or "host"
    selected = filter_tests(
        all_cases,
        tier=args.tier,
        mode=eff_mode,
        feature=args.feature,
    )
    if not selected:
        if args.json_path is not None:
            report = _build_report(
                mode=eff_mode,
                tier_filter=args.tier,
                feature_filter=args.feature,
                target=args.target,
                repo_url=args.repo_url,
                summary={
                    "total": 0,
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "errors": 0,
                },
                sda_invariant={"checked": False, "passed": None, "violations": []},
                results=[],
            )
            _atomic_write_json(args.json_path, report)
        print(
            f"No matching tests for tier={args.tier}, mode={eff_mode}, feature={args.feature}",
            file=sys.stderr,
        )
        return 2

    host_runner = HostRunner()
    live_ssh: LiveSshRunner | None = None
    sda_status: dict[str, Any] = {"checked": False, "passed": None, "violations": []}
    results: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    skipped = 0
    errors = 0

    if eff_mode == "live":
        live_ssh = LiveSshRunner(target=args.target, live_authorized=True)
        try:
            verify_sda_invariant(live_ssh)
            sda_status = {"checked": True, "passed": True, "violations": []}
        except SdaInvariantError as exc:
            sda_status = {"checked": True, "passed": False, "violations": [f"pre-run: {exc}"]}
            report = _build_report(
                mode=eff_mode,
                tier_filter=args.tier,
                feature_filter=args.feature,
                target=args.target,
                repo_url=args.repo_url,
                summary={
                    "total": len(selected),
                    "passed": 0,
                    "failed": 0,
                    "skipped": 0,
                    "errors": 1,
                },
                sda_invariant=sda_status,
                results=[],
            )
            if args.json_path is not None:
                _atomic_write_json(args.json_path, report)
            print(f"FAIL /dev/sda pre-run invariant: {exc}", file=sys.stderr)
            return 1

    with tempfile.TemporaryDirectory(prefix="comos-e2e-run-") as tmp_dir:
        ctx = RunContext(
            mode=eff_mode,
            target=args.target,
            repo_url=args.repo_url,
            qemu_disk=args.qemu_disk,
            qemu_vars=args.qemu_vars,
            host_runner=host_runner,
            live_ssh=live_ssh,
            work_dir=Path(tmp_dir),
            repo_root=REPO_ROOT,
        )
        for case in selected:
            status, detail, duration_ms = _execute_case(case, ctx)
            if status == "PASS":
                passed += 1
            elif status == "SKIP":
                skipped += 1
            elif status == "FAIL":
                failed += 1
            else:
                errors += 1
            print(f"[{status}] {case.id} ({duration_ms} ms): {case.title}")
            if detail and status in ("FAIL", "ERROR"):
                print(f"  detail: {detail}", file=sys.stderr)
            results.append({
                "id": case.id,
                "tier": case.tier,
                "feature": case.feature,
                "pillar": case.pillar,
                "modes": list(case.modes),
                "title": case.title,
                "status": status,
                "duration_ms": duration_ms,
                "detail": detail,
            })

    if eff_mode == "live" and live_ssh is not None:
        try:
            verify_sda_invariant(live_ssh)
            sda_status = {"checked": True, "passed": True, "violations": []}
        except SdaInvariantError as exc:
            sda_status = {"checked": True, "passed": False, "violations": [f"post-run: {exc}"]}
            print(f"FAIL /dev/sda post-run invariant: {exc}", file=sys.stderr)

    report = _build_report(
        mode=eff_mode,
        tier_filter=args.tier,
        feature_filter=args.feature,
        target=args.target,
        repo_url=args.repo_url,
        summary={
            "total": len(selected),
            "passed": passed,
            "failed": failed,
            "skipped": skipped,
            "errors": errors,
        },
        sda_invariant=sda_status,
        results=results,
    )
    if args.json_path is not None:
        _atomic_write_json(args.json_path, report)

    print(
        f"Summary: total={len(selected)} passed={passed} failed={failed} "
        f"skipped={skipped} errors={errors}"
    )
    if failed > 0 or errors > 0:
        return 1
    if sda_status["checked"] and not sda_status["passed"]:
        return 1
    return 0


def _execute_case(case: TestCase, ctx: RunContext) -> tuple[str, str, int]:
    started = time.monotonic()
    try:
        case.fn(ctx)
        status = "PASS"
        detail = ""
    except unittest.SkipTest as exc:
        status = "SKIP"
        detail = str(exc)
    except AssertionError as exc:
        status = "FAIL"
        detail = str(exc) or exc.__class__.__name__
    except Exception as exc:
        status = "ERROR"
        detail = f"{exc.__class__.__name__}: {exc}"
    duration_ms = int((time.monotonic() - started) * 1000)
    return status, detail, duration_ms


if __name__ == "__main__":
    raise SystemExit(main())
