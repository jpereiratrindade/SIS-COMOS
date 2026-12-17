# SPDX-License-Identifier: GPL-3.0-only
"""Isolated self-tests for E2E-M1 runner, registry, harnesses, fixtures, and /dev/sda verifier."""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
from pathlib import Path

E2E_ROOT = Path(__file__).resolve().parents[1]
if str(E2E_ROOT) not in sys.path:
    sys.path.insert(0, str(E2E_ROOT))

from lib.fixtures import (  # noqa: E402
    build_future_glibc_elf,
    build_invalid_machine_elf,
    build_missing_needed_elf,
    build_valid_elf,
    build_wrong_interp_elf,
    create_pkg_source_dir,
    generate_ed25519_keypair,
)
from lib.harness import (  # noqa: E402
    _SDA_SNAPSHOT_SCRIPT,
    DEFAULT_OVMF_CODE,
    HostRunner,
    LiveSshRunner,
    QemuConfig,
    QemuOvmfRunner,
    QmpClient,
    QmpError,
    verify_sda_snapshot,
)
from lib.registry import (  # noqa: E402
    FEATURES_16,
    TestCase,
    audit_coverage,
    check_no_foundation_imports,
    discover_tests,
    filter_tests,
    validate_test_case,
    validate_unique_ids,
)

ED25519_DER_PREFIX = bytes.fromhex("302a300506032b6570032100")


def _noop(_ctx: object) -> None:
    return None


def _make_complete_matrix() -> list[TestCase]:
    cases: list[TestCase] = []
    for feat in FEATURES_16:
        pillar = "AC" if feat == "F6.1" else f"R{feat[1]}"
        for idx in range(1, 6):
            cases.append(
                TestCase(
                    id=f"T1-{feat}-0{idx}",
                    tier=1,
                    feature=feat,
                    pillar=pillar,
                    modes=("host", "qemu"),
                    title=f"Tier 1 {feat} #{idx}",
                    fn=_noop,
                )
            )
            cases.append(
                TestCase(
                    id=f"T2-{feat}-0{idx}",
                    tier=2,
                    feature=feat,
                    pillar=pillar,
                    modes=("host", "qemu"),
                    title=f"Tier 2 {feat} #{idx}",
                    fn=_noop,
                )
            )
    for idx, feat in enumerate(FEATURES_16, start=1):
        pillar = "AC" if feat == "F6.1" else f"R{feat[1]}"
        cases.append(
            TestCase(
                id=f"T3-PW-{idx:02d}",
                tier=3,
                feature=feat,
                pillar=pillar,
                modes=("host", "qemu"),
                title=f"Pairwise {feat}",
                fn=_noop,
                related_features=(FEATURES_16[(idx) % len(FEATURES_16)],),
            )
        )
    for idx in range(1, 9):
        cases.append(
            TestCase(
                id=f"T4-S{idx:02d}",
                tier=4,
                feature="F6.1" if idx == 8 else FEATURES_16[idx - 1],
                pillar="AC" if idx == 8 else f"R{FEATURES_16[idx - 1][1]}",
                modes=("qemu", "live") if idx == 8 else ("qemu",),
                title=f"Scenario {idx}",
                fn=_noop,
            )
        )
    return cases


def _baseline_sda_snapshot() -> dict[str, str]:
    return {
        "wwid": "naa.50014ee20c0ffca7",
        "model": "WDC WD10EURX-63C",
        "serial": "WD-WCC4J3SY1695",
        "size": "1953525168",
        "sda_dev": "8:0",
        "sda1_dev": "8:1",
        "sda1_uevent": (
            "MAJOR=8\n"
            "MINOR=1\n"
            "DEVNAME=sda1\n"
            "DEVTYPE=partition\n"
            "PARTN=1\n"
            "PARTUUID=bea6bea9-da3c-43df-abce-c569d24ae5f4\n"
        ),
        "fdisk": (
            "Found valid GPT with protective MBR; using GPT (-t dos to override)\n"
            "Disk /dev/sda: 931.51 GiB, 1000204886016 bytes, 1953525168 sectors\n"
            "Disk model: WDC WD10EURX-63C\n"
            "Logical sector size: 512\n"
            "Disk identifier (GUID): df77f114-43d4-4e30-998d-ed1d042d16a6\n"
            "Number  Start (sector)    End (sector)  Size Name\n"
            "     1            2048      1953523711  931G labeco003\n"
        ),
        "blkid": '/dev/sda1: LABEL="labeco003" UUID="510f7d14-3d00-4001-87f1-d642861847ce" TYPE="ext4"',
        "proc_mounts": (
            "/dev/sdb2 / ext4 ro,relatime 0 0\n"
            "/dev/sdb4 /data ext4 rw,nosuid,nodev,noexec,relatime 0 0\n"
        ),
        "proc_mountinfo": (
            "24 1 8:18 / / ro,relatime - ext4 /dev/sdb2 ro\n"
            "25 24 8:20 / /data rw,nosuid,nodev,noexec - ext4 /dev/sdb4 rw\n"
        ),
        "proc_swaps": "Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n",
    }


class TestOpaqueBoxIsolation(unittest.TestCase):
    def test_no_foundation_imports_in_e2e_tree(self) -> None:
        violations = check_no_foundation_imports(E2E_ROOT)
        self.assertEqual(violations, [], f"Forbidden imports detected: {violations}")

    def test_import_checker_catches_foundation_import(self) -> None:
        with tempfile.TemporaryDirectory(prefix="comos-e2e-ast-") as tmp:
            bad = Path(tmp) / "bad_test.py"
            bad.write_text("import foundation.python.pkg_manager\n", encoding="utf-8")
            violations = check_no_foundation_imports(Path(tmp))
            self.assertEqual(len(violations), 1)
            self.assertIn("foundation.python.pkg_manager", violations[0])


class TestRegistryAndCoverage(unittest.TestCase):
    def test_missing_tier_dirs_returns_empty_list(self) -> None:
        with tempfile.TemporaryDirectory(prefix="comos-e2e-empty-") as tmp:
            self.assertEqual(discover_tests(Path(tmp)), [])

    def test_validation_rejects_invalid_fields(self) -> None:
        invalid_cases = [
            TestCase(id="T5-F1.0-01", tier=5, feature="F1.0", pillar="R1", modes=("host",), title="bad tier", fn=_noop),
            TestCase(id="BAD-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=("host",), title="bad prefix", fn=_noop),
            TestCase(id="T1-F9.9-01", tier=1, feature="F9.9", pillar="R1", modes=("host",), title="bad feat", fn=_noop),
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R9", modes=("host",), title="bad pillar", fn=_noop),
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=(), title="empty modes", fn=_noop),
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=("bad",), title="bad mode", fn=_noop),
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=("host",), title=" ", fn=_noop),
        ]
        for case in invalid_cases:
            with self.assertRaises(ValueError):
                validate_test_case(case)

        dup = [
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=("host",), title="a", fn=_noop),
            TestCase(id="T1-F1.0-01", tier=1, feature="F1.0", pillar="R1", modes=("host",), title="b", fn=_noop),
        ]
        with self.assertRaises(ValueError):
            validate_unique_ids(dup)

    def test_coverage_audit_passes_complete_matrix_and_detects_deficits(self) -> None:
        matrix = _make_complete_matrix()
        ok_report = audit_coverage(matrix)
        self.assertTrue(ok_report["ok"], msg=ok_report["deficits"])
        self.assertEqual(ok_report["deficits"], [])
        self.assertEqual(ok_report["tier3_count"], 16)
        self.assertEqual(ok_report["tier4_count"], 8)

        # Drop one Tier 1 test for F3.2
        drop_t1 = [c for c in matrix if c.id != "T1-F3.2-05"]
        rep_t1 = audit_coverage(drop_t1)
        self.assertFalse(rep_t1["ok"])
        self.assertTrue(any("Tier 1 F3.2" in d for d in rep_t1["deficits"]))

        # Drop one Tier 2 test for F1.3
        drop_t2 = [c for c in matrix if c.id != "T2-F1.3-05"]
        rep_t2 = audit_coverage(drop_t2)
        self.assertFalse(rep_t2["ok"])
        self.assertTrue(any("Tier 2 F1.3" in d for d in rep_t2["deficits"]))

        # Drop one Tier 3 test (reduces count < 16)
        drop_t3 = [c for c in matrix if c.id != "T3-PW-16"]
        rep_t3 = audit_coverage(drop_t3)
        self.assertFalse(rep_t3["ok"])
        self.assertTrue(any("Tier 3 total" in d for d in rep_t3["deficits"]))

        # Replace Tier 3 coverage so count == 16 but F6.1 is uncovered
        no_f61_t3 = [
            TestCase(
                id=c.id,
                tier=3,
                feature="F1.0",
                pillar="R1",
                modes=c.modes,
                title=c.title,
                fn=_noop,
                related_features=("F1.1",),
            )
            if c.tier == 3
            else c
            for c in matrix
        ]
        rep_t3_cov = audit_coverage(no_f61_t3)
        self.assertFalse(rep_t3_cov["ok"])
        self.assertIn("F6.1", rep_t3_cov["tier3_missing_features"])

        # Drop one Tier 4 scenario
        drop_t4 = [c for c in matrix if c.id != "T4-S08"]
        rep_t4 = audit_coverage(drop_t4)
        self.assertFalse(rep_t4["ok"])
        self.assertTrue(any("Tier 4 total" in d for d in rep_t4["deficits"]))

    def test_filter_tests_by_tier_mode_feature(self) -> None:
        matrix = _make_complete_matrix()
        t1_f32 = filter_tests(matrix, tier="1", mode="host", feature="F3.2")
        self.assertEqual(len(t1_f32), 5)
        self.assertTrue(all(c.tier == 1 and c.feature == "F3.2" for c in t1_f32))

        live_cases = filter_tests(matrix, mode="live")
        self.assertEqual([c.id for c in live_cases], ["T4-S08"])


class TestRunnerCli(unittest.TestCase):
    def test_cli_list_filter_run_and_json_report(self) -> None:
        runner = HostRunner()
        run_py = E2E_ROOT / "run_e2e.py"
        with tempfile.TemporaryDirectory(prefix="comos-e2e-cli-") as tmp:
            root = Path(tmp)
            (root / "tier1").mkdir()
            (root / "tier2").mkdir()
            (root / "tier1" / "t_pass.py").write_text(
                "from lib.registry import TestCase\n"
                "def ok(ctx): assert ctx.work_dir.is_dir()\n"
                "TESTS = [\n"
                "  TestCase('T1-F1.0-01', 1, 'F1.0', 'R1', ('host',), 'Pass F1.0', ok),\n"
                "  TestCase('T1-F3.2-01', 1, 'F3.2', 'R3', ('qemu',), 'QEMU only F3.2', ok),\n"
                "]\n",
                encoding="utf-8",
            )
            (root / "tier2" / "t_fail.py").write_text(
                "from lib.registry import TestCase\n"
                "def fail(ctx): raise AssertionError('expected negative failure')\n"
                "TESTS = [\n"
                "  TestCase('T2-F1.0-01', 2, 'F1.0', 'R1', ('host',), 'Intentional fail', fail),\n"
                "]\n",
                encoding="utf-8",
            )

            list_json = root / "list.json"
            res_list = runner.run(
                [run_py, "--tests-root", str(root), "--list", "--json", str(list_json)],
                python_script=True,
            )
            self.assertEqual(res_list.returncode, 0, msg=res_list.stderr)
            data_list = json.loads(list_json.read_text(encoding="utf-8"))
            self.assertEqual(data_list["schema"], "comos.e2e.report.v1")
            self.assertEqual(data_list["summary"]["total"], 3)
            self.assertEqual([r["id"] for r in data_list["results"]], ["T1-F1.0-01", "T1-F3.2-01", "T2-F1.0-01"])

            pass_json = root / "pass.json"
            res_pass = runner.run(
                [
                    run_py,
                    "--tests-root", str(root),
                    "--tier", "1",
                    "--mode", "host",
                    "--feature", "F1.0",
                    "--json", str(pass_json),
                ],
                python_script=True,
            )
            self.assertEqual(res_pass.returncode, 0, msg=res_pass.stdout + res_pass.stderr)
            data_pass = json.loads(pass_json.read_text(encoding="utf-8"))
            self.assertEqual(data_pass["schema"], "comos.e2e.report.v1")
            self.assertEqual(data_pass["summary"], {"total": 1, "passed": 1, "failed": 0, "skipped": 0, "errors": 0})
            self.assertEqual(data_pass["results"][0]["status"], "PASS")
            self.assertEqual(data_pass["sda_invariant"]["checked"], False)

            fail_json = root / "fail.json"
            res_fail = runner.run(
                [
                    run_py,
                    "--tests-root", str(root),
                    "--tier", "2",
                    "--mode", "host",
                    "--json", str(fail_json),
                ],
                python_script=True,
            )
            self.assertEqual(res_fail.returncode, 1)
            data_fail = json.loads(fail_json.read_text(encoding="utf-8"))
            self.assertEqual(data_fail["summary"], {"total": 1, "passed": 0, "failed": 1, "skipped": 0, "errors": 0})
            self.assertEqual(data_fail["results"][0]["status"], "FAIL")

            res_cov = runner.run(
                [run_py, "--tests-root", str(root), "--audit-coverage"],
                python_script=True,
            )
            self.assertEqual(res_cov.returncode, 2)

            empty_json = root / "empty.json"
            res_empty = runner.run(
                [
                    run_py,
                    "--tests-root", str(root),
                    "--tier", "4",
                    "--mode", "host",
                    "--json", str(empty_json),
                ],
                python_script=True,
            )
            self.assertEqual(res_empty.returncode, 2)
            self.assertTrue(empty_json.is_file(), "Expected --json report to be written on exit 2")
            data_empty = json.loads(empty_json.read_text(encoding="utf-8"))
            self.assertEqual(data_empty["schema"], "comos.e2e.report.v1")
            self.assertEqual(data_empty["summary"], {"total": 0, "passed": 0, "failed": 0, "skipped": 0, "errors": 0})
            self.assertEqual(data_empty["results"], [])


class TestSdaSafetyVerifier(unittest.TestCase):
    def test_baseline_passes_busybox_and_full_model(self) -> None:
        snap = _baseline_sda_snapshot()
        self.assertEqual(verify_sda_snapshot(snap), [])

        snap_full_model = dict(snap)
        snap_full_model["model"] = "WDC WD10EURX-63C57Y0"
        self.assertEqual(verify_sda_snapshot(snap_full_model), [])

        snap_util_linux = dict(snap)
        snap_util_linux["fdisk"] = (
            "Disk /dev/sda: 931.51 GiB, 1000204886016 bytes, 1953525168 sectors\n"
            "Disk model: WDC WD10EURX-63C57Y0\n"
            "Disk identifier (GUID): df77f114-43d4-4e30-998d-ed1d042d16a6\n"
            "Device     Start        End    Sectors   Size Type\n"
            "/dev/sda1   2048 1953523711 1953521664 931.5G Linux filesystem\n"
        )
        self.assertEqual(verify_sda_snapshot(snap_util_linux), [])

    def test_every_mutation_is_detected(self) -> None:
        mutations: dict[str, dict[str, str]] = {
            "wwid": {"wwid": "naa.50014ee20c0ffca8"},
            "model": {"model": "ST1000DM010-2EP1"},
            "serial": {"serial": "WD-FAKE123456"},
            "size": {"size": "1953525160"},
            "fdisk_geometry": {
                "fdisk": _baseline_sda_snapshot()["fdisk"].replace("1000204886016 bytes", "1000204880000 bytes")
            },
            "fdisk_guid": {
                "fdisk": _baseline_sda_snapshot()["fdisk"].replace(
                    "df77f114-43d4-4e30-998d-ed1d042d16a6",
                    "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
                )
            },
            "partition_deleted": {
                "fdisk": "\n".join(_baseline_sda_snapshot()["fdisk"].splitlines()[:-1]) + "\n"
            },
            "partition_added": {
                "fdisk": _baseline_sda_snapshot()["fdisk"] + "     2      1953523712      1953525100   694K extra\n"
            },
            "partition_resized": {
                "fdisk": _baseline_sda_snapshot()["fdisk"].replace("1953523711", "1953520000")
            },
            "blkid_label": {
                "blkid": _baseline_sda_snapshot()["blkid"].replace("labeco003", "mutated003")
            },
            "blkid_uuid": {
                "blkid": _baseline_sda_snapshot()["blkid"].replace(
                    "510f7d14-3d00-4001-87f1-d642861847ce",
                    "00000000-0000-0000-0000-000000000000",
                )
            },
            "blkid_fstype": {
                "blkid": _baseline_sda_snapshot()["blkid"].replace('TYPE="ext4"', 'TYPE="xfs"')
            },
            "uevent_partuuid": {
                "sda1_uevent": _baseline_sda_snapshot()["sda1_uevent"].replace(
                    "bea6bea9-da3c-43df-abce-c569d24ae5f4",
                    "11111111-2222-3333-4444-555555555555",
                )
            },
            "proc_mounts": {
                "proc_mounts": _baseline_sda_snapshot()["proc_mounts"] + "/dev/sda1 /mnt ext4 rw 0 0\n"
            },
            "proc_mountinfo_majmin": {
                "proc_mountinfo": (
                    _baseline_sda_snapshot()["proc_mountinfo"]
                    + "99 24 8:1 / /mnt/labeco rw - ext4 /dev/disk/by-label/labeco003 rw\n"
                )
            },
            "proc_swaps": {
                "proc_swaps": (
                    _baseline_sda_snapshot()["proc_swaps"]
                    + "/dev/sda1                               partition\t1024\t0\t-2\n"
                )
            },
            "proc_swaps_by_uuid": {
                "proc_swaps": (
                    _baseline_sda_snapshot()["proc_swaps"]
                    + "/dev/disk/by-uuid/510f7d14-3d00-4001-87f1-d642861847ce partition\t1024\t0\t-2\n"
                )
            },
            "proc_swaps_by_partuuid": {
                "proc_swaps": (
                    _baseline_sda_snapshot()["proc_swaps"]
                    + "/dev/disk/by-partuuid/bea6bea9-da3c-43df-abce-c569d24ae5f4 partition\t1024\t0\t-2\n"
                )
            },
            "proc_swaps_by_label": {
                "proc_swaps": (
                    _baseline_sda_snapshot()["proc_swaps"]
                    + "/dev/disk/by-label/labeco003 partition\t1024\t0\t-2\n"
                )
            },
            "empty_sda_dev": {"sda_dev": ""},
            "empty_sda1_dev": {"sda1_dev": ""},
            "malformed_sda1_dev": {"sda1_dev": "bad"},
            "mount_by_uuid_with_empty_sda1_dev": {
                "sda1_dev": "",
                "proc_mountinfo": (
                    _baseline_sda_snapshot()["proc_mountinfo"]
                    + "99 24 8:1 / /mnt/x rw - ext4 /dev/disk/by-uuid/510f7d14-3d00-4001-87f1-d642861847ce rw\n"
                ),
            },
            "fdisk_gpt_name_changed": {
                "fdisk": _baseline_sda_snapshot()["fdisk"].replace("931G labeco003", "931G labeco004")
            },
        }
        for name, patch in mutations.items():
            snap = _baseline_sda_snapshot()
            snap.update(patch)
            violations = verify_sda_snapshot(snap)
            self.assertTrue(violations, msg=f"Mutation {name!r} was not caught by verify_sda_snapshot")


class TestHarnesses(unittest.TestCase):
    def test_host_runner_env_and_timeout(self) -> None:
        runner = HostRunner()
        env = runner.build_env({"CUSTOM_KEY": "1"})
        self.assertEqual(env["LC_ALL"], "C")
        self.assertEqual(env["LANG"], "C")
        self.assertEqual(env["PYTHONDONTWRITEBYTECODE"], "1")
        self.assertNotIn("PYTHONPATH", env)
        self.assertEqual(env["CUSTOM_KEY"], "1")

        res_ok = runner.run([sys.executable, "-B", "-c", "import sys; print('out'); print('err', file=sys.stderr)"])
        self.assertEqual(res_ok.returncode, 0)
        self.assertFalse(res_ok.timed_out)
        self.assertEqual(res_ok.stdout.strip(), "out")
        self.assertEqual(res_ok.stderr.strip(), "err")

        res_to = runner.run([sys.executable, "-B", "-c", "import time; time.sleep(5)"], timeout=0.2)
        self.assertTrue(res_to.timed_out)
        self.assertEqual(res_to.returncode, -1)

    def test_qemu_command_builders(self) -> None:
        base = Path("/tmp/nonexistent-base.img")
        ovl = Path("/tmp/nonexistent-ovl.qcow2")
        self.assertEqual(
            QemuOvmfRunner.build_overlay_command(base, ovl, backing_format="raw"),
            ["qemu-img", "create", "-q", "-f", "qcow2", "-F", "raw", "-b", str(base), str(ovl)],
        )

        cfg_kvm = QemuConfig(disk_image=base, accel="kvm", ssh_port=2222, graphics=False, network_mode="user")
        vm_kvm = QemuOvmfRunner(cfg_kvm)
        work = Path("/var/tmp/vm-work")
        cmd_kvm = vm_kvm.build_qemu_command(work)
        self.assertIn("q35", cmd_kvm)
        self.assertIn("kvm", cmd_kvm)
        self.assertIn("-cpu", cmd_kvm)
        self.assertIn("host", cmd_kvm)
        self.assertIn(f"if=pflash,format=raw,readonly=on,file={DEFAULT_OVMF_CODE}", cmd_kvm)
        self.assertIn(f"if=pflash,format=raw,file={work / 'vars.fd'}", cmd_kvm)
        self.assertIn(f"if=virtio,format=qcow2,file={work / 'disk.qcow2'}", cmd_kvm)
        self.assertIn("user,id=net0,hostfwd=tcp:127.0.0.1:2222-:22", cmd_kvm)
        self.assertIn("-serial", cmd_kvm)
        self.assertIn(f"unix:{work / 'qmp.sock'},server=on,wait=off", cmd_kvm)

        with self.assertRaises(ValueError):
            QemuOvmfRunner(QemuConfig(disk_image=base, accel="tcg", ssh_port=80))

        vm_cfg_only = QemuOvmfRunner(QemuConfig(disk_image=base, accel="tcg", ssh_port=2222))
        object.__setattr__(vm_cfg_only, "config", QemuConfig(disk_image=base, accel="tcg", ssh_port=80))
        with self.assertRaises(ValueError):
            vm_cfg_only.build_qemu_command(work)

        cfg_tcg_gui = QemuConfig(disk_image=base, accel="tcg", graphics=True, network_mode="none")
        vm_tcg = QemuOvmfRunner(cfg_tcg_gui)
        cmd_tcg = vm_tcg.build_qemu_command(work)
        self.assertIn("tcg", cmd_tcg)
        self.assertNotIn("-cpu", cmd_tcg)
        self.assertNotIn("host", cmd_tcg)
        self.assertIn("-nic", cmd_tcg)
        self.assertIn("none", cmd_tcg)
        self.assertIn("virtio-gpu-pci,xres=1024,yres=768", cmd_tcg)
        self.assertIn("virtio-keyboard-pci", cmd_tcg)
        self.assertIn("virtio-mouse-pci", cmd_tcg)

        ssh_cmd = QemuOvmfRunner.build_ssh_command(
            "comos-status --json",
            user="operator",
            port=2222,
            known_hosts=work / "known_hosts",
        )
        self.assertIn("BatchMode=yes", ssh_cmd)
        self.assertIn(f"UserKnownHostsFile={work / 'known_hosts'}", ssh_cmd)
        self.assertIn("operator@127.0.0.1", ssh_cmd)

    def test_qmp_client_closes_socket_on_capabilities_error(self) -> None:
        with tempfile.TemporaryDirectory(prefix="comos-e2e-qmp-") as tmp:
            sock_path = Path(tmp) / "qmp.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(1)

            def _serve() -> None:
                conn, _ = srv.accept()
                with conn:
                    conn.sendall(b'{"QMP": {"version": {"qemu": {"major": 9}}, "capabilities": []}}\n')
                    req = conn.makefile("r", encoding="utf-8").readline()
                    msg = json.loads(req)
                    reply = {"id": msg["id"], "error": {"class": "GenericError", "desc": "cap fail"}}
                    conn.sendall((json.dumps(reply) + "\n").encode("utf-8"))

            t = threading.Thread(target=_serve, daemon=True)
            t.start()
            try:
                with self.assertRaises(QmpError):
                    QmpClient(sock_path, timeout=3.0)
            finally:
                t.join(timeout=2.0)
                srv.close()

    def test_qemu_runner_cleans_up_pipes_on_early_exit(self) -> None:
        with tempfile.TemporaryDirectory(prefix="comos-e2e-early-") as tmp:
            tmp_dir = Path(tmp)
            fake_bin = tmp_dir / "bin"
            fake_bin.mkdir()
            fake_qemu = fake_bin / "qemu-system-x86_64"
            fake_qemu.write_text("#!/bin/sh\necho early-fail >&2\nexit 42\n", encoding="utf-8")
            fake_qemu.chmod(0o755)
            fake_disk = tmp_dir / "base.raw"
            fake_disk.write_bytes(b"\x00" * 65536)
            fake_code = tmp_dir / "OVMF_CODE.fd"
            fake_code.write_bytes(b"code")
            fake_vars = tmp_dir / "OVMF_VARS.fd"
            fake_vars.write_bytes(b"vars")

            old_path = os.environ.get("PATH", "")
            os.environ["PATH"] = f"{fake_bin}:{old_path}"
            try:
                runner = QemuOvmfRunner(
                    QemuConfig(
                        disk_image=fake_disk,
                        ovmf_code=fake_code,
                        ovmf_vars=fake_vars,
                        accel="tcg",
                        network_mode="none",
                    ),
                    work_dir=tmp_dir / "work",
                )
                with self.assertRaises(RuntimeError) as ctx:
                    runner.start()
                self.assertIn("early-fail", str(ctx.exception))
                self.assertIsNone(runner._proc)
            finally:
                os.environ["PATH"] = old_path

    def test_live_ssh_runner_gate_and_safety(self) -> None:
        locked = LiveSshRunner("10.163.80.169", live_authorized=False)
        ssh_cmd = locked.build_ssh_command("comos-status --json")
        self.assertEqual(ssh_cmd[0], "ssh")
        self.assertIn("BatchMode=yes", ssh_cmd)
        self.assertIn("operator@10.163.80.169", ssh_cmd)
        with self.assertRaises(PermissionError):
            locked.run("comos-status --json")

        for safe_cmd in (
            "comos-status --json",
            "sudo -n fdisk -l /dev/sda",
            "sudo -n parted -s /dev/sda print",
            "sudo -n parted -s /dev/sda unit s print",
            "sudo -n blkid /dev/sda1",
            "blkid /dev/sda1",
            "cat /sys/block/sda/device/wwid",
            "lsblk /dev/sda",
            "cat /sys/block/sda/size",
            _SDA_SNAPSHOT_SCRIPT,
        ):
            LiveSshRunner.validate_command_safety(safe_cmd)

        for unsafe_cmd in (
            "dd if=/dev/zero of=/dev/sda bs=1M count=1",
            'dd if=/dev/zero of="/dev/sda"',
            "dd if=/dev/zero of='/dev/sda'",
            "sgdisk --zap-all /dev/sda",
            "wipefs -a /dev/sda1",
            "mkfs.ext4 /dev/sda1",
            "fdisk /dev/sda",
            "fdisk /dev/sda # -l",
            "fdisk -w always -l /dev/sda",
            "parted /dev/sda mklabel gpt",
            "parted /dev/sda mklabel gpt print",
            "parted /dev/sda rm 1 -l",
            "parted /dev/sda align-check optimal 1 print",
            "parted /dev/sda unit s mkpart primary ext4 0% 100%",
            "parted /dev/sda unit s",
            "mount /dev/sda1 /mnt",
            "mount /dev/disk/by-id/wwn-0x50014ee20c0ffca7-part1 /mnt",
            "mount UUID=510f7d14-3d00-4001-87f1-d642861847ce /mnt",
            "mount uuid=510F7D14-3D00-4001-87F1-D642861847CE /mnt",
            "mount PARTUUID=BEA6BEA9-DA3C-43DF-ABCE-C569D24AE5F4 /mnt",
            "mount LABEL=labeco003 /mnt",
            "umount LABEL=labeco003",
            "echo bad > /dev/sda",
            'echo x > "/dev/sda1"',
            'tee "/dev/sda1"',
            "cat /dev/zero > /dev/disk/by-id/wwn-0x50014ee20c0ffca7",
            "cat /dev/zero > /dev/block/8:0",
            'sh -c "dd if=/dev/zero of=\\"/dev/sda\\""',
            "echo $(fdisk /dev/sda)",
            "echo `parted /dev/sda mklabel gpt print`",
        ):
            with self.assertRaises(ValueError, msg=f"Unsafe command was not rejected: {unsafe_cmd}"):
                LiveSshRunner.validate_command_safety(unsafe_cmd)


class TestFixtureBuilders(unittest.TestCase):
    def test_ed25519_keypair_and_elf_fixtures(self) -> None:
        runner = HostRunner()
        with tempfile.TemporaryDirectory(prefix="comos-e2e-fix-") as tmp:
            tmp_dir = Path(tmp)

            priv, pub = generate_ed25519_keypair(tmp_dir / "keys", name="qa-signer")
            self.assertTrue(priv.is_file())
            self.assertTrue(pub.is_file())
            der = runner.run(["openssl", "pkey", "-pubin", "-in", str(pub), "-outform", "DER"])
            self.assertEqual(der.returncode, 0)
            # Check raw DER prefix length via python subprocess? Wait: stdout decoded as utf-8 might replace bytes!
            # Verify via openssl pkey -text instead for clean text assertion
            txt = runner.run(["openssl", "pkey", "-pubin", "-in", str(pub), "-text", "-noout"])
            self.assertEqual(txt.returncode, 0)
            self.assertIn("ED25519 Public-Key", txt.stdout)

            valid = build_valid_elf(tmp_dir / "bin" / "ok")
            r_valid = runner.run(["readelf", "-h", "-l", str(valid)])
            self.assertEqual(r_valid.returncode, 0)
            self.assertIn("X86-64", r_valid.stdout)
            self.assertIn("/lib64/ld-linux-x86-64.so.2", r_valid.stdout)

            bad_mach = build_invalid_machine_elf(tmp_dir / "bin" / "bad_mach")
            r_mach = runner.run(["readelf", "-h", str(bad_mach)])
            self.assertEqual(r_mach.returncode, 0)
            self.assertIn("AArch64", r_mach.stdout)

            bad_interp = build_wrong_interp_elf(tmp_dir / "bin" / "bad_interp")
            r_interp = runner.run(["readelf", "-l", str(bad_interp)])
            self.assertEqual(r_interp.returncode, 0)
            self.assertIn("/lib/ld-fake.so.1", r_interp.stdout)

            bad_needed = build_missing_needed_elf(tmp_dir / "bin" / "bad_needed")
            r_needed = runner.run(["readelf", "-d", str(bad_needed)])
            self.assertEqual(r_needed.returncode, 0)
            self.assertIn("libnonexistent_comos_test.so.1", r_needed.stdout)

            bad_glibc = build_future_glibc_elf(tmp_dir / "bin" / "bad_glibc", glibc_ver="GLIBC_2.99")
            r_glibc = runner.run(["readelf", "-V", str(bad_glibc)])
            self.assertEqual(r_glibc.returncode, 0)
            self.assertIn("GLIBC_2.99", r_glibc.stdout)

            manifest_path, src_dir = create_pkg_source_dir(
                tmp_dir / "pkgs",
                "qa-tool",
                "1.0.0",
                {"qa-tool": valid},
                signer="qa-signer",
            )
            self.assertTrue(manifest_path.is_file())
            self.assertTrue((src_dir / "bin" / "qa-tool").is_file())
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            self.assertEqual(manifest["schema"], "comos.pkg.manifest.v1")
            self.assertEqual(manifest["exports"], ["bin/qa-tool"])
            self.assertEqual(manifest["signer"], "qa-signer")


if __name__ == "__main__":
    unittest.main()
