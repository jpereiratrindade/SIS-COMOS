# SIS-COMOS — COMOS-EXP00-A / v0.1.0-alpha.1

Status: experimental patch, not a production release. Upstream baseline:
`jpereiratrindade/ELO-OS@f5f27210eea6cfd51ac29345cb9beb49fc4bd83e`.
Name: Computing Operating System (COMOS). Preserve ELO-OS Git ancestry and GPL-3.0-only own code. Existing ELO profiles are retained as legacy until a reviewed separation; they are not COMOS dependencies at runtime.

## Constitution

Linux kernel and Unix principles (not a claim of UNIX certification). Native processes, FS, file descriptors, permissions, mount/PID/UTS namespaces. No OCI, container engines, proprietary service platform or FPGA. Cgroups are enabled in the proposed kernel configuration; resource enforcement is future work. Prefer libre toolchains and drivers, maintain a separately reviewed hardware-specific exception if required for the NVIDIA L4. No GPU runtime in EXP00. Reuse ELO storage/boot mechanisms; preserve other SIS repos as separate versioned dependencies. CPU is first reference; GPU AMD/NVIDIA adapters later. No assertion about firmware licensing before inventory/audit. C++17 is this bootstrap's conservative portability baseline; C++26 remains a separate validated toolchain goal.

## Boundaries

- `comos-core inventory`: local JSON from uname, sysconf, PCI sysfs. PCI detection is not compute readiness; no device serial or IP; no guarantee that all accelerators expose PCI class 03/12.
- `comos-core train DIR STEPS`: small fixed linear-regression demonstration y=2x+1, deterministic CPU gradient descent, explicit job dir, lock, atomic rename and fsync checkpoint; resume adds steps. It is not SIS-LLM, not a generalized model runtime, and not a hardened multi-user job service. Only trusted operator directories; not a sandbox. A crash during staging can leave a temporary file. Checkpoints are not signed. Directory fsync failure after rename reports uncertain durability.
- `comos-core namespace-probe`: privileged test creates mount/UTS/PID namespaces and private mount propagation, mounts a tmpfs in the new namespace, verifies PID 1 and UTS change, then unmounts. It does not isolate arbitrary jobs, drop privileges, or test cgroups. Exit 77 means unsupported or denied, never PASS. No user namespace policy yet.
- Existing ELO data volume format `ELO_DATA_V1`: virtual `/dev/vdb`, ext4, noexec/nodev/nosuid, state under `/data/state`. Never format a physical disk. No physical install, no SSH, no GPU passthrough, no network in this profile. Passwordless root serial only in the isolated development VM. Do not expose console or image publicly.

## Host procedure

Derive a local repository while preserving ancestry; do not push into ELO-OS. Use a new directory and a fresh branch. Create the new empty GitHub repository separately when authorized. Example from a host with Git access:

```bash
git clone git@github.com:jpereiratrindade/ELO-OS.git SIS-COMOS
cd SIS-COMOS
git remote rename origin upstream
git switch -c experiment/comos-exp00-a f5f27210eea6cfd51ac29345cb9beb49fc4bd83e
git apply --check "$HOME/Downloads/SIS-COMOS_EXP00-A_v0.1.0-alpha.1.patch"
git apply "$HOME/Downloads/SIS-COMOS_EXP00-A_v0.1.0-alpha.1.patch"
python3 tests/comos/native-test.py
./tests/smoke.sh
export PROFILE=qemu-x86_64-comos
./scripts/doctor.sh
JOBS=4 ./scripts/build.sh
python3 tests/comos/config-test.py
./scripts/inspect-image.sh
DATA_SIZE_MIB=512 ./scripts/create-data-image.sh
./scripts/run-qemu.sh
```

Only `create-data-image.sh` writes a new *file*; it refuses existing destinations. No `dd`, no host partitioning, no service or network configuration changes. Buildroot build may consume substantial storage and download sources; review institutional authorization. Prefer building in the workstation or authorized host, and copy only verified artifacts / use repository on the test host. Keep root image and data image separate; never run two VMs writing the same data file. Check free space and KVM access. COMOS launcher forces NIC off and rejects extra QEMU command-line arguments. Default serial console is root, no password, offline virtual lab only.

## Guest acceptance: execute inside VM console, not host

```sh
cat /etc/os-release
cat /proc/mounts
cat /run/elo-storage/status
! touch /comos-root-must-be-ro
comos-core inventory
before=$(hostname)
comos-core namespace-probe && test "$(hostname)" = "$before"
mkdir -p /data/state/linear-exp00
comos-core train /data/state/linear-exp00 10
cat /data/state/linear-exp00/checkpoint
poweroff
```

Restart with `./scripts/run-qemu.sh` (same profile/data file). In guest:

```sh
cat /data/state/linear-exp00/checkpoint
comos-core train /data/state/linear-exp00 40
poweroff
```

Expect step 10 then 50 on a fresh data image, loss below 1e-8, root RO, mounted data, namespace probe exit 0, unchanged outer hostname. Save the console log and hashes of root/kernel before and after. Test missing data separately with `QEMU_DATA=off ./scripts/run-qemu.sh`; expect storage unavailable; don't train or create state. A production release needs additional tests for abrupt loss, ENOSPC, corrupted storage, UID isolation, cgroups, reproducibility and rollback. Do not label a gate PASS unless observed.

## Workplan

| Gate | Evidence | Status at patch creation |
|---|---|---|
| M0 upstream derivation | pinned baseline, patch review | proposal |
| M1 host CPU | native tests | 6 pass; namespace skipped in restricted environment |
| M2 Buildroot | Kconfig, complete build, hashes | pending |
| M3 virtual lab | root RO, /data, namespaces, two boots, no NIC | pending |
| M4 service runtime | non-root jobs, mount/PID namespaces, scoped FS, cgroups v2, signal supervision | planned |
| M5 physical Dell | inventory, boot independent media, recovery, authorized management access | planned |
| M6 GPU | verify actual card, driver/firmware license inventory, CPU comparison, training | planned |
| M7 SIS-LLM | versioned corpus, tokenizer, small model, benchmark, reproducible checkpoints | planned |

The original IP 10.163.80.169 is only a proposed host for the virtual lab. No assumption that it is the R6615 or that any GPU has arrived. No modifications to the actual server or remote repository were performed.
