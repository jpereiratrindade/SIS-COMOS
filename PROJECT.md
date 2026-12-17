# SIS-COMOS — five pillars and official COMOS-PKG repository

Updated 2026-12-17. Execution checkpoint, not a completion certificate.

## Scope and acceptance

Preserve Buildroot/Foundation architecture, immutable root, existing persistent
data, SSH access and all of `/dev/sda`. Use `operator@10.163.80.169` with SSH
keys. Old notes describing a Fedora login as `jpereiratrindade` are historical.
Do not build in, repartition or format mounted production filesystems.

Every milestone needs source regressions, then disposable QEMU evidence, then
physical acceptance. Host selftests do not establish QEMU or physical acceptance.
COMOS-W remains optional; the 169 is the headless COMOS-S repository server.

## Work packages

| Milestone | Deliverable | Exit criterion | Current state |
|---|---|---|---|
| M1 / R3,R4 | Python zlib, terminfo, ABNT2, chrony, persistent logs, observability | UEFI boot, actual reboot/persistence, recovery, degraded health tests | PASS in M1 QEMU; physical activation pending |
| M2 / R2 | Separate admin, dev and normal accounts | Distinct UIDs, private homes, only admin has administrative authority | PASS in private snapshot-derived QEMU candidate, including SSH; physical activation pending |
| M3 / R1 | Signed inactive-root update, boot trial, automatic rollback | Successful trial confirmed; failed trial returns to previous root; data/dev hashes unchanged | GRUB trial/panic rollback/confirmation PASS in QEMU; signed migration primitives tested on files only; complete migration bundle and hardware pending |
| M4 / R3 | ELF/GLIBC admission, source pipeline, signed catalog, HTTP server/client | Rejected incompatible/tampered package; LAN fetch/install from 169 | PASS on host, QEMU and live trial; reboot persistence PASS only in candidate VM |
| M5 / R5 | Native self-hosting; optional COMOS-W | Build/package/run inside COMOS; full OS rebuild distinguished from sample compilation | SDK sandbox and nonroot QEMU native development PASS; real comos-core CMake/C++20/CTest PASS on 169; full OS rebuild pending |
| M6 | Combined acceptance and delivery | QEMU gates before live changes; physical identity and disk invariants before/after | Source and virtual evidence retained; physical root/account/A/B migration not performed |

## Observed physical baseline

`169`: SIS-COMOS EXP02, Linux 6.18.7, root RO on `/dev/sdb2` (4 GiB
partition; filesystem roughly 1.5 GiB), `/data` on sdb3 (32 GiB, noexec),
`/opt/comos-dev` on sdb4 (895 GiB, executable). sda has one existing partition
and is excluded. Initially repository service absent; nftables admitted SSH only. Existing
operator UID 1001 has passwordless sudo in the development profile.

The current disk has one system partition. Physical A/B needs a separately
reviewable offline migration artifact; never shrink a mounted filesystem or
claim that staging a bundle activated a boot slot.

## Evidence and continuation

- Evidence directory: `development/evidence/COMOS-5P-2026-12-17/`.
- Interrupted implementation and subsequent corrections are preserved in this checkpoint.
- `tests/e2e/run_e2e.py --selftest` passes 15 infrastructure tests, but tier
  directories are absent. This is infrastructure, not complete E2E coverage.
- Initial M1 QEMU check exposed a test mountpoint under read-only `/mnt`;
  corrected to `/run/esp`, and command batches now fail on intermediate errors.
- Do not repeat the completed full M1 build without evidence of a source or
  artifact defect. Continue with bounded fixes and incremental package rebuilds.

## Accepted results and remaining boundaries

- `m1-qemu-03/summary.json`: UEFI, actual reboot, log persistence, recovery and
  degraded health checks passed. Earlier numbered attempts preserve failures.
- `repo-qemu/summary.json`: signed Nano fetch, unprivileged worker and firewall
  restoration passed on a disposable COMOS disk.
- `candidate-qemu-03/summary.json`: admin SSH/sudo; denied sudo for dev, normal
  and operator; private directories; native C++20 as dev; signed remote package
  installation; repository/users/logs/programs persisted across actual reboot.
- `ab-qemu-02/summary.json`: a deliberately missing B init caused real kernel
  panic/reboot into A; healthy B confirmed and survived reboot; data witness
  preserved. A stalled kernel/hardware watchdog is NOT accepted.
- Live repository: `http://10.163.80.169:8080`, `/data/pkg-repo`, comoss UID 1000,
  management CIDRs from sealed server policy. Two signed packages: Nano and
  comos-cdk-core. Official experiment signer: `comos-official-exp01`; pinned
  public-key SHA-256: `4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5`.
- Live trial code/state: `/data/pkg-repo-runtime`; stop with
  `sudo python3 /data/operator/comos-repo-official-01/tools/comos-pkg-repo-live.py stop`.
  This restores the prior firewall. Trial process/firewall do not survive reboot;
  published data do. Installed Nano test store is separate from prior packages:
  `/opt/comos-dev/packages/official-repo-trial`.
- `physical-native-build.log`: real comos-core source built with native CMake,
  C++20 and warnings as errors, CTest passed, binary inventory executed on 169.
- `physical-after-repo.json`: excluded sda GPT/geometry unchanged. This is not a
  full 1 TB byte-for-byte checksum; no excluded-disk writes were performed.

## Private local artifacts and next physical gate

All paths below are ignored build artifacts, not Git deliverables. Do not expose
shadow hashes, signing keys or root snapshot contents.

- `build/comos-5p-system/root-before.ext2`: 1536 MiB read-only filesystem snapshot
  of installed sdb2, independently hash-matched against a second target read.
- `build/comos-5p-candidate-04/`: snapshot-derived roles/service candidate accepted
  in QEMU. This preserves installed development tools, but is not a clean full
  parts-engine build. Its receipt inventories explicit overlay bytes.
- `build/comos-repo-official-01/`: public deployment bundle; signing key lives
  separately in the private sibling `*-signing` directory and was not uploaded.
- `build/comos-ab-migration-01/`: original GPT metadata and complete 512 MiB ESP
  backup read from the physical target. No migration bundle has been generated.

Proposed offline layout: split existing 4 GiB system partition into two 2 GiB
slots. The 1536 MiB original filesystem fits in A unchanged; preserve its start
and PARTUUID, keep data/dev entries and excluded sda unchanged, add B only inside
the former system extent. This is a design, not an applied or qualified layout.
`ab_migration.py` is an experimental, uninstalled primitive with synthetic file
tests. It has no qualified producer or recovery medium yet. Before hardware:
generate and sign concrete GPT/ESP/root artifacts, test the exact migration and
rollback in QEMU, independently preserve backups and boot offline recovery.

Physical account changes, root replacement, partition edits, reboot and full OS
self-rebuild remain undone. COMOS-W is optional and has not been enabled on 169.
