# Five-pillar checkpoint — 2026-12-17

See `PROJECT.md` at repository root for continuation and acceptance boundaries.
Raw failed attempts are preserved alongside successful reruns. Console captures
may include ANSI/CR; retain their bytes and treat them as binary diffs.

## Successful evidence

| Directory/file | Scope |
|---|---|
| `regression-final/summary.json` | 140 tests run, 1 skipped; source regressions passed, no full Buildroot rebuild |
| `additional-final/summary.json` | E2E infrastructure (15), admission (7), repository (5), M1 operations (6), COMOS-W readiness (4), migration file primitives (5), real SDK sandbox flow; all passed |
| `foundation-final.log` | Foundation Python checks and Rust tests/builds with warnings denied; host scope |
| `m1-qemu-03/summary.json` | Untouched UEFI candidate, reboot/log persistence, recovery, degraded-health behavior |
| `repo-qemu/summary.json` | RO COMOS, unprivileged repository worker, signed fetch and firewall rollback |
| `candidate-qemu-03/summary.json` | Snapshot-derived role/service candidate; SSH auth and sudo boundaries, native dev build, signed remote install, actual reboot persistence |
| `ab-qemu-final/summary.json` | Real failed-init kernel panic/reboot rollback A; healthy B confirmation and subsequent reboot; data witness preserved |
| `repository-lan.json` | LAN HTTP health and out-of-band pinned public-key hash |
| `repository-bundle.json` | Exact deployment-bundle file hashes; no private key material |
| `repository-live-state.json` | Physical service trial state; reboot persistence explicitly false |
| `physical-package-verified.json` | Nano installed via HTTP and subsequently reverified in separate physical test store |
| `physical-native-build.log` | Real comos-core source, native CMake/C++20/CTest, actual hardware execution |
| `physical-before.json`, `physical-after-repo.json` | Excluded sda GPT/geometry unchanged; not a full-disk content hash |
| `root-snapshot.json` | Private local 1536 MiB root snapshot independently verified by a second physical read |

## Not delivered

No physical account changes, root update, partition migration or reboot. Live
repository is a reversible process/firewall trial and will stop on reboot;
persistent startup is accepted only in the VM candidate. The physical server
still has one system partition and original operator administration policy.

`system_ab.py` has actual GRUB trial/confirmation evidence. The separate
`ab_migration.py` primitives have synthetic file confinement/rollback tests only:
no qualified bundle producer, exact-layout VM migration or recovery medium yet.
Power-loss recovery and a stalled-kernel watchdog are unaccepted. Data witness
acceptance is not a checksum of every persistent byte.

Native sample/core compilation and CDK readiness are not a full self-rebuild of
the operating system. COMOS-W framebuffer readiness unit tests are not physical
desktop acceptance. E2E infrastructure selftests are not tier 1–4 coverage.

Private images, shadow-bearing snapshots, SDKs, signatures and signing keys
remain in ignored `build/` and `output/` directories. They are not published by
the Git commit. Their original accepted bytes are preserved locally.
