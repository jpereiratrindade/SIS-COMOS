# COMOS-INTEGRATION-EXP01 — shared contracts

Status: implemented host planning candidate; no new image or hardware acceptance.

The Foundation owns storage/identity, package/CDK contracts and the host-only
`foundation/python/build_state.py` API. W owns GRAPH, its supervisor, composition
and graphical acceptance. Server composition remains independent. No daemon,
repository split or duplicate Foundation source is required.

Each part declares owner, source inputs, build dependencies, runtime authority,
state locations, failure/recovery and evidence. A part is a maintenance/build
boundary; it is not automatically a process or security compartment.

`comos.build.state.v1` fingerprints content, modes, symlinks and missing tracked
files. Nonignored untracked files participate. Compositions provide `boundary`,
`graph` and `image` groups and an identity (profile, effective configuration,
Foundation pin and toolchain/Buildroot identity). Configured and successfully
applied receipts are distinct. A failed build must never advance the latter.

Changed boundary: preserve output and configure a new one. Changed local graph
source: explicitly resync/rebuild that package, then finalize. Changed session
or image hooks: finalize without requesting base rebuilds. Make can still rebuild
dependencies; record requested targets, elapsed time, logs and observed package
stamp changes rather than claiming that planning proves selective compilation.

Python tests run without a compiler, Buildroot, root or target execution:
`python3 -B tests/comos/build-state-test.py`.

BUILD alpha.2 was supplied as
`SIS-COMOS_COMOS-BUILD-EXP00-A_v0.1.0-alpha.2.patch`, reviewed and incorporated
under `build-system/`. Its host tests use simulated device identities and files;
no deployment command has been executed on USB. The common state API complements
the supplied selective build/deploy tools with configuration/source fingerprints.

W consumes an exact reviewed Foundation commit. No main merge or acceptance tag
until native image, QEMU lifecycle/recovery and appropriate hardware gates pass.

## Permanent part operations

`build-system/comos-parts --workspace W --spec W/contracts/workstation-parts.json`
provides the active composition engine. The Foundation owns BUILD, BUILD STATE,
PROVENANCE and execution receipts; W owns only its JSON part declarations and
thin adapters. This engine supersedes the alpha.2 assembly workflow for GRAPH.
The alpha.2 deploy tool is retained as an explicit, separately invoked host tool.

- SESSION creates a deterministic root-owned overlay archive and manifest. It
  performs no make invocation and does not install into the cache or live system.
- GRAPH resyncs/rebuilds only sis-graph. It does not silently compose a disk.
- KERNEL requests only linux-reconfigure; kernel fragments are re-evaluated.
- BOOT regenerates initramfs/EFI/disk from finalized rootfs and existing kernel.
  It requires effective RAM boot capabilities and reconciled configuration.
- ASSEMBLY performs Buildroot finalization and image checks. It may build missing
  dependencies, so actual logs/stamps remain the evidence of what happened.

`migrate-plan` is read-only. `migrate` writes a receipt admitting reuse by part;
original pin/config/images remain untouched. Only Foundation commits whose
changes are confined to host tools/docs/tests can cross the old pin without a
base rebuild. Active Qt, toolchain/defconfig changes beyond the explicitly
recognized additive BusyBox fragment, and Foundation runtime changes fail closed.
A migration receipt is not proof that the cache matches every source or boots.

`reconcile` backs up .config, applies the enumerated fragment delta and runs only
olddefconfig. Undeclared option changes restore .config. No package is built.
Missing effective kernel capabilities continue to block BOOT/ASSEMBLY; choose
KERNEL explicitly. Missing BusyBox applets require its explicit selective rebuild
before admission. Reinspect after each operation. Existing artifacts are never
represented as having been rebuilt merely because a receipt exists.

Changed recipes/composition invalidate admission. Package source differences are
reported; BOOT/ASSEMBLY refuse an obsolete GRAPH source cache. New empty outputs
require an explicit `build --allow-full-build` for their first complete build;
SESSION and ASSEMBLY never silently bootstrap a base.

Execution records retain requested commands, exact input fingerprints, dependency
names, before/after protected artifacts and package stamps, changed artifact
hashes, log path and elapsed time. Failed validation never advances a successful
part receipt. These records prove host operations only; staging is not activation,
unit tests are not QEMU/hardware acceptance, and hashes are not signatures.
