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
