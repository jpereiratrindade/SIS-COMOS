# Motor comum de partes — contratos v2

`comos-parts` despacha por versão do contrato. O motor v2 é independente de
aplicações: DAG, operações, fontes, artefatos e verificações vêm do contrato.
O adaptador v1 conserva o comportamento histórico do consumidor COMOS-W.

Veja [COMOS-S-EXP01](../docs/comos/server/COMOS-S-EXP01.md),
[decisão arquitetural](../docs/comos/server/ADR-001-contract-engine.md) e
[contrato do servidor](../contracts/server-physical-parts.json).
Nenhuma migração de pin ou artefato do COMOS-W é feita por este incremento.

```sh
scripts/comos-s-physical plan
scripts/comos-s-physical configure
scripts/comos-s-physical run operational-config
scripts/comos-s-physical run initialization
scripts/test-comos-s-exp01.py
```

Configure só um output novo. Os dois `run` acima apenas preparam arquivos privados.
Pacotes-base e imagem exigem autorização explícita adicional de construção ampla;
a opção do CLI não substitui essa autorização. Não há deployment ou escrita de
mídia no motor comum.

# COMOS-BUILD-EXP00-A — Incremental build / boot deployment

For the active GRAPH-only composition, use `comos-parts` through W's
`scripts/graph-live-build.sh`. See
[COMOS-INTEGRATION-EXP01](../docs/comos/INTEGRATION-EXP01.md) for controlled cache
migration and independent SESSION/GRAPH/KERNEL/BOOT/ASSEMBLY operations. The
alpha.2 build workflow below is retained for historical audit and generic package
inspection; it does not replace the current part/migration gates. In particular,
its old Foundation pin check can refuse a cache admitted by the newer migration.

Experimental host-side tools for SIS-COMOS Foundation, first consumer SIS-COMOS-W.
Graphics-neutral: no Qt, X11 or desktop framework dependency. The active W graphics
line is SIS-GRAPH; the installed package is discovered from the actual Buildroot
configuration, not assumed from the published historical branch.

## Prerequisites / safety

- Python 3.11+ and Git; existing Buildroot 2026.08.1 output configured by W.
- W must have its pinned Foundation submodule initialized, with the tracked files clean.
- Use the same configured output and toolchain. The build command delegates the
  existing W configuration gate to `scripts/native-w-build.sh` or, for `graph`,
  `scripts/graph-live-build.sh` with the existing `.comos-graph-profile` pin.
- Do not run `run` while another Buildroot process is using that output. The tool
  locks its own invocations only; it cannot exclude external make processes.
- Build only as a normal user. No root, no clean/dirclean, no automatic flash.
- A package rebuild updates the build/target staging tree, not a running system.
  `assemble` is the existing W build integration step (may rebuild dependencies
  and regenerate the full image). Runtime package activation is not yet implemented.

## First read-only audit (on the host, when files are stable)

```sh
W=/absolute/path/to/SIS-COMOS-W
FOUNDATION=/absolute/path/to/SIS-COMOS
BR=/absolute/path/to/buildroot-2026.08.1
OUT=/absolute/path/to/the/current/live/output
BUILD="$FOUNDATION/build-system/comos-build"
python3 "$BUILD" inventory --workspace "$W" --buildroot "$BR" --output "$OUT"
python3 "$BUILD" status --workspace "$W" --buildroot "$BR" --output "$OUT"
```

`inventory` reports active package symbols, direct recipe matches, legacy Qt
symbols and exact `sis-graph` recipe matches. It is not a dependency closure or
runtime verification. Historical files may still mention Qt; inspect the active
profiles, package dependencies, startup scripts and tests rather than deleting
all historical references. If the active W configuration enables Qt, resolve the
source policy and use a freshly configured output when necessary; do not mutate
an output during compilation.

## Plan and run a selective package build

After confirming the exact enabled package and recipe in inventory (example
`sis-graph`, not a requirement in the tool itself):

```sh
python3 "$BUILD" plan --workspace "$W" --buildroot "$BR" --output "$OUT" \
  --profile graph --component package --package sis-graph --jobs 8
# ONLY after the other build is complete, and with the Foundation pin matching:
python3 "$BUILD" run --workspace "$W" --buildroot "$BR" --output "$OUT" \
  --profile graph --component package --package sis-graph --jobs 8 --exclusive-output
```

For a kernel use `--component kernel`; for integration use `--component assemble`.
Use `--operation reinstall` or `reconfigure` as appropriate for a package. An
explicit `--source-dir` can point to a source directory inside the pinned
workspace; review the recipe and Buildroot override behavior first. Rebuild
operations do not guarantee ABI correctness if dependencies changed. Each run
writes its elapsed time, output, exit code and changed stamp files under
`$OUT/comos-build-evidence/`. Stamps are evidence of Buildroot operations, not
proof of every compiler invocation. If the Foundation commit changes, the old
output may be rejected by W's pin/fingerprint checks; use its supported migration
or a separate configured output rather than bypassing the gate.

## GRUB-only deployment

`comos-deploy` is host-only, restricted to the existing three-partition COMOS-W
GPT USB layout, with explicit ESP mount and validated root/data PARTUUIDs. It
never mounts/unmounts, partitions, formats, writes a raw disk or installs a new
kernel. The tool edits only supported COMOS GRUB entries in `EFI/BOOT/grub.cfg`;
other formats fail closed. The current config and proposed config must pass
`grub2-script-check` or `grub-script-check` before writes. Host backups must be on
another filesystem. Plan and apply are separate. Use a verified backup of the
USB before testing; FAT is not a transactional filesystem across power loss.

```sh
DEPLOY="$FOUNDATION/build-system/comos-deploy"
ESP=/absolute/path/to/the/explicitly/mounted/comos/efi
python3 "$DEPLOY" inspect --esp "$ESP"
python3 "$DEPLOY" plan --esp "$ESP" --entry 0 --graphics compatibility --console local > "$HOME/comos-boot-plan.json"
cat "$HOME/comos-boot-plan.json"
# Only after reviewing the diff, with this USB ESP mounted writable and its
# root/data partitions unmounted. Run with the minimum permissions needed.
mkdir -p "$HOME/comos-boot-backups"
python3 "$DEPLOY" apply --plan "$HOME/comos-boot-plan.json" --backup-dir "$HOME/comos-boot-backups"
```

To roll back, use the returned transaction.json path with `plan-rollback --esp
"$ESP" --transaction PATH`, review the resulting JSON, then use `apply` again.
A previous boot menu entry is retained; it may or may not be functional. No claim
of automatic boot health monitoring or crash-safe FAT transaction is made.

## Tests

```sh
python3 -B build-system/tests/test_incremental.py
```

Host-only tests cover plan generation, package inventory, ESP policy, GRUB
editing, stale plans, fallback entries, backup location and simulated file
application/rollback. They do not prove real FAT/USB writes, compilation of
SIS-GRAPH, boot success, or the W integration against the unpublished graph
branch. No device writes occur in the tests.

## Next increments

1. Reconcile the current W graph branch with its remote and pin this Foundation
   only after review. Measure build vs assembly vs deploy. Validate W script and
   config gates against its actual local source.
2. Validate boot-only deployment on disposable USB with the current image.
3. Implement generic signed component manifests using existing COMOS-PKG; build
   an explicit, ABI-gated activation/rollback transaction, with /data kept noexec.
4. Test SIS-GRAPH activation on W, then shared services on S. No uncontrolled
   full-root persistent OverlayFS. No dependency on SIS-FABRIC for this stage.

## GRAPH integration (alpha.2)

The graph profile uses its own fixed output directory, hostname, Foundation
stamp and config gate. Qt capability-only Kconfig symbols are not installed
packages. Active Qt or X11 selections are rejected. The existing GRAPH output
may predate the RAM-boot change to the shared post-image script: this version
refuses that mixed assembly when the old BusyBox fragment is still configured.
Use the W session-only candidate experiment to test scripts independently.
The tools can be run from an independent Foundation worktree without changing
the W submodule pin; the configured output must still match the pinned sources.
Do not update the pin solely to run these host tools.
