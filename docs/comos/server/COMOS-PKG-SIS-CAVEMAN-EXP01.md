# SIS-CAVEMAN — first official application candidate

Status: recipe and host trial, not physical acceptance or publication.
SIS-COMOS baseline: experiment/comos-s-exp01 at
44b7be42babec842c72d5adcfc18afb5c98328b8.
SIS-CAVEMAN source: 720ee5a69e1096844c659671da62afd4e7c619e1.

## Scope

* Proposed package: sis-caveman, version 0.1.0-comos.1 (packaging revision).
* Category app, arch noarch, role shared, ABI comos-abi-1, GPL-3.0-only.
* Export bin/sis-caveman, license and provenance.
* Only committed CLI engine files are included. No GTK4/Wayland, benchmark
  results, weights, caches, credentials, services, installation hooks or ELF.
* v1 requires dependencies: []. System Python >= 3.10 is an explicit
  runtime prerequisite. Inference additionally needs Ollama with a model or
  llama-cli with GGUF; clipboard optionally needs wl-clipboard. The package
  does not provide those runtimes. RAW and deterministic transcript
  processing work without an inference engine. Existing engine fallback
  behavior is preserved; do not mistake a fallback for successful inference.
* The wrapper follows the generation export to its actual store object
  instead of relying on the repository layout or Bash. --comos-runtime
  reports executable discovery; it does not establish model availability.
* The 512 MiB package limit precludes bundling these multi-GB models in this
  format. Packaging desktop/model distribution is a separate experiment.

## Recipe (Fedora checkout or COMOS development area)

Use the COMOS server branch, a clean reviewable source revision, and an
output parent in an executable development area; no writes to the installed
root or published repository. From SIS-COMOS:

```sh
python3 -B tests/comos/pkg-stage-caveman-test.py
CAVEMAN="$(realpath ../SIS-CAVEMAN)"
REV=720ee5a69e1096844c659671da62afd4e7c619e1
BASE="$PWD/build/pkg-caveman-exp01"
mkdir -p "$BASE"
python3 -B scripts/comos-pkg-stage-caveman.py \
  --source "$CAVEMAN" --revision "$REV" \
  --version 0.1.0-comos.1 --out "$BASE/candidate"
python3 -B foundation/tools/comos-pkg --role server admit-check "$BASE/candidate/payload"
```

The script reads exact regular Git blobs, not the working tree. It rejects
missing/mismatched GPL text, moving refs, pre-existing candidate paths, and
versions containing '+' (v1 store IDs cannot contain '+'). The payload
contains source and signed provenance; manifest metadata is completed by
comos-pkg pack. The build output is not a Git deliverable.

## Gates before production signature and publication

1. Check actual server baseline (read-only commands):
   ssh operator@10.163.80.169; uname -m; python3 --version;
   command -v comos-pkg; comos-pkg status;
   comos-pkg repo-list http://127.0.0.1:8080;
   command -v ollama; command -v llama-cli.
   Inspect actual root/data/dev mounts, do not repartition or remount.
2. For lab testing use a private executable test store and new disposable
   signer; do not reuse official signer ID for a different key. Stage in
   a different path with --signer caveman-lab. Pack, verify, activate,
   run RAW and TECH, deactivate and rollback; verify the source hash.
   Repeat against disposable QEMU sourced from the accepted COMOS-S baseline.
   Enable model inference only if a functioning runtime is actually available.
3. Re-stage with official signer ID and byte-identical source after approval.
   Sign on the trusted workstation using the existing private official key
   (locate it locally; never transfer it to 169, commit it or print it).
   Example, after setting OFFICIAL_KEY to the existing private key path:

```sh
test -f "$OFFICIAL_KEY" &&
python3 -B foundation/tools/comos-pkg --role server pack \
  --manifest "$BASE/candidate/manifest.json" \
  --src "$BASE/candidate/payload" --key "$OFFICIAL_KEY" \
  --out "$BASE/sis-caveman-0.1.0-comos.1.comos-pkg.tar"
```

4. Test the exact signed archive with the pinned official public key in
   an isolated store on QEMU, test integrity refusal (tampered archive),
   activation, execution and rollback. Preserve evidence and archive hash.
   Then transfer just the signed archive to operator-owned incoming:
   /data/pkg-repo-staging/incoming/. No private signing key goes to 169.
5. Implement/review the administrative transactional publisher specified in
   COMOS-PKG-REPOSITORY.md before official admission. Reverify candidate
   in admin-owned validated copy, preserve current index and archive hashes,
   refuse replacing name+version, build index in private staging, publish
   archive completely before atomic index switch on the same filesystem.
   Do not run repo-index on the served tree containing unapproved candidates.
   No root or boot modification, no sudo package install.
6. Once published and verified, as operator use:
   comos-pkg install-remote http://127.0.0.1:8080 sis-caveman --version 0.1.0-comos.1 --activate
   /opt/comos-dev/packages/user-store/current/bin/sis-caveman --comos-runtime
   printf '  Olá COMOS!\n' | /opt/comos-dev/packages/user-store/current/bin/sis-caveman --raw --stats
   comos-pkg generations
   Record the actual store path from status if different. Rollback only to a
   reviewed prior generation; it changes the active set for the entire store.

## Evidence boundary

Host trial used the actual pkg_manager and elf_closure from the COMOS commit,
an isolated user store, and a disposable key. The two CLI blobs and GPL file
were verified against the final Caveman GitHub revision; a local fixture Git
commit held those exact bytes for assembly. Admission returned zero ELF.
Pack/signature verification/install/activation, byte-identical RAW,
deterministic TECH and deactivate/rollback were exercised. This is not the
actual official signed artifact, Rust verifier execution, QEMU, physical
test, model inference, GTK4 acceptance or publication. No 169 mutation was
performed. Do not claim the catalog contains the package until verified.
