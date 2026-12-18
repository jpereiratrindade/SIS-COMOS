# SIS-COMOS_CAVEMAN_PKG_EXP01 — QEMU acceptance

Result: **PASS**, 2026-12-18. See `summary.json`, individual logs and `serial.log`.

Exact signed archive SHA-256:
`d24c7eb1326380bf03f226be65c5c8c2fa4d765e0a3dbe237ff548f053a2ca0b`.
Official public key pin:
`4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5`.
Source root artifact SHA-256:
`4bc6b184c9d2f0495f5562b512128f22022e978a776988aae27d9cefa9610610`,
matched to the existing repository integration receipt before use.

## Acceptance

- Installed COMOS-PKG verified exact archive, signed manifest and payload under the pinned official Ed25519 public key.
- Installation/activation ran as operator UID 1001; native Python CLI executed through generation export.
- RAW output matched input byte for byte. TECH transcript matched expected compact output, preserving command/error/path. Both reported LLM=BYPASSED; Ollama and llama-cli were absent.
- Modified payload refused with `payload SHA-256 mismatch`; modified signature refused with `Ed25519 signature verification failed`. Failed installs left status unchanged.
- Deactivation removed export; rollback restored active Caveman generation; explicit rollback restored initial baseline active set.
- Real official CDK and nano packages were installed before trial, verified again afterward, and both executed successfully.
- Entire guest root block partition SHA-256 matched before/after. Root remained mounted ext4 ro; attempted write failed.
- Clean guest poweroff; disposable disk/firmware/data removed. Original package and source root hash rechecked unchanged.

## Fixture and limits

QEMU/KVM x86_64, UEFI, kernel 6.18.7, Python 3.14.8, network disabled (`-nic none`). Root copied from local COMOS-S repository integration artifact; test-only root password/data UUIDs/dev-area configuration changed in disposable copy before boot. Development store used tmpfs mounted at /opt/comos-dev. This proves package lifecycle during one boot, not persistence across reboot or physical acceptance. Baseline packages were fixture installations, not a copy of the physical server store.

Installed CLI used its Python/OpenSSL verification path; separate Rust comos-pkg-verify executable was absent. Boot log includes existing server policy refusal (`Unknown or missing policy fields`); network/service acceptance is outside this offline package test. No product files were changed to accommodate it.

No connection or modification to 10.163.80.169, no publication, no private signing key read/copied/transferred. Only pinned public key and existing signed archives entered VM. Three earlier harness attempts are preserved under ignored build/pkg-caveman-exp01/attempt-*; setup failure and overly strict harness assertions were corrected before complete successful run. Product code was unchanged.

`acceptance.py` records exact harness. It expects this evidence directory and local artifacts; preserve existing evidence before any rerun. `qemu-command.json` records command with now-deleted temporary paths.
