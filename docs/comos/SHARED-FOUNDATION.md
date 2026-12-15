# SIS-COMOS shared foundation

SIS-COMOS is the sole source for operational storage/identity, COMOS-PKG/CDK, and shared contracts. COMOS-W consumes an exact Git commit. Existing ELO/OS and COMOS profiles remain as historical recovery builds.

The new `comos_s_qemu_x86_64_defconfig` is an offline server profile. `comoss` is the dedicated development UID/GID 1000; root serial is VM-only. No GUI, remote service, multi-user isolation or physical installer is admitted here.

`foundation/tools` contains common CLIs/Rust sources; Python modules live in `foundation/python` and are installed under `/usr/lib/comos`. Rust is a host check, not a mandatory target security boundary. COMOS-PKG remains local and non-root.

Changes to the common source are made in SIS-COMOS first, then the W gitlink is advanced after joint tests. No source copies in W.
