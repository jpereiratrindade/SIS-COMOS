# SIS-COMOS Shared Operational Foundation (`comos.foundation.v1`)

Independente de perfil gráfico ou ambiente de virtualização, este diretório provê a fundação operacional compartilhável entre `COMOS-W` (QEMU e Live UEFI) e `COMOS-S`.

## Contratos implementados

### 1. Perfil declarativo (`/etc/comos/profile.conf`)

Arquivo `KEY=VALUE` de propriedade `0:0`, lido sem `eval` ou execução de shell:

- `COMOS_PROFILE`: identificador do perfil (`comos-w-qemu`, `comos-w-live-uefi`, `comos-s-*`)
- `COMOS_ROLE`: `workstation` ou `server`
- `COMOS_STORAGE_MODE`:
  - `virtio-dedicated`: bancada VM offline exclusivamente (`COMOS_DATA_DEVICE=/dev/vdb`)
  - `partuuid-explicit`: hardware físico / Live UEFI; exige `PARTUUID` explícito (via kernel cmdline `comos.data_partuuid` ou `COMOS_DATA_PARTUUID`) e **nunca** busca partições arbitrárias por label
- `COMOS_DATA_DEVICE`: dispositivo de bloco esperado no modo `virtio-dedicated`
- `COMOS_DATA_PARTUUID`: `PARTUUID` opcional fixado no perfil
- `COMOS_DATA_FS_UUID`: UUID opcional do filesystem EXT4 para dupla verificação
- `COMOS_DATA_LABEL`: label esperada (`COMOS_W_DATA`)
- `COMOS_DATA_MARKER`: conteúdo esperado de `.comos-w-layout` (`COMOS_W_DATA_V1`)
- `COMOS_DATA_VOLATILE_FALLBACK`: `yes` (apenas sessão Live RO sem `PARTUUID` informado) ou `no` (falha fechada)
- `COMOS_ALLOW_PASSWORDLESS_ROOT`: `yes` (apenas VM offline) ou `no`

### 2. Estado de armazenamento (`comos.storage.state.v1` em `/run/comos/storage.state`)

Gravado atomicamente com `fsync`. Chaves fixas:

- `SCHEMA=comos.storage.state.v1`
- `STATE=READY|VOLATILE|UNAVAILABLE`
- `CAUSE=<codigo-explicito>`
- `PROFILE=<COMOS_PROFILE>`
- `DEVICE=<dispositivo|tmpfs|none>`
- `PARTUUID=<uuid|none>`
- `FS_UUID=<uuid|none>`
- `MOUNT_OPTS=<opcoes|none>`

Invariantes do volume persistente (`/data`):
- Montagem: `ext4`, `rw,nosuid,nodev,noexec`
- Raiz `/data`: `0:0` modo `0755`
- Marcador `/data/.comos-w-layout`: arquivo regular (não symlink), 16 bytes exatos (`COMOS_W_DATA_V1\n`)
- Diretório Workstation `/data/workstation`: `1000:1000` modo `0700` (não symlink)
- Diretório de identidade `/data/identity`: `0:0` modo `0755` (não symlink)
- Nunca executa `mkfs` no boot; qualquer violação desmonta e falha fechado (`UNAVAILABLE`).
- Migração: alterações de layout exigem novo marcador (`COMOS_W_DATA_V2`) e migração explícita offline.

### 3. Identidade do nó (`comos.identity.state.v1` em `/run/comos/identity.state`)

- `SCHEMA=comos.identity.state.v1`
- `STATE=READY|EPHEMERAL|UNAVAILABLE`
- `SCOPE=persistent|ephemeral|none`
- `NODE_ID=<32-hex-minusculos|none>`
- `CAUSE=<codigo-explicito>`

Em armazenamento `READY`, persiste `/data/identity/node.id` (`0:0`, `0644`, 33 bytes = 32 hex minúsculos + `\n`), gerado uma única vez por instalação a partir de `/proc/sys/kernel/random/uuid`. Se corrompido, falha fechado sem sobrescrever. Compatível com o campo `node_id` de `comos.node.snapshot.v1`.

### 4. Área executável de desenvolvimento (`comos.devarea.state.v1` em `/run/comos/devarea.state`)

Separada do rootfs protegido (`ro`) e dos dados de usuário (`/data` com `noexec`):
- Montada em `/opt/comos-dev` por `/usr/sbin/comos-devarea-mount` (via `comos.dev_partuuid=<UUID>`, `/etc/comos/devarea.conf` ou `/dev/vdc` em VM).
- Opções: `ext4`, `rw,nosuid,nodev` (permite execução controlada sem `suid`/`dev`, sem `mkfs` automático no boot e sem colisão com `/` ou `/data`).
- Layout: `.comos-dev-layout` (arquivo regular 18 bytes `COMOS_DEV_AREA_V1\n`), `/opt/comos-dev` (`0:0:755`), `/opt/comos-dev/projects` (`1000:1000:700`), `/opt/comos-dev/toolchains` (`0:0:755`).

## Consumo pelo `COMOS-S`

O perfil Server pode invocar `board/comos-common/install-foundation.sh "$TARGET" "<perfil>"` no seu `post-build.sh` após prover `/etc/comos/profile.conf`.


## Canonical ownership
This directory lives in SIS-COMOS. The Workstation consumes a pinned Git submodule.
The `server` profile uses `COMOS_S_DATA`, `.comos-s-layout`, `COMOS_S_DATA_V1` and `/data/server`; the existing workstation v1 marker and paths are retained. The profile's dedicated account is UID/GID 1000 in both initial single-operator profiles, not a multi-user server policy. Storage is inspected RO/noload before writable mount. The old ELO_DATA layout is not accepted by the new S profile; migrate offline or create a new VM image. Graphical seat is owned only by W.
