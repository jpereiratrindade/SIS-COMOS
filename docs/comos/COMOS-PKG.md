# COMOS-PKG — Arquitetura de Pacotes e Extensões do SIS-COMOS

**Componente:** `COMOS-PKG` (compartilhado entre `COMOS-S` e `COMOS-W`, incorporando os invariantes do `SIS-COMOS-PKG_v0.1.0-alpha.1.patch`)

**Lema:** Simples e leve. Sempre pronto. Sempre incompleto.

---

## 1. Avaliação de mecanismos maduros

Antes de definir o `COMOS-PKG`, foram avaliadas alternativas existentes frente às restrições do SIS-COMOS:

- **Buildroot (mantido para a fundação do sistema-base):** excelente para gerar o kernel, libc e imagem raiz `ro` auditável e reproduzível; inadequado como gerenciador de extensões pós-instalação no target (não possui gerenciamento transacional de pacotes em execução e não oferece `gcc`/`rustc`/`ninja` no target na versão `2026.08.1`).
- **APK (Alpine):** interface simples, metadados explícitos, operação local sem daemon permanente.
- **FreeBSD (`pkg` / base-vs-ports):** separação clara entre sistema-base e software adicional.
- **Nix (store imutável + gerações):** versões coexistentes (`store/<nome>-<versao>-<sha12>/`) e diretório de geração (`generations/<N>/`) trocado atomicamente pelo symlink `current`. Não se copia o resolvedor geral nem se introduz daemon permanente neste estágio.
- **`opkg` / `dpkg` / `rpm`:** não adotados como núcleo porque incentivam mutação direta da raiz (`/usr`, `/etc`), dependem de scripts `preinst`/`postinst` executados como `root` e dificultam rollback atômico sem snapshots de filesystem.
- **Criptografia madura reutilizada:** assinaturas **Ed25519** via `openssl pkeyutl -rawin` (validando prefixo DER de 44 bytes `302a300506032b6570032100` e assinatura exata de 64 bytes) e integridade **SHA-256** — nenhuma criptografia própria.
- **TUF (The Update Framework):** previsto antes de qualquer distribuição em rede para expiração de metadados, rotação/revogação de chaves e proteção contra rollback/freeze remoto.
- **RAUC ou equivalente:** previsto para atualização A/B atômica do sistema-base fora do escopo do `COMOS-PKG`.

---

## 2. Separação em três camadas

| Camada | Localização | Política de escrita/execução | Atualização / Ciclo |
|---|---|---|---|
| **1. Sistema-base** | `/` (`rootfs`) | Somente leitura (`ro`) | Imagem versionada Buildroot (futuro A/B assinado / RAUC) |
| **2. Extensões e SDK (`COMOS-PKG`)** | `/opt/comos-pkg` (ou `COMOS_PKG_ROOT`) | Store imutável + gerações atômicas (`nosuid,nodev`) | `comos-pkg init / install / activate / verify-installed / rollback` |
| **3. Dados e Projetos** | `/data` (`noexec`) e `/opt/comos-dev` (`nosuid,nodev`) | Estado pessoal separado; projetos de usuário | Git, Makefiles, `Cargo.toml`, `pyproject.toml` locais |

A instalação de compiladores, ferramentas, aplicações ou kernels SIS **não exige** reconstruir a imagem-base nem tornar `/` gravável.

---

## 3. Contratos, verificação e fronteira Rust

1. **Formato de pacote (`.comos-pkg.tar`):** arquivo tar contendo estritamente três membros regulares:
   - `manifest.json` (`comos.pkg.manifest.v1`, `<= 64 KiB`)
   - `manifest.sig` (exatos 64 bytes de assinatura Ed25519 sobre `manifest.json`)
   - `payload.tar.gz` (árvore regular limpa: sem symlinks, hardlinks, dispositivos, `setuid`/`setgid`, `..`, entradas não declaradas ou colisões arquivo/diretório)
2. **Conjunto fechado de 14 campos e zero scripts:** `schema`, `name`, `version`, `arch`, `abi`, `role`, `category`, `license`, `payload_sha256`, `payload_bytes`, `signer`, `dependencies` (`[]` obrigatório na v1), `files` (1..=128 objetos `{path, size, sha256, executable}`), `exports`. Qualquer campo extra (`postinst`, `preinst`, etc.) ou chave JSON duplicada é recusado.
3. **Invariantes de categoria e ABI:**
   - Categorias permitidas: `cdk`, `tool`, `kernel-sis`, `app`, `runtime`, `intelligence`, `model`, `dataset`.
   - Pacotes `model` e `dataset` **proíbem** arquivos com `executable: true`.
   - `abi`, `arch` (`x86_64` ou `noarch`) e `role` (`shared`, `workstation`, `server`) verificados contra o store alvo.
   - Nota: na v1, `abi` é etiqueta declarativa do operador, ainda não detector ELF/GLIBC.
4. **Fronteira em Rust (`tools/comos-pkg-verify.rs`):** `#![forbid(unsafe_code)]`, zero dependências externas; valida sintaxe JSON estrita, inventário `files`, `dependencies: []`, colisões de caminho, não-executabilidade de `model`/`dataset`, `exports` e `generation.json` (`1..=128`).
5. **Verificação contínua e rollback append-only:**
   - Reemissão da mesma `(name, version)` com manifesto diferente é recusada.
   - `verify_installed` reverifica assinatura Ed25519, manifesto e SHA-256/permissões (`0444`/`0555`) de todos os arquivos no store antes de qualquer ativação, rollback ou relatório de status.
   - `rollback` cria uma **nova geração `N+1`** restaurando o conjunto de pacotes da geração alvo, preservando o histórico completo (`<= 128` gerações) e trocando `current` atomicamente.
6. **Operação offline e namespace textual:** `comos-pkg repo-index <dir>` valida pacotes locais e gera `index.json` (`comos.pkg.index.v1`); `native_bridge.py` expõe `/pkg`, `/pkg/installed` e `/pkg/generations` como observação somente leitura.

---

## 4. Limites de segurança explícitos

- Gerenciador local sem `root` (operações de store recusam `geteuid() == 0`). Não constitui fronteira contra um atacante com o mesmo UID ou contra `root`.
- Assinatura Ed25519 prova origem em relação à chave fixada em `init`/`trust/`, não inocuidade do código instalado.
- Permissões `0444`/`0555` evitam alterações ordinárias no store, mas o proprietário do UID ainda pode modificá-las; a verificação detecta corrupção antes da ativação, mas não elimina TOCTOU durante execução futura.
- Não há ainda prova de resistência a perda de energia em EXT4 físico convidado, GC de store, resolvedor de dependências transitivas ou TUF remoto.

---

## 5. Primeiro conjunto funcional: COMOS Development Kit (`comos-cdk-core`)

`scripts/comos-pkg-build-cdk.sh` constrói e assina o pacote `comos-cdk-core` (`role: shared`, `category: cdk`), exportando `bin/comos-cdk-ext` e demonstrando inicialização com chave fixada, instalação verificada, atualização entre versões, detecção de corrupção em disco, desativação e rollback append-only entre gerações sem reiniciar ou tocar na raiz `ro`.
