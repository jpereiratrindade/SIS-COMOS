# SIS-COMOS

**Simples, leve, imutável e verificável. Continuidade científica e de engenharia.**

SIS-COMOS é uma árvore `br2-external` do Buildroot para compor sistemas Linux
com raiz somente leitura, dados persistentes e ferramentas de desenvolvimento
nativas. **COMOS-S** é o perfil de servidor headless; **COMOS-W** é a camada
opcional de estação de trabalho, com Wayland/DRM/KMS e SIS-GRAPH.

Este repositório é [jpereiratrindade/SIS-COMOS](https://github.com/jpereiratrindade/SIS-COMOS).
A base Buildroot está fixada em **2026.08.1**. Código próprio usa GPL-3.0-only;
componentes externos preservam suas licenças. Veja [LICENSE](LICENSE).

## Estado e limites

- COMOS-S EXP02 funciona no servidor `10.163.80.169`: boot UEFI, raiz RO,
  `/data` persistente e noexec, `/opt/comos-dev` persistente e executável,
  SSH/SFTP por chave e toolchain nativo.
- COMOS-PKG oferece o repositório de pacotes assinados em `http://10.163.80.169:8080`.
  Cliente padrão e serviço iniciado no boot validados no hardware após reboot.
- Papéis `admin/dev/normal`, operação contínua e boot A/B têm evidências em QEMU;
  aplicação integral desses pilares no hardware continua pendente.
- Compilação nativa do comos-core foi validada no servidor. Uma reconstrução
  completa do próprio SO dentro do servidor ainda não foi aceita.

Plano e fronteiras atuais: [PROJECT.md](PROJECT.md).
Resultados: [checkpoint dos cinco pilares](development/evidence/COMOS-5P-2026-12-17/README.md).
Aceitação virtual, instalação em mídia e aceitação física são registradas separadamente.

## COMOS-PKG

O catálogo oficial começa vazio, aguardando o primeiro componente aprovado.
Nano e CDK usados na validação ficam preservados como experimentais, fora da
área HTTP. Pacotes já instalados continuam disponíveis no store do operador.
O catálogo é acessível pela LAN:

- [Catálogo](http://10.163.80.169:8080/index.json)
- [Saúde do repositório](http://10.163.80.169:8080/healthz)

O cliente confere assinatura Ed25519, SHA-256, ABI/arquitetura/papel e fechamento
ELF/GLIBC. Instalações usam gerações; ativação é explícita. O transporte HTTP
fica limitado às redes administrativas autorizadas pelo firewall. A confiança
na chave é fixada fora do download do catálogo.

No COMOS, com store inicializado e chave oficial conferida:

```sh
comos-pkg repo-list http://10.163.80.169:8080
comos-pkg status
comos-pkg generations
```

Use armazenamento privado em volume executável. Não execute operações de
pacotes do usuário com sudo. A chave oficial pode ser adicionada a um store já
inicializado sem substituir chaves ou gerações anteriores:

```sh
comos-pkg trust-add \
  --key /etc/comos/trust/packages/comos-official-exp01.pub.pem \
  --signer comos-official-exp01 \
  --sha256 4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5
```

Operação, confiança e diagnóstico: [guia COMOS-PKG](docs/comos/server/COMOS-PKG-OPERATIONS.md).
Evidência física: [integração persistente](development/evidence/COMOS-PKG-PERSIST-2026-12-17/README.md).

Estrutura e primeira publicação: [repositório oficial no 169](docs/comos/server/COMOS-PKG-REPOSITORY.md).

## Organização

| Caminho | Função |
|---|---|
| `configs/comos_s_*` | Perfis Buildroot do servidor |
| `board/comos-s-physical/`, `board/comos-s-development/` | Boot, raiz protegida e política operacional |
| `foundation/` | Contratos, partes verificáveis, pacotes e ferramentas nativas |
| `contracts/server-*-parts.json` | Entradas, dependências e artefatos declarados |
| `package/comos-*` | Integração dos componentes próprios no Buildroot |
| `tests/comos/`, `tests/e2e/` | Regressões e infraestrutura de aceitação |
| `development/evidence/` | Resultados e limites de cada experimento |

## Desenvolvimento e validação

Comece pelo [perfil físico COMOS-S](docs/comos/server/COMOS-S-EXP01.md),
[EXP02](docs/comos/server/COMOS-S-EXP02.md) e
[contrato do motor de construção](docs/comos/server/ADR-001-contract-engine.md).
Antes de continuar um build, confira identidade do perfil, recibos, configuração
efetiva e artefatos existentes. Não reutilize caches entre perfis sem admissão.

Regressões de fonte, sem construir uma imagem ou escrever em discos:

```sh
python3 -B scripts/test-comos-s-exp02.py --evidence build/checks-local-01
python3 -B tests/comos/pkg-admission-test.py
python3 -B tests/comos/pkg-repo-test.py
python3 -B tests/comos/pkg-trust-test.py
python3 -B tests/comos/pkg-repository-layout-test.py
python3 -B tests/e2e/run_e2e.py --selftest
```

O diretório de evidências deve ser novo. Autotestes da infraestrutura E2E não
representam cobertura completa dos cenários de sistema. Builds de imagem e
ensaios físicos têm etapas próprias. Segredos, chaves privadas, snapshots da
raiz e imagens ficam fora do Git.

## Histórico

SIS-COMOS deriva de trabalho anterior neste checkout. O texto original está
preservado em [README histórico do ELO-OS](README-ELO-OS-HISTORY.md), com links
e evidências da época. Perfis e diretórios legados permanecem para rastreabilidade;
o README histórico não descreve o estado atual do SIS-COMOS.
