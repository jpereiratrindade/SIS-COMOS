# COMOS-S-EXP01 — fundação operacional e primeiro perfil físico

Data: 2026-12-16. Base: SIS-COMOS `a24c5f8`, branch de trabalho
`experiment/comos-s-exp01`. Estado: **implementação candidata com evidências de
host e boot UEFI virtual offline; sem aceitação física**. Não é uma distribuição pronta para
produção nem um servidor físico demonstrado.

A constituição [FOUNDATION](../FOUNDATION.md) continua normativa. O perfil
QEMU offline permanece integralmente preservado. COMOS-W, seu gitlink, seu pin
e seus artefatos não são modificados por este experimento.

## Responsabilidades e estado

| Responsabilidade | Implementação deste incremento | Evidência disponível | Gate ainda aberto |
|---|---|---|---|
| Motor comum | Contrato v2, DAG, fontes, invalidação, operações declaradas, recibos e integridade | Testes positivos/negativos de host | Construção real por partes demonstrada; ampliar cobertura operacional |
| Compatibilidade W | Adaptador v1 preservado byte a byte, API e CLI mantidas | Contrato real copiado como fixture e regressões v1 | Validação de novas versões pela equipe W, sem avançar pin aqui |
| Boot UEFI | GRUB x86_64 EFI, GPT/ESP, root EXT4 RO, console serial/local | Kconfig efetivo, imagem construída, OVMF/TCG e KVM sem monitor | Boot físico e cadeia autenticada |
| Recuperação | Entrada de boot sem rede e sem montagem de dados | Entrada de recuperação selecionada no GRUB/OVMF, estado RECOVERY e root RO | Mídia independente e retorno a versão anterior |
| Hardware | Drivers Ethernet/SATA/NVMe/USB/virtio declarados; inventário `comos-core` | Inventário nativo no host; fragmentos declarados | Kconfig efetivo do novo kernel e hardware real |
| Rede | DHCP opt-in, interface+MAC, firewall com negação padrão, lease validado | Política e reconexão simuladas; nft real em namespace descartável | DHCP, perda/reconexão e alcance no guest |
| SSH | Chaves Ed25519, sem root remoto/senhas/forwarding, CIDRs aprovados | Validação de pré-requisitos e `sshd -T` no host | sshd alvo, acesso válido e recusas reais |
| Administração local | Operador próprio; preparo opcional de hash privado para console | Login virtual aceito/recusado, UID 1001, hash privado somente no rootfs de teste | Console físico e delegação privilegiada |
| Identidade/autoridade | UIDs 1000 dados, 1001 operador, 1002 computação; host key persistente exigida | Contratos, política e caminhos protegidos | Provar identidades, negações e reinício no alvo |
| Base protegida | Root RO, sem remount RW e sem credenciais padrão | Kconfig e receitas | Tentativa real de escrita e cadeia de boot autenticada |
| Armazenamento | PARTUUID+FS UUID selados, sem seleção automática/formatação/fallback volátil | Recusa de IDs ausentes/alterados/duplicados; testes comuns | Discos virtuais autorizados, persistência, ENOSPC, corrupção e corte abrupto |
| Serviços nativos | Serviço inicial qualificado `comos-core inventory`, UID 1002, timeout e rlimits | Falha visível e recusa de comandos não qualificados | Execução alvo, supervisão persistente e cgroups efetivos |
| Observabilidade | Estado explícito em /run, syslog rotativo e tmpfs limitado | Instalação/política de host | Logs em execução, exportação persistente autorizada e recuperação |
| Pacotes | COMOS-PKG local não root, assinaturas e papéis existentes | Regressões de fonte/contratos/verificação | Instalar/remover pacote SIS real no alvo |
| Desenvolvimento | COMOS-CDK e área executável separada; nenhum disco dev selecionado no boot físico | Regressões CDK existentes | Provisionar área autorizada e executar programa SIS real |
| Atualização/reversão | Verificação Ed25519, staging durável, seleção/reversão **de candidato** | Assinaturas reais, corrupção e interrupção de cópia injetada | Ativação de boot, rollback do SO, migração de estado e recuperação após energia |

A matriz legível por máquina está em [operational-matrix.json](operational-matrix.json).
“Implementado”, “testado no host” e “aceito em execução” não são equivalentes.
Nenhum gate virtual/físico foi promovido pela presença de testes de host.

## Contrato de construção

[server-physical-parts.json](../../../contracts/server-physical-parts.json)
consome o motor comum [part_contracts.py](../../../foundation/python/part_contracts.py).
As partes são `base-packages`, `kernel`, `foundation`, `operational-config`,
`initialization` e `image`. Cada uma declara fontes, dependências, operações,
artefatos, autoridade, falha, recuperação e critérios de aceitação.

O motor comum não conhece GRAPH, nomes de aplicações ou comandos de servidor.
O contrato declara os alvos make e os verificadores. O contrato v1 mantém seu
adaptador histórico, sem uma migração silenciosa do consumidor. A API antiga de
planejamento `build_state.plan` também é compatibilidade v1; o v2 usa apenas suas
primitivas de inventário/hash/recibo.

A identidade vincula perfil, defconfig, configuração efetiva, receitas, motor,
árvore de fontes do Buildroot e, após construção, artefatos de toolchain. Fontes
incluem conteúdo, modo, links e remoções rastreadas. Recibos de dependências e
artefatos são verificados transitivamente. Um arquivo sem recibo não é admitido
por simplesmente existir. Mudança de fronteira preserva o output e pede outro.

O esquema formal está em [parts-v2.schema.json](../../../contracts/parts-v2.schema.json);
o motor valida a estrutura sem depender de bibliotecas adicionais.

Os alvos make declarados podem construir dependências. A lista de alvos solicitada
não prova seletividade: logs e alterações de stamps são registrados. A composição usa `isolated_target`: copia o target de pacotes para uma área
privada e passa `BASE_TARGET_DIR` explicitamente ao Buildroot. Recusa alteração
do target original, mudança de dependências ou instalação de pacote alvo não
declarado durante a finalização; conserva cópia, logs e stamps para inspeção.
A primeira construção real por partes e composição isolada foi demonstrada no
incremento USB de 2026-12-16; consultar suas evidências separadas.

A parte de
pacotes-base e a finalização de imagem exigem `--allow-broad-build` e autorização
humana prévia. Essa opção não é autorização automática. A construção inicial foi posteriormente autorizada e executada para o teste USB,
em `output/comos-s-usb-test-exp01`, preservando os outputs anteriores.

```sh
scripts/comos-s-cache-audit.py                 # leitura do cache offline
scripts/comos-s-physical plan                 # sem build
scripts/comos-s-physical configure            # somente Kconfig, em output novo
scripts/comos-s-physical run operational-config
scripts/comos-s-physical run initialization
scripts/comos-s-physical verify operational-config
scripts/test-comos-s-exp01.py                 # testes de host
```

Os dois `run` acima só preparam arquivos TAR determinísticos no output privado;
não instalam no rootfs e não ativam serviços. Depois de alterar a fronteira ou o
motor, um recibo configurado anterior pode ser recusado: isso não autoriza apagar
ou reconciliar automaticamente o cache. Os outputs de configuração intermediários
foram preservados em `build/comos-s-physical-config-attempt-*`.

## Configuração operacional autorizada

O perfil padrão não autoriza nenhuma interface ou disco de dados. Não tem chaves,
senhas padrão, host key compartilhada nem serviço SSH automaticamente inicializado.
Os scripts upstream de SSH/nftables são removidos apenas do TARGET_DIR candidato.
O firewall do perfil controla sua própria tabela, sem `flush ruleset`.

[comos-s-provision.py](../../../scripts/comos-s-provision.py) prepara um overlay
privado em `build/provisioning/NOME`. Exige política válida; SSH exige chaves
públicas e os dois UUIDs de armazenamento. Hash de senha local é opcional e só é
lido de arquivo externo privado. A preparação não altera o defconfig nem instala
esse overlay: sua inclusão deverá ser explícita em uma configuração revisada.
Nenhum segredo é fornecido ou versionado por este experimento.

A host key SSH precisa existir, com propriedade root e modo 0600, em
`/data/identity/ssh/ssh_host_ed25519_key`, em volume previamente autorizado. Não é
gerada implicitamente no boot. A ausência de dados deixa SSH indisponível;
rede sem SSH só pode existir se autorizada separadamente. O operador não recebe
root, autoridade de job ou permissão de atualização por ser operador.

No perfil físico, parâmetros de kernel não podem substituir os UUIDs selados no
perfil. A recuperação não monta dados nem inicia rede. Não há particionador,
formatador ou instalador físico neste fluxo. A proteção RO não constitui
Secure Boot, dm-verity ou autenticação da imagem.

## Atualização e recuperação: limite deliberado

`comos-system-generation` verifica manifestos Ed25519 com a raiz de confiança
externa em `/etc/comos/trust/system.pub`. O armazenamento de gerações precisa
existir como diretório privado autorizado. O init só prepara os diretórios fixos
de operador, jobs, estado, gerações e identidade depois de validar os dois UUIDs
e montar o volume autorizado; dados existentes com dono/modo incompatível são
recusados, sem reparo ou chown implícito. A cópia é verificada de
novo, sincronizada e publicada sem sobrescrever uma geração anterior.

`select-candidate` e `rollback-candidate` alteram somente metadados de staging.
**Não alteram GRUB, slot de boot ou sistema em execução.** O esquema de estado é
comparado; migrações incompatíveis são recusadas. Ativação transacional, boot
health, versão anterior independente e ensaio de restauração permanecem requisitos
abertos. Falha de fsync após rename significa durabilidade incerta, não rollback
comprovado. Uma geração anterior não substitui backup independente.

## Sequência de trabalho e aceitação

1. **C0 — Contratos/host:** revisar este incremento, executar regressões, comprovar
   preservação do QEMU/W e manter os gates de autoridade. Evidências em
   [COMOS-S-EXP01](../../../development/evidence/COMOS-S-EXP01/README.md).
2. **C1 — Primeira imagem:** autorizar explicitamente a construção necessária em
   output novo. O cache offline tem divergências de EFI, drivers, nftables, SSH,
   usuários e composição; não será promovido ao novo perfil. Reutilizar downloads
   e fontes verificados não equivale a reutilizar binários incompatíveis.
3. **V0 — UEFI sem monitor:** executar o runner offline
   [comos-s-virtual-test.py](../../../scripts/comos-s-virtual-test.py) com OVMF.
   Ele exige recibo válido da imagem, usa snapshot, vars privadas, `-nic none`
   e não usa boot direto de kernel. Chegar a login não aprova os demais gates.
4. **V1 — Operação virtual:** rede privada isolada, leases reais, reconexão,
   autenticação correta/incorreta, root/senhas/forwarding recusados, console local,
   dados autorizados/ausentes/duplicados, UUID errado, serviço falho, ENOSPC,
   reboot e corte abrupto. Registrar comandos, logs e hashes antes/depois.
5. **V2 — Ciclo de vida:** implementar e ensaiar ativação de geração/rollback,
   migração, restauração independente, pacotes/CDK e programa SIS versionado.
6. **P0 — Aceitação física:** inventário do equipamento, autorização de mídia e
   discos, plano de retorno, rede institucional aprovada, boot e todos os gates
   operacionais repetidos. A autorização posterior cobre substituir o Kingston para
   teste, após UEFI virtual; não cobre discos internos nem rede institucional.

O [incremento USB](USB-TEST-2026-12-16.md) registra a autorização posterior,
a construção inicial e os resultados virtuais de boot normal/recuperação.

A execução virtual de rede ainda precisa de harness de integração próprio; os
mocks de lease e o teste real de nft no host não o substituem. Da mesma forma,
interrupção injetada de cópia não é corte de energia de um filesystem em execução.

**Simples e leve. Sempre pronto. Sempre incompleto.**
