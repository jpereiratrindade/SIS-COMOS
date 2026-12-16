# COMOS-S-EXP01 — evidências de desenvolvimento

2026-12-16. Candidato na branch `experiment/comos-s-exp01`, derivado de `a24c5f8`.
Este registro não declara aceite virtual, físico ou release operacional.

## Resultado atual

- `host-checks-final/summary.json`: regressões de host e seus logs completos.
  Um probe de namespace sem privilégio é ignorado; o mesmo teste passa quando
  executado explicitamente em namespace de usuário/mount/PID descartável.
- `schema-validation.json`: validação do contrato por JSON Schema no host.
- `configure-server-base.log`: Kconfig real do novo perfil, com base Linux própria.
  Só o pequeno utilitário C de Kconfig é compilado; nenhum pacote, kernel ou imagem
  Buildroot é construído. Configuração efetiva é comparada ao defconfig.
- `operational-config-final-execution.json` e `initialization-execution.json`:
  staging real, sem make, sem alteração de stamps; arquivos ainda não instalados.
- `parts-plan-final.json`: as duas partes de staging são reutilizáveis. Pacotes,
  kernel, fundação alvo e imagem não têm recibos de construção aceitos.
- `offline-cache-audit.json`: divergências efetivas do cache QEMU, que não foi
  admitido para o novo perfil. Os hashes vinculam kernel/rootfs inspecionados.
- `preservation.json`, `offline-baseline.sha256`, `workstation-before.txt` e
  `workstation-after.txt`: fontes offline, HEAD/gitlink/status de W preservados.
  Nenhuma operação de build, composição ou artefato foi solicitada no checkout W.
- `broad-build-refusal.json`: pedido sem autorização de construção ampla recusado
  antes de iniciar make. Isso é evidência de recusa, não de construção.
- `uefi-validation-gate.json`: runner recusa ausência de imagem compatível.
  **Nenhuma VM COMOS-S física candidata foi inicializada neste incremento.**

Os testes nft usam o binário real do host em namespace de rede descartável.
`sshd -T` valida a política efetiva do binário do host sem abrir listener. Nenhum
desses testes demonstra o kernel ou sshd alvo, nem autenticação remota real.

As assinaturas Ed25519 são verificadas com chaves efêmeras reais dos testes;
interrupção de cópia e falta de espaço são injetadas. Seleção/reversão é apenas
metadado de staging. Não há ativação de boot, rollback do SO ou corte real de
energia comprovados.

## Histórico e localização

`host-checks-increment01`, `host-checks-increment02` e `host-checks` preservam
passagens anteriores. Os registros `*-increment01.json` são históricos, não
recibos correntes. O estágio operacional também teve uma revisão posterior,
registrada em `operational-config-final-execution.json` e no plano final.

Outputs de configuração intermediários foram movidos, sem apagá-los, para
`build/comos-s-physical-config-attempt-01` até `-05`. Recibos antigos conservam os
caminhos absolutos que tinham quando foram produzidos; não devem ser reinterpretados
como recibos do output atual. O primeiro staging corresponde ao output preservado
em `build/comos-s-physical-config-attempt-03`.

`source-sha256.json` identifica o conjunto final de fontes/documentação, além do
commit-base. `SHA256SUMS` verifica os próprios registros de evidência; hashes não
constituem assinatura, prova de boot ou aceitação de hardware.

Não houve gravação de mídia, particionamento/formatação, serviço na rede
institucional, atualização de pin W, reconstrução integral, merge ou publicação.

## Próximo gate

Revisar o incremento e autorizar explicitamente a primeira construção do perfil
em output independente. Depois, executar OVMF/headless, rede virtual isolada,
SSH real, armazenamento autorizado, serviços, persistência, recuperação,
atualização/reversão do SO e programas SIS antes de considerar hardware físico.
