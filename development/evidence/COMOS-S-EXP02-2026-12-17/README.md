# EXP02 — preparação e ensaios no 10.163.80.169

Data: 2026-12-17. Máquina executava Fedora 42. **COMOS não instalado.**

- `target-inventory.json`: coletado no alvo por `comos-s-inventory.py`, leitura.
- `install-plan.json`: destino pelo serial WD-WCC4J0YLSAV2; outro disco excluído.
  Proposta apenas, sem particionamento, formatação ou implantação.
- `checks-01/`: primeira regressão completa deste incremento, no alvo.
  112 testes contabilizados: uma omissão de namespace; sete erros por ausência
  do comando OpenSSL no Fedora. Resumo original conservado como `failed`.
- `system-generations-rerun.log`: sete testes de assinatura repetidos no alvo
  com OpenSSL 3.6.5 do COMOS via seu loader/bibliotecas. Todos passaram.
  Resultado combinado: **111 aprovados, uma omissão**, duas verificações shell
  adicionais sem falhas. Não equivale a aprovação operacional do COMOS.
- `checks-commit/`: regressão da fonte candidata ao commit, em clone isolado no
  169: **125 testes contabilizados, 124 aprovados e uma omissão**, mais duas
  verificações shell. Todos os comandos retornaram zero. Inclui instalador de
  arquivo/GPT, política de desenvolvimento e observação de processos. Não
  executa escrita física nem comprova boot da imagem EXP02.
- `native-sdk-candidate.json`: SDK preparado no 169, origem igual ao inventário
  da toolchain existente da imagem USB; sem instalação/ativação.
- `native-sdk-packaged-probe.log`: C++20 e fonte real do comos-core compilados e
  executados no 169, em chroot de userspace COMOS e kernel Fedora.
- `native-sdk-qualified-probe.log`: repetição com candidato cuja origem foi
  conferida byte a byte pelo inventário de arquivos/modos/links.

O SDK, cópia de userspace e logs completos de preparação ficam em
`/home/jpereiratrindade/comos-staging/exp02` no alvo. Não são meio de recuperação
independente: ficam no mesmo disco escolhido para futura substituição do Fedora.
Preservar fontes/artefatos fora desse disco antes da instalação é gate obrigatório.

Pendrive previamente aceito não foi regravado. Nenhum disco interno, serviço de
rede ou regra de firewall do host foi alterado. Boot físico USB bem-sucedido
continua sendo relato do mantenedor; não foi repetido nesta sessão.

## Construção e ensaio UEFI desta continuação

- `checks-build-fixes/`: regressões repetidas no 169, 124 aprovadas e uma omissão.
- `installation-manifest.json`: componentes da geração admitida, não contém
  chaves privadas nem credencial de console. Imagens privadas permanecem fora do Git.
- `uefi-vm-02/`: lançamento, serial, CMake/CTest, SFTP e comparação antes/depois
  do reboot. `acceptance.json` qualifica somente execução virtual.
- `native-cmake.log` conserva a falha anterior causada pela remoção dos módulos;
  `native-cmake-02.log` registra a execução corrigida.
- `native-source-build.log`: clone e build real passaram; comando de auditoria
  seguinte usou expansão de chaves não suportada pelo shell BusyBox. Verificações
  foram corrigidas e registradas em `before-reboot.log` e `after-reboot.log`.

Mídia offline e recuperação ainda em ensaio no momento deste registro.
Nenhum disco físico nem pendrive foi regravado.

- `offline-media-regression.log`: duas regressões adicionais de GPT passaram
  no 169; total combinado de fonte: **126 aprovadas, uma omissão**.
- `offline-media-01/`: primeira mídia iniciou por UEFI em recuperação sem rede
  e montou o bundle somente leitura, mas extração falhou: BusyBox tar não tem
  `-z`. Helper corrigido para gunzip + tar por pipe; correção ainda exige novo
  ensaio. Nenhuma instalação foi executada automaticamente.

## Ponto de retomada e segunda mídia

- `recovery-vm-01/`: recuperação UEFI normal sem volumes persistentes ou SSH.
- `offline-media-02/`: bundle extraído e verificado em RAM; preflight recusado
  por zlib ausente no Python mínimo. Fonte corrigida para binascii, validada
  no COMOS (`native-crc-fixed.log`) e em oito regressões de instalação.
- `independent-backup-verification.json`: GPT/componentes da mídia 02 conferidos
  na workstation. Cópia recusada preservada para diagnóstico, sem promoção.
- Retomada: `development/COMOS-S-EXP02-RESUME-2026-12-17.md`.
