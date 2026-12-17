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
