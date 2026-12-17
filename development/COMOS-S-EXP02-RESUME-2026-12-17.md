# COMOS-S EXP02 — ponto de retomada

2026-12-17. Não repetir a construção completa. Nenhum disco físico foi escrito.
Este registro complementa `docs/comos/server/COMOS-S-EXP02.md` e as evidências.

## Fontes e acesso

- Branch: `experiment/comos-s-exp01`; origin SIS-COMOS no GitHub.
- Workstation: `/run/media/jpereiratrindade/labeco10T/dev/cpp/SIS-COMOS`.
- Alvo: `ssh 10.163.80.169`, usuário jpereiratrindade, Fedora 42 ainda ativo.
- Checkout do alvo: `/home/jpereiratrindade/dev/cpp/SIS-COMOS`.
- Staging privado do alvo: `/home/jpereiratrindade/comos-staging/exp02`.
- Credenciais, host key e console hash ficam em entradas ignoradas pelo Git;
  não imprimir nem adicionar ao repositório. Não atualizar memórias pessoais.

## O que já está comprovado

- Partes da imagem admitidas com fechamento ELF e recibos, kernel USB importado
  por SHA fixo. Cache principal: `output/comos-s-development-exp02` no alvo.
- UEFI/GRUB real sob KVM no próprio 169, raiz RO, dados noexec e dev executável.
- SSH por chave, sudo, DHCP/DNS/HTTPS, Git clone HTTPS e SFTP com readback.
- CMake/C++20/CTest e fonte real comos-core C++17 com warnings como erros.
- Reboot mudou boot_id; identidade e três hashes persistiram; programas e HTTPS
  voltaram a funcionar. Evidência: `uefi-vm-02/acceptance.json`.
- Entrada de recuperação normal: root RO, sem data/dev/SSH. Evidência serial
  e falha esperada de SSH em `recovery-vm-01/`.
- Fonte: 126 testes aprovados e uma omissão (125 contabilizados no runner anterior
  mais duas regressões de mídia); oito testes de instalação repetidos na correção CRC.

## Bloqueio encontrado e correção preparada

Mídia offline 01 falhou por `tar -z` ausente no BusyBox; corrigido para gunzip
por pipe. Mídia 02 fez boot e extraiu o bundle em RAM, mas o preflight encontrou
`ModuleNotFoundError: No module named 'zlib'`. Ela **não está liberada para
instalação**. O instalador só precisava do CRC32: fonte mudou para `binascii`,
que existe no alvo. Importação e geração GPT da fonte corrigida passaram no
Python mínimo do COMOS. A mensagem READY agora exige preflight bem-sucedido.
Falta incorporar essa correção em uma nova imagem/mídia e repetir o preflight.

## Preservação fora do disco escolhido

- Backup privado da mídia 02 na workstation:
  `build/comos-s-exp02-offline-media-02/`. GPT e todos os intervalos/componentes
  foram conferidos por SHA-256; recibo `independent-backup-verification.json`.
  É backup de geração recusada, não autorização de instalação.
- Original conhecido de recuperação: `output/comos-s-usb-test-exp01/images/`
  na workstation, incluindo comos-s-disk.img e checksums.
- Staging do 169 fica no disco escolhido para substituir Fedora. Preservar a
  futura mídia aceita fora desse disco antes de qualquer instalação física.

## Continuação incremental

Rotina versionada: `scripts/comos-s-resume-exp02.sh`. No alvo, o lançador
privado é `~/comos-staging/exp02/resume-exp02.sh`.
Consultar `resume-exp02-status.txt`, `resume-exp02.log` e `pgrep -af resume-exp02`
antes de iniciá-la de novo. Ela deve continuar após desconexão SSH, parar na
primeira falha e nunca escrever dispositivo físico.

1. Encerrar somente VMs próprias por QMP; preservar overlays e suas bases.
2. Guardar geração anterior em diretório próprio, sem tocar no kernel fixado.
3. Admitir a parte image novamente, usando as bases verificadas existentes.
4. Gerar `offline-media-03` em arquivo e iniciar `offline-vm-03`, com segundo
   disco virtual vazio que simula modelo/serial/capacidade do destino.
5. Exigir BUNDLE_VERIFIED e READY sem Traceback; preflight é somente leitura.
   Isso não equivale a instalar no disco virtual nem à aceitação física.
6. Copiar e verificar a nova mídia fora do disco do 169. Registrar resultados.

Ambiente de construção já preparado (sem instalar RPMs no Fedora):

```sh
cd ~/dev/cpp/SIS-COMOS
export PATH="$HOME/comos-staging/exp02/build-host-root/usr/bin:$HOME/comos-staging/exp02/host-tools:$PATH"
export BISON_PKGDATADIR="$HOME/comos-staging/exp02/build-host-root/usr/share/bison"
python3 -B scripts/comos-s-development plan
```

Não alterar fontes enquanto uma parte estiver executando: o motor recusa
mudança de inventário durante execução. Não reconfigurar o output existente.

## Limite físico

Destino interno escolhido: serial WD-WCC4J0YLSAV2, atualmente com Fedora.
Outro disco WD-WCC4J3SY1695 fica excluído. Escolha anterior autorizou planejamento,
explicitamente sem formatação nessa etapa. Apresentar candidato aceito e obter
autorização concreta antes da escrita offline. Não instalar sobre Fedora montado.
Pendrive Kingston observado na workstation: serial 0026185AA717F1B1D755D172,
15.472.047.104 bytes. Reidentificar local e conteúdo antes de qualquer regravação;
nome /dev/sdX e estado de partições podem mudar. Nenhuma regravação foi feita.
