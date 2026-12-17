# COMOS-S-EXP02 — instalação física e desenvolvimento nativo

2026-12-17. Estado: **imagem admitida; boot UEFI, desenvolvimento nativo e
persistência após reboot verificados em VM no PC de teste. COMOS ainda não
instalado no disco interno**. Sucede EXP01 sem substituir suas evidências.

## Destino e intenção

O mantenedor solicitou COMOS-S funcional no `10.163.80.169`: instalação interna,
LAN e internet, acesso administrativo, persistência, desenvolvimento nativo e
status pelo terminal. Interface gráfica fica para depois. Código e ensaios deste
incremento estão em `/home/jpereiratrindade/dev/cpp/SIS-COMOS` nessa máquina.

SSH confirmou Fedora 42, UEFI, Intel i5-3470, quatro CPUs, aproximadamente 16 GiB
RAM e Ethernet Intel 82579LM, MAC `0c:54:a5:bd:15:07`. Nome observado no Fedora:
`enp0s25`; não presumir que o COMOS atribuirá esse mesmo nome. O endereço atual
é DHCP: reter `10.163.80.169` requer confirmar reserva/configuração da rede.

O mantenedor escolheu **o disco atualmente usado pelo Fedora** e declarou que
não há dados a preservar nele:

| Papel | Identificação observada |
|---|---|
| Destino planejado | WDC WD10EURX-63UY4Y0, serial `WD-WCC4J0YLSAV2`, 1.000.204.886.016 bytes, atualmente `/dev/sdb` |
| Fora da instalação | WDC WD10EURX-63C57Y0, serial `WD-WCC4J3SY1695`, ext4 `labeco003`, atualmente `/dev/sda` |

Identificar novamente pelo **serial, modelo e capacidade**, não pelo nome sdX.
A pergunta respondida definiu planejamento, explicitamente sem formatação nesta
etapa. Nenhum disco foi formatado; Fedora permanece ativo. SSH atual não tem
sudo sem senha. Instalação do destino em uso exige execução offline, com
administração local e mídia de recuperação disponível.

## Entregas implementadas

- `scripts/comos-s-inventory.py`: inventário JSON somente leitura, executado no
  169, sem montar discos, conceder autoridade ou alterar a rede.
- `scripts/comos-s-install-plan.py`: proposta vinculada ao inventário e serial,
  UUIDs novos, alinhamento e exclusão explícita do outro disco. **É planejador,
  não instalador**. Não abre dispositivos e não gera comandos de formatação.
- Runtime de rede: DNS IPv4 do DHCP validado antes das alterações; arquivo de
  resolver publicado atomicamente em `/run/resolv.conf`, com raiz RO. Lease e
  estado de inicialização ficam separados: uma renovação não é perdida quando
  o processo de inicialização publica seu estado.
- SSH: subsistema SFTP interno declarado para transferência de arquivos por
  clientes modernos. Autenticação por chave e restrições existentes preservadas.
- `comos-status`: endereços/rotas observados, resolver, capacidade, ferramentas
  e estado registrado do servidor, com observação somente leitura de PID/processo.
  Registro de inicialização permanece separado da observação atual.
- `comos-cdk status`: não cria workspace; diferencia C de C++, ferramentas
  ausentes/inexecutáveis e pré-requisitos. Não afirma self-hosting por encontrar
  executáveis ou conseguir consultar versões.
- `scripts/comos-s-native-sdk.py`: preparação de SDK independente, sem instalação,
  com inventário de origem/payload, recusa de sobrescrita, links externos e
  arquivos privilegiados. Conserva headers, objetos de inicialização e arquivos
  estáticos em sysroot próprio, fora da finalização de rootfs do Buildroot.

## Layout proposto

Quatro partições mantêm a separação já exigida pela fundação. Tamanhos ainda são
planejamento, registrados em `install-plan.json`:

| Partição | Tamanho | Uso |
|---|---|---|
| ESP | 512 MiB | UEFI |
| Sistema | 4 GiB | Raiz versionada RO |
| Dados | 32 GiB | `/data`, rw/nosuid/nodev/noexec |
| Desenvolvimento | Restante, com reserva final para GPT | `/opt/comos-dev`, rw/nosuid/nodev, execução autorizada |

O candidato sela UUIDs no perfil, GRUB e contrato. O perfil de desenvolvimento
usa operador UID/GID 1001, HOME em `/data/operator` e projetos executáveis em
`/opt/comos-dev/projects`. O helper compartilhado conserva UID 1000 por padrão;
o novo perfil seleciona explicitamente 1001. Não há migração automática do EXP01.

## Candidato implementado; aceitação física pendente

- `comos_s_development_x86_64_defconfig` e pacote `comos-development`: Git/HTTPS,
  curl, certificados, Make, CMake/CTest, SDK separado e Python do perfil base.
  O hook conserva o binário CMake e seus módulos normalmente removidos pelo
  Buildroot. Kernel é importado da imagem USB já existente, por SHA-256 fixo.
- `comos-s-development-inputs.py`: sela plano, rede/MAC, chave pública do operador,
  identidade SSH do host e credencial de console em entradas privadas ignoradas
  pelo Git. Não ativa rede nem escreve disco.
- Perfil administrativo de bancada: operador pode executar sudo sem senha;
  SSH root permanece desabilitado. Essa autoridade é explícita e difere do EXP01.
- `comos-s-compose-installation.py`: prepara componentes, manifestos e imagem
  esparsa em arquivo, com ESP, sistema RO, dados e desenvolvimento separados.
  A imagem lógica tem capacidade do disco escolhido. Integridade cobre GPT e
  intervalos de todos os componentes; não há hash integral da imagem de 1 TB.
- `comos-s-install.py`: criação/verificação em arquivo e implementação de
  instalação offline. Escrita física exige manifesto fixado por hash, serial
  explicitamente autorizado, identidade fresca e recusa de montagens, swap,
  holders ou geometria incompatível. Código físico não foi executado.
- `comos-s-development-vm.py`: ensaio UEFI/KVM com overlay qcow2, rede de usuário,
  SSH encaminhado e modos normal/recuperação. Ainda sem aceitação de boot.
- `comos-development-check`: programa C++20 via CMake/CTest, executado pelo
  operador em volume autorizado; recibo não declara persistência após reboot.

As partes da imagem foram admitidas no 169. A primeira tentativa de admissão
recusou um alias de ferramenta; a seguinte detectou sanitização de RPATH do host.
O pipeline agora finaliza ferramentas host antes de registrar seus hashes,
incluindo construção explícita de host-patchelf. Importação do kernel aceita
somente uma cópia existente byte a byte igual ao SHA fixado, sem sobrescrevê-la.

Primeiro boot virtual revelou que a limpeza geral do Buildroot remove também
arquivos `.cmake`. O post-build restaura os dados completos do CMake a partir da
árvore de pacotes verificada para a composição descartável, após essa limpeza.
A árvore de dados integra o recibo da base; o cache original não é finalizado.

A geração corrigida passou por UEFI/GRUB, DHCP/DNS/HTTPS, SSH por chave, sudo,
SFTP, clone HTTPS do SIS-COMOS, CMake/C++20/CTest e compilação da fonte real
comos-core com warnings como erros. Reboot mudou boot_id e preservou identidade,
fontes, recibo e arquivo transferido; programas e HTTPS funcionaram novamente.
Isso é execução COMOS sob KVM, sem aceitação do hardware instalado.

`comos_s_installer_tools_x86_64_defconfig` e contrato separado fornecem lsblk,
blkid, e2fsck e resize2fs com fechamento ELF verificado. O compositor offline
prepara **somente arquivo** de mídia: três partições (ESP, sistema de recuperação
e bundle comprimido). O disco interno conserva o plano de quatro partições.
O helper offline extrai o bundle verificado em RAM, inspeciona o destino e não
instala automaticamente. Escrita exige ação local explícita e serial repetido.
Primeiro boot da mídia chegou à recuperação, mas tar sem `-z` impediu extração.
Helper foi corrigido para gunzip + tar por pipe. Segunda mídia extraiu o
bundle em RAM, mas preflight encontrou zlib ausente no Python mínimo. CRC32
foi migrado para binascii e validado no COMOS; nova composição ainda pendente.
A mídia não substitui o pendrive previamente aceito nesta etapa.

## SDK: ensaio real no 169

Buildroot local documenta que não fornece compilador nativo para o alvo.
O SDK Bootlin x86-64/glibc 2025.08-1 já usado no COMOS contém GCC/G++ 14.3,
binutils, headers e sysroot. Foi preparado como componente separado.
Wrappers de construção foram substituídos por links aos compiladores reais na
**cópia candidata**; wrappers públicos `gcc`, `g++`, `cc`, `c++` e binutils
resolvem a localização relativa e limitam o caminho de bibliotecas ao SDK.

Inventário SHA-256 da origem, igual na workstation e na cópia do 169:

`46e834f21f2fc4c37b2a57d7f7dcc508d602ed5f49bb5a35eb1dfaeea5b57555`

No 169, em user namespace + chroot de ensaio com userspace do COMOS:

1. G++ compilou programa C++20 e o executável imprimiu confirmação.
2. G++ compilou o `package/comos-core/src/comos.cpp` real, C++17, otimização e
   warnings como erros; o executável retornou inventário.

Esse ensaio usa **kernel Fedora**, sem boot COMOS e sem montar dados reais. Não
prova persistência entre boots, suporte C++26 integral, compilação de todo COMOS
ou aceitação de instalação. O bundle preparado está no 169 em
`~/comos-staging/exp02/native-sdk-candidate`; não está instalado no sistema.

## Evidências e reprodução

[Evidências deste incremento](../../../development/evidence/COMOS-S-EXP02-2026-12-17/README.md).
Preparação e regressões no Fedora do alvo não substituem execução do sistema
instalado. Nenhum teste configura serviços ou altera firewall da rede do host;
o ensaio nft usa namespace descartável.

No checkout do 169:

```sh
python3 -B scripts/comos-s-inventory.py > /caminho/novo/inventory.json
python3 -B scripts/comos-s-install-plan.py \
  --inventory /caminho/novo/inventory.json \
  --destination-serial WD-WCC4J0YLSAV2 > /caminho/novo/plan.json
python3 -B scripts/test-comos-s-exp02.py --evidence /caminho/novo/checks
```

Regressões de assinatura exigem comando OpenSSL. Esse binário falta no Fedora
atual do alvo; o rerun usou OpenSSL 3.6.5 e loader/bibliotecas do userspace COMOS,
através de helper privado de ensaio, sem instalar pacote no host. Falha inicial
e resolução foram conservadas. Rust não mudou e não foi ensaiado no alvo.

## Trabalho necessário para instalação funcional

1. Validar a entrada de recuperação da imagem normal e o boot da mídia offline,
   com bundle em RAM e preflight sobre destino virtual.
2. Preservar candidato e recuperação fora do disco escolhido para instalação.
3. Preparar mídia offline e recuperação independente do disco de destino;
   apresentar candidato e procedimento concreto antes da aprovação da escrita.
4. Executar instalação offline autorizada; retirar pendrive e provar boot
   interno, conectividade e desenvolvimento nativo com dados persistidos.

Critério de saída: o 169 participa de seu desenvolvimento sem Fedora ou
container como requisito operacional. Gates ainda abertos permanecem abertos;
esta preparação não declara imagem instalável nem atualização transacional pronta.
