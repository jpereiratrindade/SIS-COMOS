# Organização do repositório COMOS-PKG — 2026-12-17

PASS para organização inicial; catálogo oficial intencionalmente vazio.
Serviço existente no 169 preservado, sem reboot físico nem atualização da raiz.

- `layout-unit.log`: 4 testes de preservação de arquivos, recusa de drift/symlink,
  restauração após falha e repetição que preserva futuras publicações.
- `qemu-01/summary.json`: artefato de raiz já aceito, organização em volumes
  descartáveis, catálogo oficial vazio após reboot e CDK instalado ainda funcional.
  O ensaio reutiliza o harness de manutenção da etapa anterior; não implica nova
  atualização da raiz física. `qemu-01/layout.json` registra o resultado na VM.
- `backup-receipt.json`: hashes dos dois arquivos, índice e chave pública copiados
  e conferidos na estação em `build/comos-pkg-layout-01/repository-experiment`.
  Os binários ficam fora do Git. Nenhuma chave privada foi copiada ao servidor.
- `physical-layout.json`: estrutura aplicada e experimento arquivado integralmente
  em `/data/pkg-repo-experimental/exp01`. SHA do índice anterior fixado antes da
  execução; cópia local no servidor conferida antes de mudar o catálogo servido.
- `deployed-tool.json`: SHA do script transferido, conferido antes da execução.
- `physical-verification.json`: arquivos experimentais conferem; UID/permissões
  dos diretórios; processo com UID 1000 lê o índice, não escreve no repositório e
  não lê staging privado/admin. Rotas de arquivos experimentais e áreas privadas
  não são atendidas pelo HTTP. Sem diretórios de fonte/build servidos.
- `physical-client.log`: shell carrega `repository.env`; cliente nativo consulta
  loopback e retorna lista vazia; Nano e CDK instalados executam normalmente.
- `packages-before.json` / `packages-after.json`: status idêntico, geração 3 e
  pacotes ativos preservados. Não foi criado pacote, assinatura ou nova geração.
- `physical-before.json` / `physical-after.json`: mesma GPT/geometria dos dois
  discos e mesmo boot ID. Raiz continua RO e volumes persistentes montados.
- `index-before.json` / `index-after.json`: catálogo do ensaio preservado como
  evidência; oficial passou a `packages: []`. `health.json`: serviço saudável com
  `package_count: 0`; catálogo também consultado pela LAN após aplicar.

Cliente ainda recebe URL explicitamente. `repository.env` é configuração lida
pelo shell, não suporte novo do CLI à seleção automática. O serviço e seu init
não foram alterados. GET/HEAD continuam o protocolo de distribuição existente;
publicação exige administração separada. Sem interface gráfica, MCP ou REST de
instalação remota. A página `/` continua sem implementação, fora deste escopo.

Não se trata de aceitação do primeiro pacote oficial, publisher transacional,
recuperação de disco ou conclusão dos cinco pilares. Backups periódicos e revisão
definitiva de empacotamento continuam pendentes. O Nano experimental não será
republicado silenciosamente sob a mesma identificação.

[Diretórios e fluxo](../../../docs/comos/server/COMOS-PKG-REPOSITORY.md).
`SHA256SUMS` fixa todos os arquivos deste checkpoint, exceto ele próprio.
