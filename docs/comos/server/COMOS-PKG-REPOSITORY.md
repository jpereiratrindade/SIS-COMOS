# Repositório oficial COMOS-PKG no 169

O 169 é servidor e, inicialmente, seu único cliente. HTTP GET/HEAD entrega
catálogo e arquivos para o `comos-pkg`. Não há endpoint de instalação remota,
MCP, interface gráfica ou upload HTTP. A instalação acontece no cliente.

O catálogo oficial começa vazio. Nano e o CDK do ensaio anterior são evidências
experimentais, preservadas fora da árvore publicada. Pacotes já instalados e
suas gerações continuam intactos. A ausência de pacotes não é falha do serviço.

## Diretórios

| Caminho no 169 | Papel | Escrita |
|---|---|---|
| `/opt/comos-dev/projects/` | Fontes e projetos existentes/futuros | operator |
| `/opt/comos-dev/pkg-build/` | Builds e montagem de futuros pacotes | operator, privado |
| `/data/pkg-repo-staging/incoming/` | Candidatos recebidos; nunca servidos | operator, privado |
| `/data/pkg-repo-staging/validated/` | Candidatos conferidos antes de publicar | administração, privado |
| `/data/pkg-repo/` | Catálogo oficial, pacotes aprovados e chaves públicas | administração; serviço somente leitura |
| `/data/pkg-repo-experimental/exp01/` | Cópia integral do repositório de ensaio, com índice e hashes originais | administração |
| `/data/pkg-repo-admin/` | Recibo da organização e índice anterior | administração, privado |
| `/data/operator/.config/comos-pkg/repository.env` | URL local, URL LAN e referência à chave pública | operator, privado |

`/data` é noexec: não compilar/executar ali. Build e execução ficam em
`/opt/comos-dev`. Não colocar fontes, saídas de build, chaves privadas ou staging
em `/data/pkg-repo`. O servidor atende uma lista restrita de caminhos, sem servir
os diretórios irmãos nem oferecer listagem de diretórios.

A árvore Git SIS-COMOS guarda ferramentas, contratos, testes e documentação.
Arquivos de desenvolvimento de futuros projetos podem ter repositórios próprios;
a área HTTP de pacotes não é um servidor Git.

## Consumir no próprio 169

Como `operator`, sem sudo:

```sh
. /data/operator/.config/comos-pkg/repository.env
comos-pkg repo-list "$COMOS_PKG_REPO_URL"
comos-pkg status
```

URL local: `http://127.0.0.1:8080`. URL LAN: `http://10.163.80.169:8080`.
`repo-list` retorna `packages: []` enquanto não houver publicação oficial.
O arquivo `.env` é lido explicitamente pelo shell; o cliente nativo ainda não
possui seleção automática de repositórios nem os comandos `search`/`info`.

A chave oficial já está fixada no store atual. Para outro store inicializado,
confira a impressão digital por canal confiável e use `trust-add` conforme o
[guia de operação](COMOS-PKG-OPERATIONS.md). Configurar URL não concede confiança.
O store privado do operador continua em `/opt/comos-dev/packages/user-store`.

## Regra para a primeira publicação

1. Desenvolver o componente em projeto com fonte e revisão identificáveis.
2. Construir/testar em `/opt/comos-dev/pkg-build/<componente>/`; registrar origem,
   licença, versão, arquitetura, ABI/papel e dependências.
3. Montar o payload e conferir fechamento ELF/GLIBC contra o COMOS de destino.
4. Produzir o arquivo assinado fora da árvore servida. Chaves privadas permanecem
   fora do serviço HTTP; nenhuma chave privada foi criada ou enviada para esta organização.
5. Receber o candidato em `incoming`; a administração copia para sua área
   privada e verifica assinatura, manifesto, hashes e compatibilidade nessa cópia.
6. Validar instalação, execução e retorno de geração em ambiente descartável
   antes de admitir a publicação oficial. Não usar o store ativo como sandbox.
7. Preservar a versão publicada: mesmo nome+versão com manifesto diferente é
   recusado. A versão deve incluir revisão do empacotamento quando necessário;
   não confundir revisão COMOS com versão do projeto original.
8. Publicar arquivos completos antes do novo índice. Gerar/verificar o catálogo
   em uma área privada e trocar `index.json` atomicamente no mesmo filesystem.
   Registrar hashes e manter backup antes da publicação.
9. Validar fetch, instalação e ativação pelo cliente configurado. Remover versões
   antigas exige política explícita de retenção; nunca substituir silenciosamente.

Esse fluxo é a política da primeira entrega. Uma ferramenta transacional de
publicação e convenção definitiva de revisão ainda precisam ser implementadas
antes do primeiro pacote oficial. Não existe publicação automática habilitada.
As primitivas `pack`, `verify`, `repo-index` e `install-remote` já existem; não se
deve rodar `repo-index` diretamente na árvore servida enquanto candidatos não
aprovados estiverem nela. Nada foi publicado apenas para preencher o catálogo.

## Organização e recuperação

`scripts/comos-pkg-repository-layout.py` exige administração, raiz RO, volumes
persistentes montados e SHA-256 do índice observado. Antes de esvaziar o catálogo,
copia e confere todo o repositório experimental. Em falha de remoção/publicação,
tenta restaurar os arquivos e índice anteriores. Uma execução repetida concluída
preserva o catálogo atual, inclusive futuras publicações.

O recibo fica em `/data/pkg-repo-admin/layout.json`. `publication_enabled:false`
indica ausência de fluxo automático de publicação; o serviço de download segue
ativo. O índice anterior fica também em `index-before.json`.

Para recuperação administrativa do estado experimental, primeiro pare o serviço,
preserve a árvore oficial corrente, confira hashes do arquivo experimental e
restaure a cópia completa; depois inicie e teste o serviço. Não restaure o ensaio
sobre futuras publicações oficiais. A cópia local no mesmo disco protege contra
esta reorganização, mas não é backup contra falha do disco. Catálogo e arquivos
experimentais também foram preservados na estação de desenvolvimento; backups
periódicos e restauração em outro disco ainda precisam de política operacional.
