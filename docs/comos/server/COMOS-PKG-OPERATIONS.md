# COMOS-PKG — acesso e operação do repositório

Servidor: `10.163.80.169`. Catálogo visual: `http://10.163.80.169:8080/`.
Índice para CLI: `http://10.163.80.169:8080/index.json`.
O repositório atende GET/HEAD; publicação exige administração local. Pacotes
têm assinatura Ed25519 e hashes; o índice HTTP não é uma autoridade de confiança.

## Cliente padrão

No COMOS, como usuário comum com armazenamento de desenvolvimento autorizado:

```sh
comos-pkg repo-list http://10.163.80.169:8080
comos-pkg status
comos-pkg generations
```

Em 2026-12-18, o catálogo oficial recebeu `sis-caveman 0.1.0-comos.1`. Os dois pacotes
do ensaio anterior ficam em `/data/pkg-repo-experimental/exp01`, fora do HTTP.
Veja a [estrutura do repositório](COMOS-PKG-REPOSITORY.md).

Store padrão do operador: `/opt/comos-dev/packages/user-store`. A integração
preserva pacotes, gerações e chaves existentes. O store experimental anterior
`/opt/comos-dev/packages/official-repo-trial` permanece separado.

Para um store já inicializado, fixe a chave oficial explicitamente:

```sh
comos-pkg trust-add \
  --key /etc/comos/trust/packages/comos-official-exp01.pub.pem \
  --signer comos-official-exp01 \
  --sha256 4fd22347b50e397863257a16a0bcb2847dd7d3a944f981c205fe3cb020a17ab5
```

`trust-add` valida Ed25519 e o SHA-256 informado. Repetir a mesma chave é
idempotente; substituir uma chave existente por outra é recusado. A operação
não ativa pacotes nem altera gerações. Não obtenha confiança apenas do catálogo.

Em instalação nova, use `comos-pkg init --key <chave-pública-conferida> --signer
<identificador>` antes de instalar. Não use sudo nas operações privadas de pacotes.

```sh
# Exemplo futuro, após publicação de um componente aprovado:
comos-pkg install-remote http://10.163.80.169:8080 meu-componente --activate
```

Instalação verifica arquivo, assinatura, manifesto, ABI/arquitetura/papel e
ELF/GLIBC do payload. `--activate` cria uma geração; omiti-lo preserva a geração
ativa. Consulte `comos-pkg generations` e `comos-pkg rollback --help` para retorno.

## Serviço de boot

- Executável: `/usr/bin/comos-pkg-repo`.
- Init: `/etc/init.d/S60comos-pkg-repo`.
- Configuração: `/etc/default/comos-pkg-repo`.
- Catálogo/arquivos: `/data/pkg-repo`.
- Log configurado nesta integração: `/data/pkg-repo-runtime/service.log`.
- Worker: `comoss`, UID 1000. Catálogo e fontes permanecem sob administração.
- Admissão de rede: `repository.enabled/port` em `/etc/comos/server.json`,
  limitada aos CIDRs de administração. Recuperação não inicia o serviço.

Diagnóstico:

```sh
sudo /etc/init.d/S60comos-pkg-repo status
sudo tail /data/pkg-repo-runtime/service.log
```

`/healthz` deve retornar `status: ok`, inclusive com `package_count: 0`. Uma resposta saudável não substitui o teste
de fetch/verificação/instalação pelo cliente. O estado do processo experimental
em `trial.json` não representa o serviço instalado no boot.

## Atualização limitada da raiz

A imagem instalada originalmente não tinha o cliente HTTP nem o script de boot.
Como sua raiz é RO, a integração usa atualização offline em RAM; não remonta a
raiz instalada para escrita e não reparticiona o disco.

Fluxo implementado:

1. Snapshot privado da raiz e backup integral da ESP fora do servidor, com hashes.
2. Candidato que altera somente cliente, módulos, serviço, política de repositório
   e chave pública. Usuários/sudo, armazenamento e ferramentas nativas preservados.
3. Kernel de manutenção baseado no kernel existente, com suporte a initramfs;
   initramfs contém verificador, chave pública e contexto fixado por hashes.
4. QEMU com o artefato exato: atualização, retorno ao kernel/boot originais,
   cliente padrão, instalação e outro reboot. Payload adulterado deve ser recusado
   sem alterar a raiz original, retornando também ao boot normal.
5. Preparação na ESP não montada por mtools nativo. Boot único é consumido antes
   da manutenção; carregador e configuração originais são restaurados em RAM.
6. Verificação de assinatura, hashes, serial e PARTUUID antes da escrita da raiz
   desmontada. Leitura de retorno é obrigatória; erro de escrita tenta restaurar
   o backup verificado. Resultado fica em `/data/state/pkg-repository-01/result.json`.

Ferramentas: `scripts/comos-pkg-maintenance-prepare.py`,
`scripts/comos-pkg-maintenance-stage.py`,
`foundation/python/pkg_root_maintenance.py` e
`tests/comos/pkg-maintenance-qemu-test.py` (`--tamper-payload` para recusa).

O mtools de manutenção é compilado com `ac_cv_header_iconv_h=no`, usando tabelas
internas: a imagem mínima não inclui a codepage dinâmica CP850 do glibc. O
carregador temporário inclui `loadenv`; o carregador original é restaurado ao
retornar ao boot normal. O kernel normal não é substituído.

Esse procedimento é limitado à integração atual. Não é atualização A/B nem
aceitação de recuperação após corte de energia. Backups privados e artefatos
assinados continuam em diretórios ignorados pelo Git; a evidência publicada
registra hashes, resultados e limites, sem divulgar snapshots ou chaves privadas.

## Catálogo visual experimental — 2026-12-18

A rota `/` (também `/index.html`) apresenta versões, arquitetura, licença,
compatibilidade, comando de instalação no próprio servidor e detalhes de
integridade. O HTML é gerado a partir do índice atual, com metadados escapados,
sem JavaScript, fontes remotas ou instalação automática. `/index.json`, downloads,
chaves públicas e saúde mantêm os contratos anteriores. O cliente continua sendo
responsável por verificar assinatura e confiança; a página não comprova assinatura.

No 169, ativação experimental usa bind mount do módulo administrativo
`/data/pkg-repo-admin/catalog-runtime-20261218/pkg_repo.py` sobre
`/usr/lib/comos/pkg_repo.py`, seguido de restart somente do serviço HTTP.
A raiz persistente permanece somente leitura. **Reboot desfaz essa ativação**;
a integração persistente exige incorporar o módulo à imagem por atualização
validada. Fonte já integrada ao empacotamento existente, sem dependência nova.

Retorno imediato à versão instalada, como administração:

```sh
sudo umount /usr/lib/comos/pkg_repo.py
sudo /etc/init.d/S60comos-pkg-repo restart
```

Backup e hashes estão em `/data/pkg-repo-admin/catalog-runtime-20261218/` e nas
[evidências](../../../development/evidence/COMOS-PKG-CATALOG-2026-12-18/README.md).
