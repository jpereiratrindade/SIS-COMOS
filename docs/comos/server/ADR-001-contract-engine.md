# ADR S-001 — motor por contratos e compatibilidade explícita

2026-12-16. Estado: implementado no host, candidato; sem promoção de release.

## Problema

O motor histórico residia na fundação, mas exigia SIS-GRAPH, diretório de cache
GRAPH, scripts e opções de COMOS-W. Acrescentar ramos para servidor consolidaria
a dependência errada. Trocar seu comportamento sem migrar o contrato quebraria W.

## Decisão

Introduzir `comos.parts.v2`, com motor independente de aplicações. Operações são
`stage`, `make` ou executáveis revisados do workspace, sem shell interpolado.
DAG, artefatos, verificadores Kconfig/ELF, limites de operação e critérios de
aceitação pertencem ao contrato. Dependências desconhecidas/cíclicas, caminhos
fora do workspace/output, symlinks em arquivos declarados, operações não
qualificadas e builds amplos sem opção explícita são recusados.

Preservar a implementação v1 inteira em `parts_legacy_v1.py`, byte a byte em
relação a `a24c5f8`. `parts_build` mantém a identidade do módulo de compatibilidade
para preservar a API Python e os consumidores que a interceptam em testes; sua
CLI despacha pela versão de esquema. O motor v2 não importa o adaptador v1.
Não há exceção para GRAPH ou servidor no motor v2.

A fixture do contrato real de W e os testes legados verificam essa continuidade.
Nenhum arquivo, gitlink ou artefato do repositório W é alterado. Isso preserva o
comportamento existente; não declara que W foi migrado ou aceitou este novo pin.

## Consequências

Há dois esquemas durante a transição. O adaptador v1 continua com suas restrições
anteriores; não recebe capacidades v2 silenciosamente. A migração futura de W
será um incremento separado no consumidor, com testes de equivalência e aceite.
A API `build_state.plan` continua histórica; o planejador v2 é o DAG genérico.

Composição declara `isolated_target`: o Buildroot recebe uma cópia privada via
`BASE_TARGET_DIR`, preservando o target dos pacotes. O motor verifica a preservação
do original e recusa pacotes alvo que apareçam apenas durante a composição.
A autorização ampla permite os requisitos host da imagem, mas não admite
silenciosamente uma base alvo sem recibos. Esta integração é testada com executores
controlados no host; sua execução real continua pendente.

Recibos não são assinaturas de release nem autoridade para dispositivo. Apenas
vinculam operação host, configuração, fontes, dependências, verificações e
artefatos observados. A operação `make` pode construir dependências: stamps e
logs devem ser revisados. O lock impede concorrência entre invocações do motor,
mas não controla um make externo iniciado manualmente.

A primeira imagem física exige configuração distinta e autorização de construção.
Não existe migração automática de cache offline, ativação de mídia, entrada na
rede institucional ou atualização do sistema em execução.

## Linguagens e fronteira privilegiada

O motor é Python somente no host, usando as primitivas já existentes. O perfil
já inclui Python por COMOS-PKG/CDK; o controlador operacional candidato usa
stdlib, comandos sem shell, campos fechados e a validação Ed25519 existente de
COMOS-PKG, sem adicionar outro runtime ou biblioteca criptográfica.

Isso não qualifica automaticamente o controlador privilegiado. A preferência
constitucional por Rust em novos auxiliares sensíveis continua vigente: antes da
aceitação física, revisar e qualificar a fronteira executora mínima, incluindo
esta escolha de linguagem, concorrência, recursos e política de autorização.
Não se declara equivalência entre testes Python, segurança de memória e
isolamento de jobs. O host construído/testado não autoriza executar o controlador
como root na estação de trabalho.
