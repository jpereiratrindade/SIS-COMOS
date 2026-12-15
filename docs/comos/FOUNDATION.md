# SIS-COMOS — Constituição da fundação

COMOS-EXP01-C0 | proposta normativa de desenvolvimento | 2026-12-14

**Simples e leve. Sempre pronto. Sempre incompleto.**

Este documento orienta a evolução a partir do EXP00-A/B, última base
experimental demonstrada. EXP01-A e EXP01-B ficam em reserva: seu código
não integra esta linha automaticamente. `CONSTITUTION-EXP00-A.md` permanece
como registro histórico do experimento. Esta constituição não declara uma
release física, uma certificação UNIX ou garantias ainda não verificadas.

## Finalidade

Distribuição Linux de fundamentos Unix, nativa e dedicada à computação
científica, ao desenvolvimento dos kernels SIS, aprendizado e LLM próprias.
O 169 é a primeira bancada física pretendida; o Dell com L4 é uma etapa
posterior. QEMU e Toolbox são instrumentos de validação/construção, não
camadas obrigatórias no produto. Sem OCI, motores de containers ou FPGA nesta
etapa. Preferir software livre; exceções de hardware devem ser justificadas,
isoladas, inventariadas e substituíveis quando viável.

## Princípios normativos

1. **Simplicidade:** cada componente deve justificar sua finalidade, custo,
   dependências, autoridade e manutenção. Não criar um daemon quando uma
   operação local ou um mecanismo existente for suficiente.
2. **Sempre pronto:** preservar uma versão aceita, um meio de recuperação e
   resultados verificáveis. O significado de pronto é limitado ao escopo
   declarado: VM experimental não equivale a servidor de produção.
3. **Sempre incompleto:** novas capacidades entram por incrementos pequenos,
   com contratos explícitos, testes, critérios de saída e retorno possível.
4. **Autonomia:** construção versionada e auditável; fontes no SIS-SOURCES,
   licenças e dependências inventariadas. Fixar versões sem congelar correções.
5. **Autoridade mínima:** usuários, serviços e jobs têm identidades distintas.
   Negar operações não autorizadas; nenhuma autoridade implícita para agentes.
6. **Compartimentos:** processos nativos, descritores, FS, namespaces, UID/GID,
   capabilities, cgroups v2, seccomp e LSM quando apropriados. Falhar fechado
   quando uma restrição obrigatória não puder ser aplicada. Cgroups não são
   barreira de segurança; namespaces compartilham o kernel.
7. **Estado separado:** sistema-base versionado e RO; configuração, identidade,
   logs e resultados persistem separadamente. Dados não executáveis por padrão;
   código experimental em área explicitamente autorizada. noexec não impede
   interpretação de código por programas autorizados.
8. **Integridade e autenticidade:** hashes para integridade, assinaturas para
   autenticidade conforme raiz de confiança. RO não equivale a dm-verity;
   verity sem uma raiz autenticada não constitui cadeia de confiança completa.
9. **Recuperação:** atualização transacional, versão anterior compatível,
   migrações de estado controladas, backup independente e ensaios de restauração.
   Não presumir que A/B sozinho seja backup ou que uma atualização seja atômica.
10. **Rede mínima:** serviços desativados por padrão salvo necessidade; gestão
    autenticada por chaves; root remoto desabilitado; firewall de negação por
    padrão. Configuração de rede persistente, aprovada pela instituição.
11. **Ciência rastreável:** artefatos, dados, parâmetros, recursos, métricas,
    código e evidências vinculados por identidade e versão. Testar reprodutibilidade
    sem confundi-la com equivalência universal entre arquiteturas.
12. **Observabilidade:** eventos com limites de armazenamento e privacidade;
    erros explícitos e estado consultável. Não expor segredos em logs.
13. **Inteligência sem autoridade implícita:** modelos e agentes observam e
    propõem; contratos determinísticos autorizam; componentes mínimos executam.
    Dados, modelos e metadados externos são entradas não confiáveis.
14. **Segurança de implementação:** validar entradas, limites, concorrência e
    erros. Não inventar criptografia. Testes negativos e revisão de dependências
    são requisitos; uma linguagem segura não substitui política de autorização.
15. **Evidência:** distinguir proposto, implementado, testado e aceito. Nunca
    promover um resultado por ausência de falhas observadas.

## Referências arquiteturais, não dependências

Unix/POSIX: composição, descritores, interfaces pequenas e processos.
FreeBSD: Capsicum (autoridade por descritor), Jails (compartimentalização) e
boot environments (recuperabilidade). OpenBSD: pledge/unveil (restrições
explícitas). Linux: mecanismos nativos para implementar políticas equivalentes
quando disponíveis, sem afirmar equivalência de garantias. HPC: quotas,
agendamento, evidência e uso eficiente de recursos.

## Linguagens por responsabilidade

| Área | Preferência inicial |
|---|---|
| Kernel Linux, boot, drivers existentes | conservar upstream; sem fork desnecessário |
| Kernels computacionais SIS, algoritmos, integração SIMD/GPU | C++ (C++26 quando toolchain/ABI/testes permitirem) |
| Parsers não confiáveis, contratos, manifestos, políticas e novos auxiliares sensíveis | Rust seguro, quando qualificado |
| Operações de sistema pequenas e scripts de build | Shell, com entradas validadas, falhas explícitas e sem eval |
| Ensaios científicos, automação de testes | Python no host/SDK quando útil |

Rust começa em userspace, sem obrigar Rust no kernel. Preferir biblioteca
padrão e dependências pequenas. `#![forbid(unsafe_code)]` em novos núcleos de
política que não precisam de FFI. Adaptadores `unsafe` e FFI isolados, revisados,
com invariantes documentados e testes. `Cargo.lock`, versão de toolchain,
hashes e licenças registrados; compilação offline com fontes vendorizadas
quando possível. Nenhum runtime, compilador ou SDK obrigatório na imagem-base
só por causa da linguagem escolhida. Medir tamanho, memória, tempo de build e
latência antes de aceitar. Rust reduz classes de erros de memória, mas não
elimina falhas lógicas, problemas de autorização ou dependências vulneráveis.
C++: RAII, ownership, spans, limites e testes com sanitizers no host; evitar
novos componentes privilegiados grandes. Fronteiras inicialmente via CLI,
descritores e protocolos versionados; ABI C explícita quando necessária.

## Contrato mínimo de todo incremento

Finalidade; capacidades novas; autoridade requerida; dependências; limites de
recursos; comportamento de falha; migração; reversão; testes positivos e
negativos; evidência; estado dos gates. Uma exceção precisa de justificativa,
escopo, prazo e procedimento de remoção. Não habilitar um serviço apenas
porque o pacote está disponível.
