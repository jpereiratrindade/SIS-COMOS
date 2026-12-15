# COMOS-ADR-PKG-001 — capacidades e provedores

Estado: decisão de desenvolvimento proposta; base revisada `d3abbd9497dfa89361cb591d4345a82a47f9bf25`.

## Decisão

Manter Linux e os contratos operacionais do COMOS; Buildroot é o construtor atual,
não uma restrição constitucional. COMOS-PKG administra autorização, perfis ativos,
gerações, proveniência e continuidade científica. Não será um novo resolvedor RPM.
O formato v1 `.comos-pkg.tar` permanece para extensões SIS autocontidas. Não converter
indiscriminadamente RPMs, não assinar automaticamente software de terceiros, não
alterar a raiz e não executar scriptlets no target. Evitar contêineres. Não confundir
raiz alternativa de instalação com sandbox ou compatibilidade binária.

## Implementação deste incremento

- GUI depende do módulo COMOS-PKG, e a configuração seleciona OpenSSL CLI/Ed25519.
- O terceiro disco QEMU é opcional, explícito, distinto dos outros artefatos.
- Init monta a área de desenvolvimento quando o armazenamento-base está disponível.
- Mountpoint já preparado na raiz RO; inspeção do marcador antes da montagem RW.
- `projects` e `packages` pertencem ao usuário 1000; `toolchains` continua root-owned.
- Store local padrão em `/opt/comos-dev/packages/user-store` no volume dedicado;
  fallback de observação no HOME, mas init/mutações recusam filesystem RO/noexec.
- Instalação sem ativação por padrão; opção explícita `--activate` e comando `activate`.
- `tools/comos-pkg-source` opera no host Fedora e delega aquisição ao DNF5 e leitura ao RPM.
  Não instala nem importa chave nem extrai RPM. Inventário contém SHA-256, NEVRA,
  dependências, relatório de scripts e rpmkeys. Resultado sempre REVIEW_REQUIRED,
  UNKNOWN e FORBIDDEN para confiança, compatibilidade e ativação respectivamente.
  Não interpretar rpmkeys exit 0 como confiança COMOS; não tratar download como lock.

## Gates para a próxima entrega

1. Build QEMU em saída nova, boot com e sem terceiro disco, raiz RO, /data noexec,
   sessão UID1000, estado READY, pacote assinado com chave de teste, ativação explícita,
   execução, reboot e rollback; também ausência e marcador inválido. Live físico só
   após OVMF e autorização explícita de PARTUUID; não tocar em discos internos.
2. Integração Rust no target com toolchain adequada ou biblioteca madura; hoje Rust
   é uma verificação adicional no host, não uma fronteira obrigatória. Não escrever
   novo parser genérico JSON, tar, OpenPGP ou resolvedor; avaliar bibliotecas mantidas.
3. Para RPM: verificar assinatura com conjunto de chaves autorizado e isolado,
   preservar metadados e proveniência do repositório, travar NEVRA/hashes; validar
   ELF/interpreter/GLIBC/CPU e dependências no alvo, sem `ldd` em código não confiável.
   Executar em guest descartável, sem misturar bibliotecas do Fedora na raiz COMOS.
   Preferir reconstruir RPM específico para COMOS ou runtime coerente quando necessário.
4. Formato v1 tem limites de arquivos, gerações e memória; não aumentar limites sem
   processamento incremental, cotas de expansão e política de retenção. Avaliar
   Nix (store, closures) ou Yocto/OpenEmbedded + RPM para toolchains e conjuntos grandes;
   comparar compatibilidade, footprint, tempo de build, atualização, manutenção e rollback.
5. Antes de rede: política de confiança, rotação/revogação, proteção antifreeze/rollback
   de metadados (avaliar TUF), atualização A/B da base separada (avaliar RAUC).
6. COMOS-S deve consumir código comum, não uma cópia divergente; integração ainda não
   demonstrada. Não declarar self-hosting antes de um build completo dentro do COMOS.

## Referências

- https://dnf5.readthedocs.io/en/stable/commands/download.8.html
- https://dnf5.readthedocs.io/en/stable/dnf5.8.html
- https://dnf5.readthedocs.io/en/stable/misc/installroot.7.html
- https://buildroot.org/downloads/manual/manual.html
- https://nix.dev/manual/nix/latest/

Simples e leve. Sempre pronto. Sempre incompleto.
