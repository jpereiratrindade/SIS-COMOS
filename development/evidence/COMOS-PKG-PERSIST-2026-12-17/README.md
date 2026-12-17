# COMOS-PKG — integração persistente, 2026-12-17

Aceitação física limitada ao cliente padrão e ao repositório no 10.163.80.169.
Não representa conclusão dos cinco pilares, migração A/B ou recuperação após
corte de energia. Nenhum build completo adicional do Buildroot foi executado.

## Resultado físico

- `physical-result.json`: manutenção offline em RAM concluiu `UPDATED`.
- `physical-verification.json`: leitura independente dos 1536 MiB da raiz confere
  com `4bc6b184c9d2f0495f5562b512128f22022e978a776988aae27d9cefa9610610`.
  EFI/GRUB originais restaurados, kernel normal 6.18.7 e serviço UID 1000.
  Arquivos de contas/sudo/perfil/desenvolvimento foram comparados byte a byte
  por hashes com o snapshot anterior, sem divulgar seu conteúdo.
- `physical-before.json` / `physical-after.json`: boot mudou; raiz ext4 RO;
  GPT, capacidade e limites de todas as partições de sda e sdb iguais.
  Não se trata de checksum integral do disco sda; não houve escrita nele.
- `health.json`: serviço iniciado pelo init após o reboot, dois pacotes servidos.
  Firewall admite 8080 somente nos CIDRs administrativos, como SSH.
- `physical-client.log`: `comos-pkg` padrão adicionou a chave oficial por pin,
  baixou/verificou/ativou CDK e executou sua extensão sem sudo.
- `packages-before.json` / `packages-after.json`: store padrão preservado;
  Nano continua ativo. Gerações 1–2 preservadas; CDK acrescentado na geração 3.
- Log de serviço: `/data/pkg-repo-runtime/service.log`. O processo experimental
  anterior foi parado antes do reboot; seu estado histórico não rege o init.

O servidor passou por boot de manutenção e retorno ao boot normal. Não foi
exigido outro reboot físico redundante após a instalação do pacote. Persistência
em um segundo reboot normal também foi demonstrada no QEMU abaixo.

## Qualificação anterior ao hardware

- `regression-final/summary.json`: 140 testes executados, 1 ignorado; checks host
  aprovados. Seus campos `not_run` descrevem somente o escopo daquele executor.
- `pkg-trust.log`, `pkg-repo.log`, `pkg-admission.log`: adição de confiança,
  catálogo e admissão de pacotes aprovados.
- `qemu-05/summary.json`: artefato exato, atualização em RAM, boot original
  restaurado, cliente padrão, instalação e persistência após reboot real da VM.
- `qemu-tamper-01/summary.json`: payload adulterado recusado, raiz original
  intacta e retorno ao boot normal.

Tentativas anteriores preservadas: qemu-01 falhou na opção de serial do drive;
qemu-02 detectou ausência de `load_env` no EFI original; qemu-03 atualizou a VM,
mas o teste tentou ler resultado privado sem sudo; qemu-04 foi interrompido para
corrigir o teste. qemu-05 e qemu-tamper-01 são as aceitações finais.
`physical-stage.log` registra a falta de CP850 no primeiro mtools; parou antes
de escrever a ESP. mtools foi recompilado com tabelas internas; o staging com
readback foi aprovado em `physical-stage-02.log`.

## Artefatos e limites

`artifact-receipt.json` é o recibo imutável da preparação: seus campos
`physical_applied:false` e `PENDING_QEMU` expressam o instante em que foi emitido.
Os resultados posteriores acima registram a aceitação efetiva. Manifesto,
raízes comprimidas, assinatura e backups permanecem privados, fora do Git.
A chave privada de manutenção e a chave privada do repositório não foram enviadas.

A raiz foi atualizada desmontada, sem remount RW da raiz instalada, sem mudar
partições nem ativar papéis novos. O kernel temporário só acrescentou suporte a
initramfs; o kernel normal não foi substituído. A/B, papéis, M1 completo,
self-rebuild integral e COMOS-W continuam com as fronteiras de `PROJECT.md`.

Procedimento: [operação COMOS-PKG](../../../docs/comos/server/COMOS-PKG-OPERATIONS.md).
`SHA256SUMS` fixa os arquivos deste checkpoint, exceto ele próprio.
