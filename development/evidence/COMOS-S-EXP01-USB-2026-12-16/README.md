# COMOS-S-EXP01 — primeira imagem e UEFI offline

Este incremento sucede as evidências de host em `../COMOS-S-EXP01`, preservadas.
Autorização: construir, testar em UEFI virtual e depois substituir integralmente
o Kingston identificado na sessão. Não autoriza discos internos ou rede institucional.

- `host/summary.json`: 148 testes, 147 aprovados e uma omissão prevista; a
  sondagem equivalente em namespace separado passou. Nenhum check falhou.
- `parts/`: recibos reais de sete partes, incluindo toolchain, fragmentos
  efetivos, ELF closure, logs/stamps e composição isolada da imagem.
- `source-sha256.json`: fontes correspondentes ao candidato construído.
- `serial.log`: OVMF/TCG sem NIC/monitor, até login.
- `guest-normal.log` e `guest-recovery.log`: OVMF/KVM, snapshots e vars privadas.
- `guest-usb.log` e `usb-acceptance.json`: derivação completa via xHCI/USB storage.
- `acceptance.json`: aceitação virtual limitada aos boots offline e verificações
  explícitas listadas; não equivale à aceitação operacional virtual completa.
- `config-reconciliation-*`: auditorias das alterações limitadas da configuração
  e da exportação da exclusão da toolchain; não admitem artefatos por si mesmas.

Os logs de execução completos referenciados pelos recibos permanecem no output
local `output/comos-s-usb-test-exp01/comos-build-evidence-v2`. A credencial local
não está neste diretório, no repositório ou nos logs entregues. Foi conferida
sua ausência antes de preparar estas evidências.

A imagem privada inclui hash de senha para console, ligado ao contrato privado
por hash/modo. O perfil público padrão permanece bloqueado. O backup integral
anterior do Kingston foi preservado e relido antes de escrever. A entrega física
da mídia e sua releitura estão em `media-delivery.json` e `media-readback.log`: os
15.472.047.104 bytes corresponderam ao hash da derivação testada. O dispositivo
foi desligado pelo UDisks e liberado para remoção segura.

Boot físico e todas as responsabilidades operacionais não demonstradas continuam
pendentes. Nenhum resultado desta pasta promove o experimento a validado.
