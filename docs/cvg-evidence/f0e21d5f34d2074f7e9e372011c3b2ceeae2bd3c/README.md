# Bundle de evidência CVG — f0e21d5f

Commit avaliado: `f0e21d5f34d2074f7e9e372011c3b2ceeae2bd3c`
(tree `86954828333818abdf76ec8fa171bdeb736ef766`, merge do PR #36),
recolhido 2026-12-22T23:45:02Z com `scripts/cvg-evidence-collect.py`
a partir de um worktree limpo nesse SHA, com probes `e1-postgres` e
`kube-cni-enforcement` tentados e registados como falhados em
`collection.json` (log do kube em `failed/`). **Veredito do gate:
FAIL (exit 1)** — saída exata em `gate-output.md`, proveniência em
`collection.json`. Nenhum resultado foi inventado nem relabelado de
outro SHA (o bundle de `c2d19938` não entra aqui).

## Matriz (como saiu do gate)

| Critério | Estado | O que falta |
|---|---|---|
| CVG-01 Integridade | PASS | — (`logs/git-integrity.log`, hash verificado) |
| CVG-02 CI completo | FAIL | os 6 kinds `ci-*` vinculados a f0e21d5f (ver abaixo) |
| CVG-03 E1 PostgreSQL | FAIL | `e1-postgres`: sem PostgreSQL/DSN neste host (probe registado) |
| CVG-04 Docker + G1 | FAIL | `docker-dns-egress` (marcador `ARTEX_E2E_REAL_DOCKER=PASS`) e `docker-dns-negatives`: sem Docker neste host |
| CVG-05 Browser + G2 | FAIL | `chromium-egress` (marcador `ARTEX_E2E_REAL_CHROMIUM=PASS`) e `browser-negatives`: sem Chromium neste host |
| CVG-06 Kube/CNI ou Docker-only | FAIL | `kube-cni-enforcement` (marcador `ARTEX_E2E_REAL_KUBE=PASS`; probe falhou: `required tool missing: docker`) ou `docker-only-restriction` formal — nenhum existe |
| CVG-07 Sandbox + produção | FAIL | `sandbox-confinement`, `sandbox-production` (marcador `ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS`) |
| CVG-08 CDP identidade | FAIL | `cdp-identity` |
| CVG-09 Fiabilidade | FAIL | `reliability-recovery` |
| CVG-10 Backup/restore | FAIL | `backup-restore-roundtrip`, `restore-fault-injection` em CI |
| CVG-11 Modelo API-key/reply-by-link | FAIL | `model-api-key`, `model-reply-by-link` |
| CVG-12 Core sem Advisor | FAIL | `core-without-advisor`, `advisor-degradation` |

Bloqueio adicional do bundle: `p1_open=1` é um bloqueio fail-closed —
a contagem P0/P1 não foi verificada nesta lane (ver
`collection.json: findings.source`); não é um P1 identificado.

## Por que o CI existente não entra (CVG-02)

Não há logs de CI em disco vinculados a f0e21d5f nesta lane, e o gate
exige evidência do SHA exato avaliado — relabelar CI de outro commit
(364c13c6, c2d19938, 5261d28a) seria exatamente o erro que o gate
existe para impedir. Além disso, `ci.yml` neste SHA não define
`ARTEX_E2E_REAL_REQUIRED=1` (skip por runtime ausente continua skip,
não FAIL) nem tem job `kube-e2e` (o comentário de
`scripts/e2e-kube-ci.sh` refere um job que não existe no workflow):
um CI verde, mesmo importado, não provaria os marcadores reais
Docker/Chromium/sandbox (CVG-04/05/07) nem o enforcement CNI (CVG-06).

## O que falta para PASS (no SHA final, seja ele qual for)

1. CI completo a correr no SHA final com `ARTEX_E2E_REAL_REQUIRED=1`
   nos jobs que executam os E2E reais, e cada job a emitir par
   `<kind>.log` + `<kind>.json` (sidecar com `sha` = SHA final,
   `result`, `skipped`, `command`, `finished_at`, `log_sha256` e
   proveniência `run_id`/`job`) para os kinds `ci-*` e restantes
   import-only — o coletor já valida e importa via `--import-dir`.
2. Job `kube-e2e` real (docker+k3d+kubectl+helm) a correr
   `scripts/e2e-kube-ci.sh` no SHA final e a emitir o sidecar
   `kube-cni-enforcement` com o marcador `ARTEX_E2E_REAL_KUBE=PASS`
   no log — ou a restrição formal a Docker (`docker-only-restriction`).
3. Marcadores no log para `docker-dns-egress`, `chromium-egress` e
   `sandbox-production` (o gate passou a exigir também kube e
   sandbox; os produtores já os emitem).
4. Contagem P0/P1 verificada (auditoria) em vez do bloqueio
   fail-closed, e bundle recolhido de novo nesse SHA: este bundle
   avalia f0e21d5f; qualquer commit posterior (incl. o que grava este
   bundle) exige recolha própria — evidência não se transfere.

## Reproduzir / completar

```sh
git worktree add --detach /tmp/cvg-wt f0e21d5f34d2074f7e9e372011c3b2ceeae2bd3c
python3 scripts/cvg-evidence-collect.py --repo /tmp/cvg-wt \
  --commit f0e21d5f34d2074f7e9e372011c3b2ceeae2bd3c --out /tmp/cvg-bundle \
  --p0-open N --p1-open N --findings-source "<verificação>" \
  [--import-dir DIR] [--probe e1-postgres|kube-cni-enforcement|...]
go run ./cmd/artex-cvgate -evidence /tmp/cvg-bundle/bundle.json -repo /tmp/cvg-wt
```

Nota: correr o gate com `-repo` apontando para um checkout posterior
(com este bundle commitado) faz CVG-01 falhar por HEAD != f0e21d5f —
correto por desenho; o bundle avalia-se contra o checkout do SHA.
