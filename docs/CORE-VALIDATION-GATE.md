# Core Validation Gate (CVG-01..12)

Gate binário e executável: cada critério é PASS ou FAIL, sem crédito
parcial e sem score agregado. **Skip não é PASS** e **toda a evidência tem
de ser do mesmo SHA** avaliado. O gate nunca declara PASS por declaração:
recomputa o veredito a partir da evidência.

## Uso

```sh
go run ./cmd/artex-cvgate template <commit> > bundle.json   # esqueleto (FAIL)
# preencher bundle.json com evidência real e logs ao lado dele
go run ./cmd/artex-cvgate -evidence bundle.json -repo .    # exit 0=PASS, 1=FAIL, 2=ilegível
go run ./cmd/artex-cvgate -evidence bundle.json -format json
```

## Regras (fail-closed)

- Exatamente os 12 critérios CVG-01..12, sem duplicados nem desconhecidos.
- Cada critério exige os kinds de evidência da tabela abaixo (CVG-06 aceita
  uma das duas alternativas).
- Cada evidência: `sha` == commit avaliado, `result: "pass"`,
  `skipped: false`, comando não vazio, `finished_at` RFC 3339, log relativo
  ao bundle (sem escapar do diretório) com `log_sha256` conferido.
- Logs com linha `--- SKIP`/`SKIP` reprovam a evidência, mesmo com hash certo.
- `docker-dns-egress` exige o marcador `ARTEX_E2E_REAL_DOCKER=PASS` no log;
  `chromium-egress` exige `ARTEX_E2E_REAL_CHROMIUM=PASS`.
- CVG-01 também verifica o repositório: HEAD == commit e árvore limpa.
- Zero P0 abertos (risk acceptance nunca cobre P0) e zero P1 abertos;
  risk acceptances de P1 já fechados/aceites têm de ser válidas e não expiradas.

## Critérios e evidência obrigatória

| Critério | Evidência obrigatória (kinds) |
|---|---|
| CVG-01 Integridade da integração | `git-integrity` (+ HEAD/árvore verificados pelo binário) |
| CVG-02 CI obrigatório completo incl. F4 | `ci-go`, `ci-go-stable`, `ci-shell-f4`, `ci-govulncheck`, `ci-web`, `ci-python` |
| CVG-03 E1 com PostgreSQL real | `e1-postgres` |
| CVG-04 Docker DNS/egress sem fuga + negativos G1 | `docker-dns-egress`, `docker-dns-negatives` |
| CVG-05 Browser proxy + negativos G2 | `chromium-egress`, `browser-negatives` |
| CVG-06 Kubernetes/CNI ou restrição formal a Docker | `kube-cni-enforcement` **ou** `docker-only-restriction` |
| CVG-07 Confinamento sandbox + produção | `sandbox-confinement`, `sandbox-production` |
| CVG-08 Identidade CDP separada | `cdp-identity` |
| CVG-09 Fiabilidade/recuperação | `reliability-recovery` |
| CVG-10 Backup/restore round-trip + interrupção | `backup-restore-roundtrip`, `restore-fault-injection` |
| CVG-11 API-key e reply-by-link | `model-api-key`, `model-reply-by-link` |
| CVG-12 Core sem Advisor + degradação | `core-without-advisor`, `advisor-degradation` |

## Limites honestos

- O gate valida a **forma e o vínculo** da evidência (mesmo SHA, hash do
  log, marcadores, ausência de skip); não reexecuta os testes pesados nem
  prova que um log foi produzido pelo comando declarado. Quem produz a
  evidência continua responsável pela sua verdade; o gate impede os erros
  clássicos: skip verde, evidência de outro commit, critério esquecido,
  log trocado depois do facto.
- Enquanto os negativos G1/G2, o enforcement CNI (ou a restrição formal a
  Docker) e as restantes provas não existirem **no mesmo SHA**, o veredito
  correto é FAIL — é esse o estado esperado até essas lanes fecharem.
