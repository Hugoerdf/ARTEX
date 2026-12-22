# Core Validation Gate — FAIL

Commit avaliado: `f0e21d5f34d2074f7e9e372011c3b2ceeae2bd3c`

| Critério | Estado | Evidência / limites |
|---|---|---|
| CVG-01 — Integridade da integração (HEAD == SHA avaliado, árvore limpa) | PASS | evidência completa no mesmo SHA, logs com hash verificado, sem skip |
| CVG-02 — CI obrigatório completo no mesmo SHA (incl. F4 shell) | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: ci-go; evidência obrigatória ausente: ci-go-stable; evidência obrigatória ausente: ci-shell-f4; evidência obrigatória ausente: ci-govulncheck; evidência obrigatória ausente: ci-web; evidência obrigatória ausente: ci-python |
| CVG-03 — E1 dedup semântica provada com PostgreSQL real | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: e1-postgres |
| CVG-04 — Docker DNS/egress sem fuga (incl. negativos G1) | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: docker-dns-egress; evidência obrigatória ausente: docker-dns-negatives |
| CVG-05 — Browser: egress por proxy e negativos G2 | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: chromium-egress; evidência obrigatória ausente: browser-negatives |
| CVG-06 — Kubernetes/CNI com enforcement provado, ou suporte formalmente restrito a Docker | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: kube-cni-enforcement; evidência obrigatória ausente: docker-only-restriction |
| CVG-07 — Confinamento sandbox (incl. sandbox de produção ligado) | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: sandbox-confinement; evidência obrigatória ausente: sandbox-production |
| CVG-08 — Identidade CDP separada, segredo fora de argv/environ | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: cdp-identity |
| CVG-09 — Fiabilidade e recuperação (heartbeat, dedup, timeouts, restart) | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: reliability-recovery |
| CVG-10 — Backup/restore round-trip em CI (incl. interrupção abrupta) | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: backup-restore-roundtrip; evidência obrigatória ausente: restore-fault-injection |
| CVG-11 — Independência de modelo: API-key e reply-by-link | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: model-api-key; evidência obrigatória ausente: model-reply-by-link |
| CVG-12 — Core funciona sem Advisor; degradação e suspensão high-risk provadas | FAIL | status declarado "fail" (não é pass); evidência obrigatória ausente: core-without-advisor; evidência obrigatória ausente: advisor-degradation |

Bloqueios do bundle: 1 P1 abertos sem correção: gate bloqueado
gate_exit=1
