#!/usr/bin/env python3
"""Recolhe um bundle de evidência do Core Validation Gate (CVG-01..12).

Fail-closed, como o gate (cvgate/gate.go): uma evidência só entra no
bundle se tiver sido produzida/importada para o SHA exato avaliado, com
result=pass, skipped=false, log sem linha SKIP e marcador obrigatório
presente (Docker/Chromium/Kube). Tudo o resto fica registado em
collection.json como rejeitado/em falta — nunca é promovido a PASS.

Uso (o checkout tem de estar limpo e em HEAD == --commit; --out tem de
ficar fora do repositório para não sujar a árvore):

  python3 scripts/cvg-evidence-collect.py --repo . --commit <sha40> \
      --out /tmp/cvg-bundle --p0-open N --p1-open N \
      --findings-source "onde a contagem P0/P1 foi verificada" \
      [--import-dir DIR] [--probe KIND ...]

Importação: DIR contém pares <kind>.log + <kind>.json (sidecar do
produtor: {"kind","sha","result","skipped","command","finished_at"}).
É assim que evidência de CI entra: o produtor (job de CI) emite log +
sidecar vinculados ao SHA; este script valida e copia (bytes exatos,
sem normalizar o log), não relabela evidência de outro SHA. O sidecar
pode trazer "log_sha256" (se presente, tem de conferir com os bytes do
log — divergência rejeita) e proveniência opcional ("source", "run_id",
"run_url", "workflow", "job"), registada em collection.json; nenhum
campo extra entra no bundle, que o gate decodifica estritamente.

Probes locais (opt-in, exceto git-integrity): só kinds cuja prova
canónica é um comando real neste host. Os restantes kinds são
import-only: correr meia dúzia de testes unitários localmente não prova
o critério e rotulá-los como tal seria inflacionar a evidência.
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

# Espelho de cvgate.Criteria (gate.go é a autoridade; o teste
# test_cvg_evidence_collect.py confere este mapa contra gate.go).
CRITERIA = [
    ("CVG-01", [["git-integrity"]]),
    ("CVG-02", [["ci-go", "ci-go-stable", "ci-shell-f4", "ci-govulncheck",
                 "ci-web", "ci-python"]]),
    ("CVG-03", [["e1-postgres"]]),
    ("CVG-04", [["docker-dns-egress", "docker-dns-negatives"]]),
    ("CVG-05", [["chromium-egress", "browser-negatives"]]),
    ("CVG-06", [["kube-cni-enforcement"], ["docker-only-restriction"]]),
    ("CVG-07", [["sandbox-confinement", "sandbox-production"]]),
    ("CVG-08", [["cdp-identity"]]),
    ("CVG-09", [["reliability-recovery"]]),
    ("CVG-10", [["backup-restore-roundtrip", "restore-fault-injection"]]),
    ("CVG-11", [["model-api-key", "model-reply-by-link"]]),
    ("CVG-12", [["core-without-advisor", "advisor-degradation"]]),
]
KNOWN_KINDS = {k for _, sets in CRITERIA for s in sets for k in s}
MARKERS = {
    "docker-dns-egress": "ARTEX_E2E_REAL_DOCKER=PASS",
    "chromium-egress": "ARTEX_E2E_REAL_CHROMIUM=PASS",
    "kube-cni-enforcement": "ARTEX_E2E_REAL_KUBE=PASS",
    "sandbox-production": "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS",
}
# kind -> (argv, env extra, substrings obrigatórias no log)
# ARTEX_E2E_REAL_REQUIRED=1 transforma skip por runtime ausente em FAIL.
PROBES = {
    "e1-postgres": (
        ["go", "test", "./db/", "-count=1", "-v", "-run",
         "TestAddPlannerIntentDedupConcurrent|"
         "TestAddPlannerIntentSemanticSeparation"],
        {},
        ["--- PASS: TestAddPlannerIntentDedupConcurrent",
         "--- PASS: TestAddPlannerIntentSemanticSeparation"],
    ),
    "docker-dns-egress": (
        ["go", "test", "./sandbox/", "-count=1", "-v", "-timeout", "20m",
         "-run", "TestRealDockerControlledDNSAndEgress"],
        {"ARTEX_E2E_REAL_REQUIRED": "1"},
        ["--- PASS: TestRealDockerControlledDNSAndEgress"],
    ),
    "chromium-egress": (
        ["go", "test", "./server/", "-count=1", "-v", "-timeout", "10m",
         "-run", "TestRealChromiumEgressAndProfileIsolation"],
        {"ARTEX_E2E_REAL_REQUIRED": "1"},
        ["--- PASS: TestRealChromiumEgressAndProfileIsolation"],
    ),
    "sandbox-production": (
        ["go", "test", "./server/", "-count=1", "-v", "-timeout", "10m",
         "-run", "TestRealChromiumProductionSandbox"],
        {"ARTEX_E2E_REAL_REQUIRED": "1"},
        ["--- PASS: TestRealChromiumProductionSandbox"],
    ),
    "kube-cni-enforcement": (
        ["bash", "scripts/e2e-kube-ci.sh"], {}, [],
    ),
}
TOOLS = ["go", "docker", "kubectl", "helm", "k3d", "chromium",
         "chromium-browser", "google-chrome", "shellcheck", "node",
         "python3", "psql", "govulncheck"]


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def skip_lines(text):
    return [ln for ln in text.splitlines()
            if ln.strip().startswith("--- SKIP") or ln.strip() == "SKIP"
            or ln.strip().startswith("SKIP ")]


def validate_log(kind, text):
    """Razões para rejeitar um log como evidência de `kind` ([] = ok)."""
    reasons = []
    if skip_lines(text):
        reasons.append("log contém linha SKIP — skip não é PASS")
    marker = MARKERS.get(kind)
    if marker:
        if marker not in text:
            reasons.append(f"marcador obrigatório ausente: {marker}")
        # Um marcador de falha/skip do mesmo produtor contradiz o PASS:
        # o log não pode afirmar as duas coisas.
        base = marker.split("=")[0]
        for bad in (base + "=FAIL", base + "=SKIP"):
            if bad in text:
                reasons.append(f"marcador contraditório no log: {bad}")
    return reasons


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args],
                          capture_output=True, text=True)


def collect_git_integrity(repo, commit, out):
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    tree = git(repo, "rev-parse", "HEAD^{tree}").stdout.strip()
    status = git(repo, "status", "--porcelain").stdout
    log = (f"$ git rev-parse HEAD\n{head}\n"
           f"$ git rev-parse HEAD^{{tree}}\n{tree}\n"
           f"$ git status --porcelain\n{status}"
           f"(árvore limpa: {'sim' if status == '' else 'não'})\n")
    if head != commit or status != "":
        return None, log, [f"HEAD {head} != commit {commit} ou árvore suja"]
    return log, log, []


def run_probe(kind, repo, out):
    argv, extra_env, required = PROBES[kind]
    if kind == "e1-postgres" and not os.environ.get("ARTEX_PG_DSN"):
        return None, "ARTEX_PG_DSN não definido: PostgreSQL real indisponível"
    env = dict(os.environ, **extra_env)
    proc = subprocess.run(argv, cwd=repo, env=env, capture_output=True,
                          text=True)
    text = proc.stdout + proc.stderr
    reasons = validate_log(kind, text)
    if proc.returncode != 0:
        reasons.append(f"exit {proc.returncode}")
    for needle in required:
        if needle not in text:
            reasons.append(f"ausente no log: {needle}")
    command = " ".join(f"{k}={v}" for k, v in extra_env.items())
    command = (command + " " if command else "") + " ".join(argv)
    if reasons:
        failed = out / "failed"
        failed.mkdir(exist_ok=True)
        (failed / f"{kind}.log").write_text(text)
        return None, "; ".join(reasons) + f" (log em failed/{kind}.log)"
    return (text, command), None


def import_evidence(import_dir, commit):
    """Devolve (aceites {kind: (log_text, sidecar)}, rejeitados [dict])."""
    accepted, rejected = {}, []
    if import_dir is None:
        return accepted, rejected
    for sidecar_path in sorted(Path(import_dir).glob("*.json")):
        kind = sidecar_path.stem
        try:
            side = json.loads(sidecar_path.read_text())
        except (OSError, json.JSONDecodeError) as exc:
            rejected.append({"kind": kind, "reason": f"sidecar ilegível: {exc}"})
            continue
        log_path = sidecar_path.with_suffix(".log")
        reasons = []
        if kind not in KNOWN_KINDS or side.get("kind") != kind:
            reasons.append("kind desconhecido ou sidecar.kind != nome do ficheiro")
        if side.get("sha") != commit:
            reasons.append(f"sha {side.get('sha')!r} != commit avaliado")
        if side.get("result") != "pass":
            reasons.append(f"result {side.get('result')!r} != pass")
        if side.get("skipped") is not False:
            reasons.append("skipped != false")
        if not str(side.get("command", "")).strip():
            reasons.append("command vazio")
        try:
            parsed = datetime.fromisoformat(
                str(side.get("finished_at", "")).replace("Z", "+00:00"))
            if parsed.tzinfo is None:
                raise ValueError("sem fuso")
        except ValueError:
            reasons.append("finished_at não é RFC 3339")
        data = b""
        if not log_path.is_file():
            reasons.append("log em falta ao lado do sidecar")
        else:
            data = log_path.read_bytes()
            reasons += validate_log(kind, data.decode(errors="replace"))
            declared = side.get("log_sha256")
            if declared is not None and (
                    not isinstance(declared, str)
                    or declared.lower() != sha256(data)):
                reasons.append("log_sha256 do sidecar não confere com "
                               "os bytes do log")
        if reasons:
            rejected.append({"kind": kind, "reason": "; ".join(reasons)})
        elif kind in accepted:
            rejected.append({"kind": kind, "reason": "duplicado"})
        else:
            accepted[kind] = (data, side)
    return accepted, rejected


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", default=".")
    ap.add_argument("--commit", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--import-dir")
    ap.add_argument("--probe", action="append", default=[],
                    choices=sorted(PROBES), metavar="KIND")
    ap.add_argument("--p0-open", type=int, required=True)
    ap.add_argument("--p1-open", type=int, required=True)
    ap.add_argument("--findings-source", required=True,
                    help="onde a contagem P0/P1 foi verificada (sem isto, "
                         "0/0 seria uma afirmação inventada)")
    args = ap.parse_args(argv)

    if not re.fullmatch(r"[0-9a-f]{40}", args.commit):
        ap.error("--commit tem de ser um SHA completo de 40 hex minúsculos")
    repo = Path(args.repo).resolve()
    out = Path(args.out).resolve()
    if out == repo or repo in out.parents:
        ap.error("--out tem de ficar fora do repositório (árvore limpa)")
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    if head != args.commit:
        print(f"HEAD {head} != --commit {args.commit}: recusado "
              "(evidência só do SHA avaliado)", file=sys.stderr)
        return 2
    if git(repo, "status", "--porcelain").stdout != "":
        print("árvore suja: recusado (CVG-01 exige árvore limpa)",
              file=sys.stderr)
        return 2

    out.mkdir(parents=True, exist_ok=True)
    (out / "logs").mkdir(exist_ok=True)
    collection = {
        "commit": args.commit,
        "tree": git(repo, "rev-parse", "HEAD^{tree}").stdout.strip(),
        "collected_at": now(),
        "findings": {"p0_open": args.p0_open, "p1_open": args.p1_open,
                     "source": args.findings_source},
        "tools_present": {t: bool(shutil.which(t)) for t in TOOLS},
        "accepted": [], "accepted_provenance": {}, "rejected": [],
        "probe_failures": [],
    }
    evidence = {}  # kind -> dict do bundle

    def add(kind, text, command, finished_at):
        data = text if isinstance(text, bytes) else text.encode()
        (out / "logs" / f"{kind}.log").write_bytes(data)
        evidence[kind] = {
            "kind": kind, "sha": args.commit, "result": "pass",
            "skipped": False, "command": command,
            "log": f"logs/{kind}.log", "log_sha256": sha256(data),
            "finished_at": finished_at,
        }
        collection["accepted"].append(kind)

    log, _, reasons = collect_git_integrity(repo, args.commit, out)
    if log is None:
        collection["probe_failures"].append(
            {"kind": "git-integrity", "reason": "; ".join(reasons)})
    else:
        add("git-integrity", log,
            "git rev-parse HEAD; git rev-parse HEAD^{tree}; "
            "git status --porcelain", now())

    for kind in args.probe:
        result, failure = run_probe(kind, repo, out)
        if failure:
            collection["probe_failures"].append(
                {"kind": kind, "reason": failure})
        else:
            text, command = result
            add(kind, text, command, now())

    accepted, rejected = import_evidence(args.import_dir, args.commit)
    collection["rejected"] = rejected
    for kind, (data, side) in sorted(accepted.items()):
        if kind in evidence:
            collection["rejected"].append(
                {"kind": kind, "reason": "já recolhido por probe"})
            continue
        add(kind, data, side["command"], side["finished_at"])
        prov = {k: side[k] for k in
                ("source", "run_id", "run_url", "workflow", "job",
                 "log_sha256")
                if isinstance(side.get(k), (str, int))}
        if prov:
            collection["accepted_provenance"][kind] = prov

    criteria = []
    for cid, sets in CRITERIA:
        kinds = sorted({k for s in sets for k in s if k in evidence})
        complete = any(all(k in evidence for k in s) for s in sets)
        criteria.append({
            "id": cid,
            "status": "pass" if complete else "fail",
            "evidence": [evidence[k] for k in kinds],
        })
        missing = [k for s in sets for k in s if k not in evidence]
        if not complete:
            collection.setdefault("missing", {})[cid] = sorted(set(missing))

    bundle = {
        "schema_version": 1,
        "commit": args.commit,
        "generated_at": now(),
        "findings": {"p0_open": args.p0_open, "p1_open": args.p1_open},
        "criteria": criteria,
    }
    (out / "bundle.json").write_text(
        json.dumps(bundle, indent=2, ensure_ascii=False) + "\n")
    (out / "collection.json").write_text(
        json.dumps(collection, indent=2, ensure_ascii=False) + "\n")
    passed = [c["id"] for c in criteria if c["status"] == "pass"]
    print(f"bundle em {out}/bundle.json; critérios com evidência "
          f"completa: {passed or 'nenhum'}; em falta: "
          f"{collection.get('missing', {})}")
    print("veredito é do gate: go run ./cmd/artex-cvgate "
          f"-evidence {out}/bundle.json -repo {repo}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
