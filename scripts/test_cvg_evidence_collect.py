#!/usr/bin/env python3
"""Testes do coletor de evidência CVG: fail-closed, sem inventar PASS."""
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location(
    "cvg_collect", ROOT / "scripts" / "cvg-evidence-collect.py")
collect = importlib.util.module_from_spec(spec)
spec.loader.exec_module(collect)


def make_repo(tmp):
    repo = Path(tmp) / "repo"
    repo.mkdir()
    env = ["git", "-C", str(repo), "-c", "user.email=t@t", "-c", "user.name=t"]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    (repo / "f.txt").write_text("x\n")
    subprocess.run(env + ["add", "."], check=True)
    subprocess.run(env + ["commit", "-qm", "init"], check=True)
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"],
                          capture_output=True, text=True).stdout.strip()
    return repo, head


def run_collect(repo, head, out, *extra):
    return collect.main([
        "--repo", str(repo), "--commit", head, "--out", str(out),
        "--p0-open", "0", "--p1-open", "1",
        "--findings-source", "teste", *extra])


class CollectTest(unittest.TestCase):
    def test_criteria_map_matches_gate_go(self):
        gate = (ROOT / "cvgate" / "gate.go").read_text()
        for cid, sets in collect.CRITERIA:
            line = next(ln for ln in gate.splitlines() if f'ID: "{cid}"' in ln)
            kinds_in_gate = set(re.findall(r'"([a-z0-9-]+)"', line)) - {cid}
            self.assertEqual(kinds_in_gate,
                             {k for s in sets for k in s}, cid)

    def test_git_only_bundle_fails_rest_honestly(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, head = make_repo(tmp)
            out = Path(tmp) / "bundle"
            self.assertEqual(run_collect(repo, head, out), 0)
            bundle = json.loads((out / "bundle.json").read_text())
            self.assertEqual(bundle["commit"], head)
            status = {c["id"]: c["status"] for c in bundle["criteria"]}
            self.assertEqual(status["CVG-01"], "pass")
            self.assertTrue(all(s == "fail" for i, s in status.items()
                                if i != "CVG-01"))
            ev = bundle["criteria"][0]["evidence"][0]
            log = (out / ev["log"]).read_bytes()
            self.assertEqual(ev["log_sha256"], collect.sha256(log))
            self.assertIn(head, log.decode())
            coll = json.loads((out / "collection.json").read_text())
            self.assertIn("ci-go", coll["missing"]["CVG-02"])

    def test_wrong_head_and_dirty_tree_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, head = make_repo(tmp)
            out = Path(tmp) / "bundle"
            self.assertEqual(run_collect(repo, "0" * 40, out), 2)
            (repo / "f.txt").write_text("dirty\n")
            self.assertEqual(run_collect(repo, head, out), 2)
            self.assertFalse((out / "bundle.json").exists())

    def test_import_rejects_wrong_sha_skip_and_missing_marker(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, head = make_repo(tmp)
            imp = Path(tmp) / "import"
            imp.mkdir()
            cases = {
                # sha de outro commit: nunca relabelar
                "ci-go": ({"sha": "a" * 40}, "ok\n"),
                # skip no log
                "ci-web": ({"sha": head}, "--- SKIP: TestX (0.00s)\n"),
                # marcador Docker ausente
                "docker-dns-egress": ({"sha": head}, "ok sem marcador\n"),
                # válido: entra
                "cdp-identity": ({"sha": head}, "ok\n"),
            }
            for kind, (over, log) in cases.items():
                side = {"kind": kind, "result": "pass", "skipped": False,
                        "command": "run " + kind,
                        "finished_at": "2026-12-22T19:00:00Z", **over}
                (imp / f"{kind}.json").write_text(json.dumps(side))
                (imp / f"{kind}.log").write_text(log)
            out = Path(tmp) / "bundle"
            self.assertEqual(
                run_collect(repo, head, out, "--import-dir", str(imp)), 0)
            bundle = json.loads((out / "bundle.json").read_text())
            kinds = {e["kind"] for c in bundle["criteria"]
                     for e in c["evidence"]}
            self.assertEqual(kinds, {"git-integrity", "cdp-identity"})
            coll = json.loads((out / "collection.json").read_text())
            rejected = {r["kind"] for r in coll["rejected"]}
            self.assertEqual(rejected,
                             {"ci-go", "ci-web", "docker-dns-egress"})

    def test_probe_without_postgres_is_failure_not_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, head = make_repo(tmp)
            out = Path(tmp) / "bundle"
            import os
            old = os.environ.pop("ARTEX_PG_DSN", None)
            try:
                self.assertEqual(run_collect(
                    repo, head, out, "--probe", "e1-postgres"), 0)
            finally:
                if old is not None:
                    os.environ["ARTEX_PG_DSN"] = old
            coll = json.loads((out / "collection.json").read_text())
            self.assertEqual(coll["probe_failures"][0]["kind"], "e1-postgres")
            bundle = json.loads((out / "bundle.json").read_text())
            cvg03 = next(c for c in bundle["criteria"] if c["id"] == "CVG-03")
            self.assertEqual((cvg03["status"], cvg03["evidence"]),
                             ("fail", []))

    def test_markers_match_gate_go_required_markers(self):
        gate = (ROOT / "cvgate" / "gate.go").read_text()
        block = gate.split("var requiredMarkers", 1)[1].split("}", 1)[0]
        in_gate = dict(re.findall(r'"([a-z0-9-]+)":\s*"([^"]+)"', block))
        self.assertEqual(in_gate, collect.MARKERS)
        # os dois marcadores que faltavam no gate (produtores já os emitem:
        # sandbox/kube_e2e_test.go, server/e2e_real_chromium_test.go)
        self.assertEqual(in_gate["kube-cni-enforcement"],
                         "ARTEX_E2E_REAL_KUBE=PASS")
        self.assertEqual(in_gate["sandbox-production"],
                         "ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS")

    def test_import_kube_sandbox_hash_and_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo, head = make_repo(tmp)
            imp = Path(tmp) / "import"
            imp.mkdir()
            # válido com log_sha256 + proveniência CI; bytes com CRLF e
            # sem newline final têm de ser preservados exatamente
            kube_log = b"run\r\nARTEX_E2E_REAL_KUBE=PASS"
            cases = {
                "kube-cni-enforcement": (
                    {"sha": head, "log_sha256":
                     hashlib.sha256(kube_log).hexdigest(),
                     "source": "github-actions", "run_id": 123,
                     "job": "kube-e2e"}, kube_log),
                # log_sha256 declarado errado: rejeitado
                "sandbox-production": (
                    {"sha": head, "log_sha256": "0" * 64},
                    b"ARTEX_E2E_REAL_CHROMIUM_SANDBOX=PASS\n"),
                # marcador PASS e FAIL no mesmo log: contraditório
                "chromium-egress": (
                    {"sha": head},
                    b"ARTEX_E2E_REAL_CHROMIUM=PASS\n"
                    b"ARTEX_E2E_REAL_CHROMIUM=FAIL\n"),
            }
            for kind, (over, log) in cases.items():
                side = {"kind": kind, "result": "pass", "skipped": False,
                        "command": "run " + kind,
                        "finished_at": "2026-12-22T19:00:00Z", **over}
                (imp / f"{kind}.json").write_text(json.dumps(side))
                (imp / f"{kind}.log").write_bytes(log)
            out = Path(tmp) / "bundle"
            self.assertEqual(
                run_collect(repo, head, out, "--import-dir", str(imp)), 0)
            bundle = json.loads((out / "bundle.json").read_text())
            kinds = {e["kind"] for c in bundle["criteria"]
                     for e in c["evidence"]}
            self.assertEqual(kinds, {"git-integrity", "kube-cni-enforcement"})
            self.assertEqual(
                (out / "logs" / "kube-cni-enforcement.log").read_bytes(),
                kube_log)
            coll = json.loads((out / "collection.json").read_text())
            self.assertEqual({r["kind"] for r in coll["rejected"]},
                             {"sandbox-production", "chromium-egress"})
            prov = coll["accepted_provenance"]["kube-cni-enforcement"]
            self.assertEqual((prov["source"], prov["run_id"], prov["job"]),
                             ("github-actions", 123, "kube-e2e"))
            # proveniência nunca entra no bundle (gate é estrito)
            self.assertNotIn("run_id", json.dumps(bundle))


if __name__ == "__main__":
    sys.exit(unittest.main())
