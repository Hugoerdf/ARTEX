// Command artex-cvgate evaluates the ARTEX Core Validation Gate
// (CVG-01..12) against an evidence bundle. Exit 0 means PASS, 1 means
// FAIL, 2 means the bundle could not be read. Skip is never PASS and all
// evidence must be bound to the exact commit under evaluation.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Autumn-27/artex/cvgate"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "template" {
		commit := ""
		if len(os.Args) > 2 {
			commit = os.Args[2]
		}
		out, _ := json.MarshalIndent(cvgate.Template(commit), "", "  ")
		fmt.Println(string(out))
		return
	}
	fs := flag.NewFlagSet("artex-cvgate", flag.ExitOnError)
	bundlePath := fs.String("evidence", "", "caminho do bundle JSON de evidência (obrigatório)")
	repo := fs.String("repo", ".", "repositório a verificar para CVG-01 (HEAD e árvore limpa)")
	format := fs.String("format", "md", "formato de saída: md ou json")
	_ = fs.Parse(os.Args[1:])
	if *bundlePath == "" {
		fmt.Fprintln(os.Stderr, "uso: artex-cvgate -evidence bundle.json [-repo .] [-format md|json] | artex-cvgate template [commit]")
		os.Exit(2)
	}
	bundle, err := cvgate.LoadBundle(*bundlePath)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	head, clean := repoState(*repo)
	rep := cvgate.Evaluate(bundle, filepath.Dir(*bundlePath), head, clean)
	if *format == "json" {
		out, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(out))
	} else {
		fmt.Print(rep.Markdown())
	}
	if !rep.Pass {
		os.Exit(1)
	}
}

// repoState returns HEAD and whether the tree is clean. Any git failure
// yields head == "", which the gate treats as unverified (CVG-01 FAIL).
func repoState(repo string) (string, bool) {
	headOut, err := exec.Command("git", "-C", repo, "rev-parse", "HEAD").Output()
	if err != nil {
		return "", false
	}
	statusOut, err := exec.Command("git", "-C", repo, "status", "--porcelain").Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(headOut)), strings.TrimSpace(string(statusOut)) == ""
}
