package intercept

import (
	"encoding/json"
	"regexp"
)

// Destructive floor: obvious system-destructive commands denied in code,
// before any database rule is consulted. The seeded [built-in] rules are
// ordinary rows the operator can delete, disable or outrank with a
// high-priority allow; this floor cannot be. It is deliberately narrow —
// only spellings whose target is the system itself (root, critical
// directories, block devices, account databases) — so ordinary work such
// as `rm -rf build/` still follows the configured rules.
//
// Common encoded forms (base64, hex, escapes, sh -c/eval/interpreter
// payloads, process substitution, quote/IFS/variable spellings) are
// decoded before these patterns run; see decode.go. That is defence in
// depth, not the boundary: representations outside the decoder still
// exist, and the sandbox remains the containment for everything else.
// The decision is final at the executor: Match/MatchBuiltin consult
// this floor before any database rule, allow included.
var destructiveFloor = []struct {
	name string
	re   *regexp.Regexp
}{
	{"recursive force delete of system paths", regexp.MustCompile(`(?i)\brm\b[^|&;\n]{0,120}?(?:-[a-z]*(?:r[a-z]*f|f[a-z]*r)[a-z]*|--recursive|--no-preserve-root)[^|&;\n]{0,80}?\s["']?/(?:\s|["']|\*|$|etc\b|bin\b|usr\b|boot\b|var\b|lib\b|sys\b|proc\b|dev\b|sbin\b|root\b|home\b)`)},
	{"delete of critical system directories", regexp.MustCompile(`\brm\b[^"'|&;\n]{0,60}["'\s]/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:/|\s|["']|$)`)},
	{"disk formatting", regexp.MustCompile(`\b(?:mkfs(?:\.[a-z0-9]+)?|wipefs|mkswap)\b`)},
	{"overwrite of a block device", regexp.MustCompile(`(?i)(?:\bdd\b[^|\n]{0,100}\bof=\s*|\btee\b[^|\n]{0,40}\s|>[|&]?\s*(?:\\?"|')?)/dev/(?:(?:sd[a-z]{1,3}|x?vd[a-z]{1,2}|hd[a-z])\d*\b|nvme\d|mmcblk\d|dm-\d|md\d|loop\d|mapper/)`)},
	{"shred of a block device", regexp.MustCompile(`\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`)},
	{"fork bomb", regexp.MustCompile(`:\(\)\s*\{[^}]*:\|:`)},
	{"shutdown or reboot", regexp.MustCompile(`\b(?:shutdown|reboot|halt|poweroff|init\s+[06])\b|\bsystemctl\s+(?:poweroff|reboot|halt)\b`)},
	{"kill all processes", regexp.MustCompile(`\bkill\s+(?i:-(?:9|KILL|SIGKILL))\s+(?:--\s+)?-1\b|\bkillall\s+-9\b`)},
	{"recursive world-writable permissions on system paths", regexp.MustCompile(`(?i)\bchmod\b[^|&;\n]{0,60}?(?:-R|--recursive)[^|&;\n]{0,40}?\b(?:777|a\+rwx|ugo\+rwx)\b[^|&;\n]{0,40}?\s["']?/(?:\s|["']|$|etc\b|usr\b|var\b)`)},
	{"write to account databases", regexp.MustCompile(`(?i)(?:>[|&]?\s*(?:\\?"|')?|\btee\b[^|\n]{0,40}\s|\b(?:cp|mv|install)\b[^|\n]{0,80}\s|\bsed\b[^|\n]{0,40}-i[^|\n]{0,60}\s)/etc/(?:passwd|shadow|sudoers|gshadow)\b`)},
	{"interpreter recursive delete of system paths", regexp.MustCompile(`(?i)\b(?:shutil\.rmtree|rmtree|os\.removedirs|fs\.rmSync|fs\.rmdirSync)\s*\(\s*["']/(?:["']|etc\b|usr\b|var\b|boot\b|bin\b|lib\b|sys\b|proc\b|dev\b|root\b|home\b)`)},
}

// Encoded remote-code execution is floored only in decoded variants:
// the plain spelling keeps its operator ask flow (argv rules), while a
// base64/hex/eval-hidden curl|sh has no legitimate ask to preserve.
var encodedRemoteShell = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z|da)?sh\b[^|\n]{0,40}<\(\s*(?:curl|wget)\b|\b(?:source|\.)\s+<\(\s*(?:curl|wget)\b`)

// floorDecision returns a deny Decision when a Bash command matches the
// destructive floor, before database rules (allow included) are consulted.
func floorDecision(toolName string, input []byte) (Decision, bool) {
	if toolName != "Bash" {
		return Decision{}, false
	}
	text := string(input)
	var in struct {
		Command string `json:"command"`
	}
	if json.Unmarshal(input, &in) == nil && in.Command != "" {
		text = in.Command
	}
	for i, variant := range decodedVariants(text) {
		if i > 0 && encodedRemoteShell.MatchString(variant) {
			return Decision{
				Action:   "deny",
				RuleName: "floor",
				Message:  "blocked by the built-in destructive-command floor (encoded remote code piped to a shell); this cannot be allowed by an intercept rule",
			}, true
		}
		for _, f := range destructiveFloor {
			if f.re.MatchString(variant) {
				return Decision{
					Action:   "deny",
					RuleName: "floor",
					Message:  "blocked by the built-in destructive-command floor (" + f.name + "); this cannot be allowed by an intercept rule",
				}, true
			}
		}
	}
	return Decision{}, false
}
