package intercept

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Decoding layer for the destructive floor (entrega C): common encodings
// and shell spellings are expanded before the floor patterns run, so
// `echo cm0gLXJmIC8= | base64 -d | sh`, `sh -c '...'`, `eval ...`,
// interpreters, process substitution and quote/IFS/variable tricks meet
// the same floor as the plain spelling. This is defence in depth, never
// the boundary: no finite decoder catches every representation, and the
// sandbox remains the containment. Expansion is bounded (depth, count
// and size) so a hostile command cannot make the check expensive.
const (
	decodeMaxDepth    = 3
	decodeMaxVariants = 64
	decodeMaxBytes    = 64 << 10
)

var (
	base64TokenRe = regexp.MustCompile(`[A-Za-z0-9+/=_-]{12,}`)
	hexTokenRe    = regexp.MustCompile(`\b[0-9a-fA-F]{16,}\b`)
	hexEscapeRe   = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
	uniEscapeRe   = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)
	octEscapeRe   = regexp.MustCompile(`\\([0-7]{3})`)
	quotedRe      = regexp.MustCompile(`(?:\b(?:ba|z|da|k)?sh\s+-c|\beval\b|\b(?:python3?|perl|ruby|node|php)\s+-[ce]\b|\b(?:source|\.)\s+<\(|\b(?:ba|z|da)?sh\s+<\(|\$\()\s*(?:'([^']*)'|"([^"]*)")`)
	assignRe      = regexp.MustCompile(`(?:^|[;&|\n]\s*)([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|]+)`)
)

// decodedVariants returns text plus its bounded decoding expansion.
func decodedVariants(text string) []string {
	seen := map[string]bool{text: true}
	out := []string{text}
	frontier := []string{text}
	for depth := 0; depth < decodeMaxDepth && len(out) < decodeMaxVariants; depth++ {
		var next []string
		for _, cur := range frontier {
			for _, v := range expandOnce(cur) {
				if v == "" || len(v) > decodeMaxBytes || seen[v] {
					continue
				}
				seen[v] = true
				out = append(out, v)
				next = append(next, v)
				if len(out) >= decodeMaxVariants {
					break
				}
			}
		}
		frontier = next
	}
	return out
}

func expandOnce(text string) []string {
	var out []string
	// base64 blobs (standard and URL-safe, padded or not).
	for _, tok := range base64TokenRe.FindAllString(text, -1) {
		if s, ok := tryBase64(tok); ok {
			out = append(out, s)
		}
	}
	// Long hex blobs (xxd -r -p, printf pipelines).
	for _, tok := range hexTokenRe.FindAllString(text, -1) {
		if len(tok)%2 == 0 {
			if b, err := hex.DecodeString(tok); err == nil && printableText(string(b)) {
				out = append(out, string(b))
			}
		}
	}
	// Escape spellings: \xNN, \uNNNN, \NNN (printf, $'...', interpreters).
	if s := unescapeShell(text); s != text {
		out = append(out, s)
	}
	// Quoted payloads: sh -c '...', eval "...", python3 -c '...',
	// bash <(echo '...') — the inner text is checked on its own and
	// decoded further by the next round.
	for _, m := range quotedRe.FindAllStringSubmatch(text, -1) {
		inner := m[1]
		if inner == "" {
			inner = m[2]
		}
		if inner != "" {
			out = append(out, inner)
		}
	}
	// Spelling normalisation: $IFS/${IFS} as space, quote concatenation
	// (r''m, "r"m) and backslash escapes (r\m) collapsed.
	if s := normalizeSpelling(text); s != text {
		out = append(out, s)
	}
	// Simple variable substitution: x=rm; $x -rf / and a=-rf; rm $a /.
	if s := expandAssignments(text); s != text {
		out = append(out, s)
	}
	return out
}

func tryBase64(tok string) (string, bool) {
	t := strings.TrimRight(tok, "=")
	if len(t) < 8 {
		return "", false
	}
	for _, enc := range []*base64.Encoding{
		base64.RawStdEncoding, base64.RawURLEncoding,
		base64.StdEncoding, base64.URLEncoding,
	} {
		b, err := enc.DecodeString(t)
		if err == nil && len(b) > 0 && printableText(string(b)) {
			return string(b), true
		}
		if err == nil {
			b2, err2 := enc.DecodeString(tok)
			if err2 == nil && len(b2) > 0 && printableText(string(b2)) {
				return string(b2), true
			}
		}
	}
	return "", false
}

func printableText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 && r != '\n' && r != '\t' {
			return false
		}
		if r == 0x7f {
			return false
		}
	}
	return true
}

func unescapeShell(text string) string {
	s := hexEscapeRe.ReplaceAllStringFunc(text, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 8)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
	s = uniEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
	s = octEscapeRe.ReplaceAllStringFunc(s, func(m string) string {
		n, err := strconv.ParseUint(m[1:], 8, 8)
		if err != nil {
			return m
		}
		return string(rune(n))
	})
	return s
}

func normalizeSpelling(text string) string {
	s := strings.ReplaceAll(text, "${IFS}", " ")
	s = strings.ReplaceAll(s, "$IFS", " ")
	s = strings.ReplaceAll(s, "''", "")
	s = strings.ReplaceAll(s, `""`, "")
	// Collapse quote concatenation and backslash escapes between word
	// characters: "r"m, 'r'm, r\m all become rm. Only applied to the
	// variant, never to what runs.
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c == '\'' || c == '"' || c == '\\') && i+1 < len(s) && isWordByte(s[i+1]) &&
			(i == 0 || isWordByte(s[i-1]) || s[i-1] == '\'' || s[i-1] == '"') {
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func isWordByte(c byte) bool {
	return c == '_' || c == '-' || c == '/' || c == '.' ||
		(c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
}

func expandAssignments(text string) string {
	vars := map[string]string{}
	for _, m := range assignRe.FindAllStringSubmatch(text, -1) {
		vars[m[1]] = strings.Trim(m[2], `'"`)
	}
	if len(vars) == 0 {
		return text
	}
	s := text
	for name, val := range vars {
		s = strings.ReplaceAll(s, "${"+name+"}", val)
		s = strings.ReplaceAll(s, "$"+name, val)
	}
	return s
}
