package sandbox

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
)

// newEgressToken mints a task's egress proxy token: 256 bits, hex. The
// runner generates it per task, hands it to the egress proxy
// (EnvEgressToken) and to the worker/MCP proxy URLs as userinfo, and
// never logs it.
func newEgressToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate egress token: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// egressTokenFingerprintPart is the fingerprint contribution of the task
// token: a hash only, so rotating the token recreates the proxy (and the
// worker/MCP containers whose proxy URLs carry it) without the token
// landing in a label or annotation.
func egressTokenFingerprintPart(token string) string {
	if token == "" {
		return ""
	}
	return "|egress-token=" + fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
}

// proxyAuthUserinfo is the userinfo worker/MCP proxy URLs carry.
func proxyAuthUserinfo(token string) string {
	if token == "" {
		return ""
	}
	return EgressProxyUser + ":" + token + "@"
}
