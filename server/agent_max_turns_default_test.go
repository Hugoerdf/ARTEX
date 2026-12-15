package server

import (
	"testing"

	"github.com/Autumn-27/artex/agent"
)

// Without a DB row, max_turns resolves to the finite default, not unlimited.
func TestAgentMaxTurnsDefaultsFinite(t *testing.T) {
	s := &Server{m: &Manager{}}
	if got := s.agentMaxTurns("worker"); got != agent.DefaultAgentMaxTurns || got <= 0 {
		t.Fatalf("agentMaxTurns without DB = %d, want finite default %d", got, agent.DefaultAgentMaxTurns)
	}
}
