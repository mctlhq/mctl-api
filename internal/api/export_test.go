package api

import "time"

// Test-only handles for the external api_test package.

// LegacyRelayTotal is the mctl-agents-approve legacy relay counter.
var LegacyRelayTotal = legacyRelayTotal

// AgentRunsReadBudget is the bound of one read of the agent-run list.
func AgentRunsReadBudget() time.Duration { return agentRunsReadBudget }

// SetAgentRunsReadBudget replaces it and returns the way back.
func SetAgentRunsReadBudget(d time.Duration) (restore func()) {
	old := agentRunsReadBudget
	agentRunsReadBudget = d
	return func() { agentRunsReadBudget = old }
}
