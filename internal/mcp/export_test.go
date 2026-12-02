package mcp

import (
	"context"

	"github.com/mark3labs/mcp-go/server"
)

// Test-only handles for the external mcp_test package.

// SetConnectExtraTools installs the test hook of the isolated Connect registry.
func (s *Server) SetConnectExtraTools(f func() []server.ServerTool) { s.connectExtraTools = f }

// ConnectRequest is the Connect-only loopback helper.
func (s *Server) ConnectRequest(ctx context.Context, method, path string) ([]byte, error) {
	return s.connectRequest(ctx, method, path)
}
