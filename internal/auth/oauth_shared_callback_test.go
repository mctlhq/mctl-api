package auth

import (
	"bytes"
	"io"
	"net/http"
	"testing"

	"github.com/mctlhq/mctl-api/internal/auth/cimd"
)

type sharedCallbackRT func(*http.Request) (*http.Response, error)

func (f sharedCallbackRT) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// The document names the shared callback, and it is refused all the same
// while the document's other callback is accepted.
func TestCIMDClientCannotUseSharedTenantCallback(t *testing.T) {
	const id = "https://portal.example.com/oauth/client.json"
	const own = "https://portal.example.com/servers-callback"
	const shared = "https://oauth-callbacks.cloudflareaccess.com/cdn-cgi/access/outbound-oauth-callback"
	doc := `{"client_id":"` + id + `","client_name":"Portal","redirect_uris":["` + own + `","` + shared + `"],"token_endpoint_auth_method":"none"}`
	hc := &http.Client{Transport: sharedCallbackRT(func(r *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}}, Body: io.NopCloser(bytes.NewReader([]byte(doc))), Request: r}, nil
	})}
	s := &OAuthServer{CIMD: cimd.NewResolver(cimd.Options{AllowedHosts: []string{"portal.example.com"}, HTTPClient: hc})}

	if !s.IsRedirectURIAllowed(id, own) {
		t.Error("the document's own callback was refused")
	}
	if s.IsRedirectURIAllowed(id, shared) {
		t.Error("the shared callback was accepted")
	}
}

func TestIsSharedTenantCallback(t *testing.T) {
	for uri, want := range map[string]bool{
		"https://oauth-callbacks.cloudflareaccess.com/cdn-cgi/access/outbound-oauth-callback": true,
		"https://OAuth-Callbacks.CloudflareAccess.com./cdn-cgi/access/x":                      true,
		"https://oauth-callbacks\u3002cloudflareaccess.com/cb":                                true,
		"https://oauth-callbacks%E3%80%82cloudflareaccess.com/cb":                             true,
		"https://oauth-callbacks\uff0ecloudflareaccess\uff61com/cb":                           true,
		"https://\uff4fauth-callbacks.cloudflareaccess.com/cb":                                true,
		"https://oauth-callbacks.cloudflareaccess.com../cb":                                   true,
		"https://oauth-callbacks.cloud\u00adflareaccess.com/cb":                               true,
		"https://b\u00fccher.example/callback":                                                false,
		"https://my_app.example.com/callback":                                                 false,
		"https://oauth-callbacks.cloudflareaccess.com:443/other":                              true,
		"https://mcp.mctl.ai/servers-callback":                                                false,
		"https://oauth-callbacks.cloudflareaccess.com.example.org/cb":                         false,
		"http://127.0.0.1:1234/callback":                                                      false,
	} {
		if got := isSharedTenantCallback(uri); got != want {
			t.Errorf("isSharedTenantCallback(%q) = %v, want %v", uri, got, want)
		}
	}
}
