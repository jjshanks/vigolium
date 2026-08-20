package loginsig

import (
	"net/url"
	"testing"
)

func TestLooksLikeLoginURL(t *testing.T) {
	tests := []struct {
		raw  string
		want bool
	}{
		// IdP hosts
		{"https://login.microsoftonline.com/common/oauth2/authorize", true},
		{"https://accounts.google.com/o/oauth2/v2/auth", true},
		{"https://tenant.okta.com/app/x", true},
		{"https://acme.auth0.com/authorize", true},
		// login host prefixes
		{"https://login.example.com/", true},
		{"https://sso.example.com/start", true},
		{"https://idp.example.com/", true},
		// login path markers on an ordinary host
		{"https://app.example.com/oauth2/authorize?response_type=code", true},
		{"https://app.example.com/saml/acs", true},
		{"https://app.example.com/signin", true},
		{"https://app.example.com/login", true},
		// Cloudflare Access — managed auth gateway by host and by portal path
		{"https://acme-code.cloudflareaccess.com/cdn-cgi/access/verify-code/app.acme.com", true},
		{"https://acme.example.com/cdn-cgi/access/login/app.acme.com", true},
		// Auth-as-a-service IdP hosts. Matched as a parent suffix, so the bare
		// registrable domain covers every per-environment / per-tenant subdomain.
		{"https://test.stytch.com/v1/public/oauth/google/start?public_token=public-token-test-abc", true},
		{"https://api.stytch.com/v1/b2b/public/oauth/google/discovery/start", true},
		{"https://acme.frontegg.com/oauth/account/login", true},
		{"https://acme.kinde.com/", true},
		{"https://foo-bar-42.clerk.accounts.dev/v1/client", true},
		{"https://api.workos.com/user_management/authorize", true},
		{"https://api.descope.com/v1/auth/oauth/authorize", true},
		// The Stytch OAuth-start path marker also fires when the provider is
		// fronted by an app-owned custom domain that carries no login subdomain.
		{"https://auth-gateway.example.com/v1/public/oauth/google/start", true},
		// not login
		{"https://app.example.com/console/", false},
		// The "/public/oauth/" marker must not fire on an ordinary app path that
		// merely mentions one of its two segments.
		{"https://app.example.com/public/assets/oauth-icon.svg", false},
		{"https://app.example.com/docs/public/api/oauth-guide", false},
		{"https://app.example.com/settings/integrations/oauth", false},
		{"https://app.example.com/dashboard", false},
		{"https://api.example.com/v1/users", false},
	}
	for _, tt := range tests {
		u, err := url.Parse(tt.raw)
		if err != nil {
			t.Fatalf("parse %q: %v", tt.raw, err)
		}
		if got := LooksLikeLoginURL(u); got != tt.want {
			t.Errorf("LooksLikeLoginURL(%q) = %v, want %v", tt.raw, got, tt.want)
		}
	}
	if LooksLikeLoginURL(nil) {
		t.Errorf("LooksLikeLoginURL(nil) should be false")
	}
}

func TestBodyLooksLikeLogin(t *testing.T) {
	tests := []struct {
		name string
		body string
		want bool
	}{
		{"password input double quotes", `<input type="password" name="p">`, true},
		{"password input single quotes", `<input type='password'>`, true},
		{"password input unquoted", `<input type=password>`, true},
		{"uppercase TYPE", `<INPUT TYPE="PASSWORD">`, true},
		// Cloudflare Access verify-code wall: an OTP text field, no password input,
		// recognized by its auth-shell class names.
		{"cloudflare access authbox", `<div class="AuthBox"><div class="AuthBox-body">`, true},
		{"cloudflare access form", `<form class="AuthFormLogin" action="/cdn-cgi/access/callback">`, true},
		{"no password field", `<form><input type="text"><button>Go</button></form>`, false},
		{"empty", ``, false},
	}
	for _, tt := range tests {
		if got := BodyLooksLikeLogin([]byte(tt.body)); got != tt.want {
			t.Errorf("%s: BodyLooksLikeLogin = %v, want %v", tt.name, got, tt.want)
		}
	}
}
