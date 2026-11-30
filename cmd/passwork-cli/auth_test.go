package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newMockPassworkServer(t *testing.T, behavior string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Response-Format") != "raw" {
			t.Errorf("request %s: missing X-Response-Format: raw", r.URL.Path)
		}
		body, _ := io.ReadAll(r.Body)
		writeJSON := func(status int, payload map[string]any) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			b, _ := json.Marshal(payload)
			_, _ = w.Write(b)
		}
		switch r.URL.Path {
		case "/api/v1/csrf-tokens/generate":
			if r.Header.Get("X-CSRF-Token") != "" {
				t.Errorf("csrf-tokens/generate: unexpected X-CSRF-Token header")
			}
			writeJSON(http.StatusOK, map[string]any{"csrfToken": "csrf-token-1"})
		case "/api/v1/users/login":
			var req map[string]string
			if err := json.Unmarshal(body, &req); err != nil {
				writeJSON(http.StatusBadRequest, map[string]any{"errors": []any{map[string]string{"message": "bad json"}}})
				return
			}
			if req["username"] != "user" || req["password"] != "secret" {
				writeJSON(http.StatusUnauthorized, map[string]any{"errors": []any{map[string]string{"message": "invalid credentials"}}})
				return
			}
			switch behavior {
			case "direct":
				writeJSON(http.StatusOK, map[string]any{"accessToken": "direct-token", "refreshToken": "refresh-1"})
			case "2fa":
				writeJSON(http.StatusOK, map[string]any{"status": "awaiting_2fa", "requires2FA": true})
			case "delayed2fa-notoken":
				writeJSON(http.StatusOK, map[string]any{"accessToken": "login-token-1"})
			default:
				writeJSON(http.StatusOK, map[string]any{"accessToken": "fallback-token"})
			}
		case "/api/v1/users/info":
			switch behavior {
			case "delayed2fa", "delayed2fa-notoken":
				writeJSON(http.StatusOK, map[string]any{"isTwoFactorAuthEnabled": true, "twoFactorAuthType": "totp"})
			default:
				writeJSON(http.StatusOK, map[string]any{"isTwoFactorAuthEnabled": false})
			}
		case "/api/v1/sessions/current/info":
			switch behavior {
			case "delayed2fa":
				writeJSON(http.StatusOK, map[string]any{"isTwoFactorAuthRequired": true})
			default:
				writeJSON(http.StatusOK, map[string]any{"isTwoFactorAuthRequired": false})
			}
		case "/api/v1/users/2fa/totp/authorize":
			if r.Header.Get("X-CSRF-Token") != "csrf-token-1" {
				t.Errorf("2fa/totp/authorize: expected X-CSRF-Token=csrf-token-1, got %q", r.Header.Get("X-CSRF-Token"))
			}
			var req struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(body, &req); err != nil {
				writeJSON(http.StatusBadRequest, map[string]any{"errors": []any{map[string]string{"message": "bad json"}}})
				return
			}
			if req.Code != "123456" {
				writeJSON(http.StatusBadRequest, map[string]any{"errors": []any{map[string]string{"message": "invalid code"}}})
				return
			}
			if behavior == "delayed2fa-notoken" {
				// Server confirms the 2FA but does not issue a fresh token.
				writeJSON(http.StatusOK, map[string]any{"success": true})
				return
			}
			writeJSON(http.StatusOK, map[string]any{"accessToken": "final-token", "accessTokenExpiredAt": 1800000000})
		default:
			t.Errorf("unexpected request path %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestInteractiveLoginDirectToken(t *testing.T) {
	srv := newMockPassworkServer(t, "direct")
	in := bufio.NewReader(strings.NewReader("user\nsecret\n"))
	var out strings.Builder
	token, err := interactiveLogin(srv.URL, in, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "direct-token" {
		t.Fatalf("token=%q, want direct-token", token)
	}
	if strings.Contains(out.String(), "Two-factor") {
		t.Fatalf("direct login should not prompt for 2FA, output: %q", out.String())
	}
}

func TestInteractiveLoginWith2FA(t *testing.T) {
	srv := newMockPassworkServer(t, "2fa")
	in := bufio.NewReader(strings.NewReader("user\nsecret\n123456\n"))
	var out strings.Builder
	token, err := interactiveLogin(srv.URL, in, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "final-token" {
		t.Fatalf("token=%q, want final-token", token)
	}
	if !strings.Contains(out.String(), "Two-factor authentication is required") {
		t.Fatalf("expected 2FA prompt in output: %q", out.String())
	}
}

func TestInteractiveLoginDelayed2FA(t *testing.T) {
	srv := newMockPassworkServer(t, "delayed2fa")
	in := bufio.NewReader(strings.NewReader("user\nsecret\n123456\n"))
	var out strings.Builder
	token, err := interactiveLogin(srv.URL, in, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "final-token" {
		t.Fatalf("token=%q, want final-token", token)
	}
	if !strings.Contains(out.String(), "Two-factor authentication is required") {
		t.Fatalf("expected 2FA prompt in output: %q", out.String())
	}
}

func TestInteractiveLoginDelayed2FAWithoutNewToken(t *testing.T) {
	srv := newMockPassworkServer(t, "delayed2fa-notoken")
	in := bufio.NewReader(strings.NewReader("user\nsecret\n123456\n"))
	var out strings.Builder
	token, err := interactiveLogin(srv.URL, in, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "login-token-1" {
		t.Fatalf("token=%q, want login-token-1 (kept from login)", token)
	}
}

func TestInteractiveLoginBase64WrappedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wrap := func(payload map[string]any) []byte {
			inner, _ := json.Marshal(payload)
			return []byte(`{"format":"base64","content":"` + base64.StdEncoding.EncodeToString(inner) + `"}`)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		switch r.URL.Path {
		case "/api/v1/csrf-tokens/generate":
			_, _ = w.Write(wrap(map[string]any{"csrfToken": "csrf-b64"}))
		case "/api/v1/users/login":
			_, _ = w.Write(wrap(map[string]any{"accessToken": "token-b64"}))
		case "/api/v1/users/info":
			_, _ = w.Write(wrap(map[string]any{"isTwoFactorAuthEnabled": false}))
		case "/api/v1/sessions/current/info":
			_, _ = w.Write(wrap(map[string]any{"isTwoFactorAuthRequired": false}))
		default:
			t.Errorf("unexpected path %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	in := bufio.NewReader(strings.NewReader("user\nsecret\n"))
	var out strings.Builder
	token, err := interactiveLogin(srv.URL, in, &out)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if token != "token-b64" {
		t.Fatalf("token=%q, want token-b64", token)
	}
}

func TestDecodeAPIResponse(t *testing.T) {
	plain := []byte(`{"ok":true}`)
	if got := string(decodeAPIResponse(plain)); got != `{"ok":true}` {
		t.Fatalf("plain: got %q", got)
	}
	wrapped := []byte(`{"format":"base64","content":"` + base64.StdEncoding.EncodeToString([]byte(`{"a":1}`)) + `"}`)
	if got := string(decodeAPIResponse(wrapped)); got != `{"a":1}` {
		t.Fatalf("wrapped: got %q", got)
	}
}

func TestFirstNonEmptyAndAnyFlagTrue(t *testing.T) {
	m := map[string]any{"b": "x", "flag": true, "off": false}
	if got := firstNonEmpty(m, "a", "b"); got != "x" {
		t.Fatalf("firstNonEmpty=%q, want x", got)
	}
	if !anyFlagTrue(m, "flag") {
		t.Fatalf("anyFlagTrue(flag)=false, want true")
	}
	if anyFlagTrue(m, "off", "missing") {
		t.Fatalf("anyFlagTrue(off,missing)=true, want false")
	}
}

func TestInteractiveLoginInvalidOTPLength(t *testing.T) {
	srv := newMockPassworkServer(t, "2fa")
	in := bufio.NewReader(strings.NewReader("user\nsecret\n123\n"))
	var out strings.Builder
	_, err := interactiveLogin(srv.URL, in, &out)
	if err == nil || !strings.Contains(err.Error(), "6 digits") {
		t.Fatalf("expected 6-digit validation error, got: %v", err)
	}
}

func TestInteractiveLoginFailedLogin(t *testing.T) {
	srv := newMockPassworkServer(t, "2fa")
	in := bufio.NewReader(strings.NewReader("user\nwrongpass\n"))
	var out strings.Builder
	_, err := interactiveLogin(srv.URL, in, &out)
	if err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 login error, got: %v", err)
	}
}
