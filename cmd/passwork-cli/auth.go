package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"golang.org/x/term"
)

type authSession struct {
	baseURL string
	token   string
	csrf    string
	client  *http.Client
}

// decodeAPIResponse handles Passwork responses: with the X-Response-Format: raw
// header the body is plain JSON, otherwise the JSON is wrapped in a
// {"format":"base64","content":"..."} envelope.
func decodeAPIResponse(body []byte) []byte {
	var raw struct {
		Format  string `json:"format"`
		Content string `json:"content"`
	}
	if err := json.Unmarshal(body, &raw); err == nil && raw.Format == "base64" && raw.Content != "" {
		if decoded, err := base64.StdEncoding.DecodeString(raw.Content); err == nil {
			return decoded
		}
	}
	return body
}

func firstNonEmpty(m map[string]any, keys ...string) string {
	for _, key := range keys {
		if value, ok := m[key].(string); ok && value != "" {
			return value
		}
	}
	return ""
}

// anyFlagTrue reports whether any of the named fields is a truthy value.
func anyFlagTrue(m map[string]any, keys ...string) bool {
	for _, key := range keys {
		value, present := m[key]
		if !present {
			continue
		}
		switch v := value.(type) {
		case bool:
			if v {
				return true
			}
		case string:
			if strings.EqualFold(v, "true") || strings.EqualFold(v, "yes") {
				return true
			}
		}
	}
	return false
}

func doAuthRequest(s *authSession, method, endpoint string, body []byte) (int, map[string]any, string, error) {
	var bodyReader io.Reader
	if len(body) > 0 {
		bodyReader = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, joinAPIURL(s.baseURL, endpoint), bodyReader)
	if err != nil {
		return 0, nil, "", fmt.Errorf("create request: %w", err)
	}
	req.Header.Set("X-Response-Format", "raw")
	req.Header.Set("Accept", "application/json")
	if len(body) > 0 {
		req.Header.Set("Content-Type", "application/json")
	}
	if s.token != "" {
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	if s.csrf != "" {
		req.Header.Set("X-CSRF-Token", s.csrf)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return 0, nil, "", fmt.Errorf("send request: %w", err)
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, "", fmt.Errorf("read response: %w", err)
	}
	payload := decodeAPIResponse(respBody)
	var m map[string]any
	if len(payload) > 0 {
		_ = json.Unmarshal(payload, &m)
	}
	return resp.StatusCode, m, string(payload), nil
}

// generateCSRFToken calls POST /api/v1/csrf-tokens/generate and stores the
// token on the session so it can be sent as X-CSRF-Token on later requests.
func (s *authSession) generateCSRFToken() error {
	code, m, payload, err := doAuthRequest(s, http.MethodPost, "/api/v1/csrf-tokens/generate", nil)
	if err != nil {
		return err
	}
	token := firstNonEmpty(m, "csrfToken", "csrf_token", "token", "value", "csrf")
	if token == "" && m != nil {
		if data, ok := m["data"].(map[string]any); ok {
			token = firstNonEmpty(data, "csrfToken", "csrf_token", "token", "value")
		}
	}
	if token == "" {
		return fmt.Errorf("could not extract CSRF token from %d response: %s", code, truncateForError(payload))
	}
	s.csrf = token
	return nil
}

// loginWithCredentials calls POST /api/v1/users/login with username and
// password. It returns the access token when the server issues one
// immediately; otherwise needs2FA signals that the caller should run the
// TOTP step.
func (s *authSession) loginWithCredentials(username, password string) (string, bool, error) {
	body, _ := json.Marshal(map[string]string{"username": username, "password": password})
	code, m, payload, err := doAuthRequest(s, http.MethodPost, "/api/v1/users/login", body)
	if err != nil {
		return "", false, err
	}
	if code != http.StatusOK && code != http.StatusCreated {
		return "", false, fmt.Errorf("login failed (%d): %s", code, truncateForError(payload))
	}
	if m == nil {
		return "", false, fmt.Errorf("empty login response")
	}
	tokens := []map[string]any{m}
	if data, ok := m["data"].(map[string]any); ok {
		tokens = append(tokens, data)
	}
	for _, mm := range tokens {
		if token := firstNonEmpty(mm, "accessToken", "access_token", "token", "jwt", "sessionToken"); token != "" {
			s.token = token
			return token, false, nil
		}
	}
	// The server may issue a fresh CSRF token with the login response;
	// adopt it for the subsequent 2FA call.
	if csrf := firstNonEmpty(m, "csrfToken", "csrf_token"); csrf != "" {
		s.csrf = csrf
	}
	needs2FA := anyFlagTrue(m, "requires2FA", "twoFactorRequired", "2faRequired", "otpRequired", "totpRequired", "requiresVerification")
	if !needs2FA {
		// No token and no explicit flag: an interactive flow was requested,
		// so treat it as "2FA pending" and let the caller ask for the code.
		needs2FA = true
	}
	return "", needs2FA, nil
}

// checkSessionTwoFactor calls GET /api/v1/sessions/current/info and reports
// whether the session still requires 2FA authorization. A session that
// cannot even be read (401/403) is treated as 2FA-pending: the server with
// enforced 2FA answers authenticated calls only after totp/authorize.
func (s *authSession) checkSessionTwoFactor() (bool, error) {
	status, m, _, err := doAuthRequest(s, http.MethodGet, "/api/v1/sessions/current/info", nil)
	if err != nil {
		return true, err
	}
	if status != http.StatusOK {
		return true, nil
	}
	candidates := []map[string]any{m}
	if m != nil {
		if data, ok := m["data"].(map[string]any); ok {
			candidates = append(candidates, data)
		}
	}
	for _, mm := range candidates {
		if anyFlagTrue(mm, "isTwoFactorAuthRequired", "twoFactorAuthRequired", "requires2FA", "isTwoFactorAuthRequired") {
			return true, nil
		}
	}
	// A 200 session response that carries no 2FA flag: if we have no access
	// token yet, the session is not usable — prompt for the code.
	if s.token == "" {
		return true, nil
	}
	return false, nil
}

// authorizeTOTP calls POST /api/v1/users/2fa/totp/authorize with the 6-digit
// code and returns the final access token.
func (s *authSession) authorizeTOTP(code string) (string, error) {
	body, _ := json.Marshal(map[string]string{"code": code})
	status, m, payload, err := doAuthRequest(s, http.MethodPost, "/api/v1/users/2fa/totp/authorize", body)
	if err != nil {
		return "", err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		return "", fmt.Errorf("2FA authorization failed (%d): %s", status, truncateForError(payload))
	}
	candidates := []map[string]any{m}
	if m != nil {
		if data, ok := m["data"].(map[string]any); ok {
			candidates = append(candidates, data)
		}
	}
	for _, mm := range candidates {
		if token := firstNonEmpty(mm, "accessToken", "access_token", "token", "jwt", "sessionToken"); token != "" {
			s.token = token
			return token, nil
		}
	}
	// The server may just confirm the authorization without issuing a new
	// token; keep the one obtained at login.
	if s.token != "" {
		return s.token, nil
	}
	return "", fmt.Errorf("could not extract access token from 2FA response: %s", truncateForError(payload))
}

func truncateForError(s string) string {
	s = strings.TrimSpace(s)
	if len(s) > 300 {
		return s[:300] + "..."
	}
	return s
}

func readLineFrom(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	value, err := in.ReadString('\n')
	if err != nil && value == "" {
		return "", err
	}
	return strings.TrimSpace(value), nil
}

// readPasswordFrom reads the password without echoing it when stdin is a TTY,
// falling back to plain line reading otherwise (e.g. piped input).
func readPasswordFrom(in *bufio.Reader, out io.Writer, prompt string) (string, error) {
	fmt.Fprint(out, prompt)
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		// Non-TTY (piped/redirected input): read a plain line.
		value, err := in.ReadString('\n')
		if err != nil && value == "" {
			return "", err
		}
		return strings.TrimSpace(value), nil
	}
	// TTY: read directly from the fd with echo disabled, so the input is not
	// shown on screen and Enter completes the read. (We must not drain the
	// bufio reader here: it would block on a TTY until EOF.)
	pw, err := term.ReadPassword(int(os.Stdin.Fd()))
	fmt.Fprintln(out)
	if err != nil {
		return "", err
	}
	return string(pw), nil
}

// interactiveLogin runs the browser-style flow: CSRF token generation,
// username/password login, and the TOTP step when the server requires it.
// Prompts are written to out (typically stderr) and reads come from in
// (typically stdin), keeping stdout clean for the resulting token.
func interactiveLogin(baseURL string, in *bufio.Reader, out io.Writer) (string, error) {
	session := &authSession{baseURL: baseURL, client: apiHTTPClient}
	username, err := readLineFrom(in, out, "Login (username): ")
	if err != nil {
		return "", err
	}
	username = strings.TrimSpace(username)
	if username == "" {
		return "", fmt.Errorf("username is empty")
	}
	password, err := readPasswordFrom(in, out, "Password: ")
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", fmt.Errorf("password is empty")
	}
	if err := session.generateCSRFToken(); err != nil {
		return "", fmt.Errorf("csrf token generation: %w", err)
	}
	token, needs2FA, err := session.loginWithCredentials(username, password)
	if err != nil {
		return "", err
	}
	if !needs2FA && token != "" {
		// Some servers (e.g. passwork with enforced 2FA) return an access
		// token right away, but the session stays unusable until the TOTP
		// code is confirmed — the browser completes 2FA on a separate page
		// after logging in. Mirror that: check the session state and finish
		// the TOTP step while we are interactive.
		required, cerr := session.checkSessionTwoFactor()
		if cerr != nil {
			return "", cerr
		}
		if !required {
			return token, nil
		}
	}
	fmt.Fprintln(out, "Two-factor authentication is required.")
	code, err := readLineFrom(in, out, "Enter the 6-digit code from your authenticator app: ")
	if err != nil {
		return "", err
	}
	code = strings.ReplaceAll(code, " ", "")
	if len(code) != 6 {
		return "", fmt.Errorf("code must be 6 digits, got %d", len(code))
	}
	token, err = session.authorizeTOTP(code)
	if err != nil {
		return "", err
	}
	if token == "" {
		return "", fmt.Errorf("login completed but no access token was returned")
	}
	return token, nil
}

// runInteractiveLogin wires interactiveLogin to the real terminal.
func runInteractiveLogin(baseURL string) (string, error) {
	return interactiveLogin(baseURL, bufio.NewReader(os.Stdin), os.Stderr)
}
