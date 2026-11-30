package main

import (
	"fmt"
	"net/url"
	"os/exec"
	"runtime"
	"strings"
)

const keychainService = "passwork-cli"

// keychainAvailable reports whether the platform supports token storage.
// Only macOS is supported for now (via the `security` CLI).
func keychainAvailable() bool {
	return runtime.GOOS == "darwin"
}

// keychainAccount derives the keychain account identifier from the Passwork
// base URL (host[:port]) so tokens for different servers do not collide.
func keychainAccount(baseURL string) string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil || u.Host == "" {
		return strings.TrimRight(strings.TrimSpace(baseURL), "/")
	}
	return u.Host
}

// keychainGetToken returns the stored access token, if any. A missing item
// or any lookup failure yields ok=false (the CLI falls back to login).
func keychainGetToken(baseURL string) (token string, ok bool) {
	if !keychainAvailable() {
		return "", false
	}
	out, err := exec.Command("security", "find-generic-password", "-s", keychainService, "-a", keychainAccount(baseURL), "-w").Output()
	if err != nil {
		return "", false
	}
	token = strings.TrimSpace(string(out))
	return token, token != ""
}

// keychainSaveToken stores a fresh access token, replacing any stale entry.
// Returns nil (without storing) on platforms without keychain support.
func keychainSaveToken(baseURL, token string) error {
	if !keychainAvailable() {
		return nil
	}
	account := keychainAccount(baseURL)
	// Remove the previous entry (ignore "item not found").
	exec.Command("security", "delete-generic-password", "-s", keychainService, "-a", account).Run()
	out, err := exec.Command("security", "add-generic-password", "-s", keychainService, "-a", account, "-l", "Passwork access token", "-w", token).CombinedOutput()
	if err != nil {
		return fmt.Errorf("keychain: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tokenIsValid makes a cheap authenticated call to verify that an access
// token (typically one restored from the keychain) still works before the
// CLI relies on it.
func tokenIsValid(baseURL, token string) bool {
	if token == "" {
		return false
	}
	code, _, err := doAPIRequest("GET", baseURL, "/api/v1/users/info", token, "", nil)
	if err != nil {
		return false
	}
	return code >= 200 && code < 300
}
