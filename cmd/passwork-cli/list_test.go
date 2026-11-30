package main

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

// captureStdout replaces os.Stdout with a pipe for the duration of fn and
// returns whatever the function wrote.
func captureStdout(t *testing.T, fn func() error) string {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stdout = w
	err = fn()
	w.Close()
	os.Stdout = old
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	out, _ := io.ReadAll(r)
	return string(out)
}

func swapHTTPClient(t *testing.T, client *http.Client) {
	t.Helper()
	old := apiHTTPClient
	apiHTTPClient = client
	t.Cleanup(func() { apiHTTPClient = old })
}

func TestRunListItemsWrapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store1","isGranted":true,"isVisible":true},{"id":"v2","name":"Store2","isGranted":true,"isVisible":true}],"totalCount":2}`))
		case "/api/v1/items":
			v := r.URL.Query().Get("vaultId")
			if v == "v1" {
				_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v1"}]}`))
			} else if v == "v2" {
				_, _ = w.Write([]byte(`{"items":[{"id":"b2","name":"beta","vaultId":"v2"}]}`))
			} else {
				t.Errorf("unexpected vaultId: %q", v)
				http.NotFound(w, r)
			}
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList(nil, srv.URL, "token", "") })
	for _, want := range []string{"ID", "STORE", "NAME", "a1", "b2", "alpha", "beta", "v1", "v2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got: %s", want, out)
		}
	}
}

func TestRunListItemsBareArray(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`[{"id":"v1","name":"Store1"}]`))
		case "/api/v1/items":
			_, _ = w.Write([]byte(`[{"id":"a1","name":"alpha","vaultId":"v1"}]`))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList(nil, srv.URL, "token", "") })
	if !strings.Contains(out, "alpha") {
		t.Fatalf("expected bare-array item in output, got: %s", out)
	}
}

func TestRunListItemsEmpty(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store1"}],"totalCount":1}`))
		case "/api/v1/items":
			_, _ = w.Write([]byte(`{"items":[]}`))
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList(nil, srv.URL, "token", "") })
	if !strings.Contains(out, "No items found") {
		t.Fatalf("expected empty message, got: %s", out)
	}
}

func TestRunListVaultFilter(t *testing.T) {
	var gotVault string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v42","name":"V42"}]}`))
		case "/api/v1/items":
			gotVault = r.URL.Query().Get("vaultId")
			_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v42"}]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vault", "v42"}, srv.URL, "token", "") })
	if gotVault != "v42" {
		t.Fatalf("expected vaultId=v42, got %q", gotVault)
	}
	if !strings.Contains(out, "alpha") {
		t.Fatalf("expected item in output, got: %s", out)
	}
}

func TestRunListVaultByName(t *testing.T) {
	var gotVault string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v42","name":"ED-prod"},{"id":"v9","name":"ED-test"}]}`))
		case "/api/v1/items":
			gotVault = r.URL.Query().Get("vaultId")
			_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v42"}]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vault", "ed-prod"}, srv.URL, "token", "") })
	if gotVault != "v42" {
		t.Fatalf("expected vaultId=v42, got %q", gotVault)
	}
	if !strings.Contains(out, "alpha") {
		t.Fatalf("expected item in output, got: %s", out)
	}
}

func TestRunListVaultUnknownName(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vaults" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"v42","name":"ED-prod"}]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	err := runList([]string{"--vault", "nope"}, srv.URL, "token", "")
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(err.Error(), `store "nope" not found`) || !strings.Contains(err.Error(), "ED-prod") {
		t.Fatalf("expected not-found error with available stores, got: %v", err)
	}
}

func TestRunListQueryFilter(t *testing.T) {
	var gotPath, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		gotQuery = r.URL.Query().Get("query")
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"prod-db","vaultId":"v1"}]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--query", "prod"}, srv.URL, "token", "") })
	if gotPath != "/api/v1/items/search" {
		t.Fatalf("expected search endpoint, got %q", gotPath)
	}
	if gotQuery != "prod" {
		t.Fatalf("expected query=prod, got %q", gotQuery)
	}
	if !strings.Contains(out, "prod-db") {
		t.Fatalf("expected item in output, got: %s", out)
	}
}

func TestRunListVaultAndQueryConflict(t *testing.T) {
	err := runList([]string{"--vault", "v1", "--query", "prod"}, "http://unused", "token", "")
	if err == nil {
		t.Fatalf("expected conflict error")
	}
	if !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected 'not both' error, got: %v", err)
	}
}

func TestRunListJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store1"}],"totalCount":1}`))
		case "/api/v1/items":
			_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v1"}]}`))
		}
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--json"}, srv.URL, "token", "") })
	if !strings.Contains(out, `"id": "a1"`) {
		t.Fatalf("expected JSON output, got: %s", out)
	}
}

func TestRunListVaults(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/vaults" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"id":"v2","name":"Dev","itemsCount":2},{"id":"v1","name":"Prod","passwordCount":5}]`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vaults"}, srv.URL, "token", "") })
	for _, want := range []string{"ID", "NAME", "ITEMS", "v1", "v2", "Prod", "Dev", "5", "2"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got: %s", want, out)
		}
	}
}

func TestRunListVaultsWrapped(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"vaults":[{"id":"v1","name":"Prod","passwordCount":5}]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vaults"}, srv.URL, "token", "") })
	if !strings.Contains(out, "Prod") {
		t.Fatalf("expected vault in output, got: %s", out)
	}
}

func TestRunListVaultsItemsKey(t *testing.T) {
	// Live servers report vaults under "items", not "vaults".
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Prod","hasFolders":false,"isGranted":true,"isVisible":true},{"id":"v2","name":"Dev","hasFolders":false,"isGranted":true,"isVisible":true}],"totalCount":2}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vaults"}, srv.URL, "token", "") })
	for _, want := range []string{"v1", "v2", "Prod", "Dev"} {
		if !strings.Contains(out, want) {
			t.Fatalf("expected %q in output, got: %s", want, out)
		}
	}
}

func TestRunListVaultsBase64Envelope(t *testing.T) {
	// The raw response mode wraps the payload in {"content": base64, ...}.
	inner := `{"items":[{"id":"v1","name":"Prod","isGranted":true,"isVisible":true}],"totalCount":1}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env := `{"content":"` + base64.StdEncoding.EncodeToString([]byte(inner)) + `","format":"base64"}`
		_, _ = w.Write([]byte(env))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vaults"}, srv.URL, "token", "") })
	if !strings.Contains(out, "Prod") {
		t.Fatalf("expected unwrapped vault in output, got: %s", out)
	}
}

func TestRunListItemsBase64Envelope(t *testing.T) {
	vaultsInner := `{"items":[{"id":"v1","name":"Store1","isGranted":true,"isVisible":true}],"totalCount":1}`
	inner := `{"items":[{"id":"a1","name":"alpha","vaultId":"v1"}]}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload string
		switch r.URL.Path {
		case "/api/v1/vaults":
			payload = vaultsInner
		case "/api/v1/items":
			payload = inner
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		env := `{"content":"` + base64.StdEncoding.EncodeToString([]byte(payload)) + `","format":"base64"}`
		_, _ = w.Write([]byte(env))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList(nil, srv.URL, "token", "") })
	if !strings.Contains(out, "alpha") {
		t.Fatalf("expected unwrapped item in output, got: %s", out)
	}
}

func TestRunListVaultAndVaultsConflict(t *testing.T) {
	err := runList([]string{"--vault", "v1", "--vaults"}, "http://unused", "token", "")
	if err == nil {
		t.Fatalf("expected conflict error")
	}
}

func TestRunListSearchError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, `{"errors":[{"code":"unauthorized","message":"bad token"}]}`, http.StatusUnauthorized)
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	err := runList(nil, srv.URL, "token", "")
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 in error, got: %v", err)
	}
}
