package main

import (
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
		if r.URL.Path != "/api/v1/items/search" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v1"},{"id":"b2","name":"beta","vaultId":"v2"}]}`))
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
		if r.URL.Path != "/api/v1/items/search" {
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`[{"id":"a1","name":"alpha","vaultId":"v1"}]`))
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
		_, _ = w.Write([]byte(`{"items":[]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList(nil, srv.URL, "token", "") })
	if !strings.Contains(out, "No items found") {
		t.Fatalf("expected empty message, got: %s", out)
	}
}

func TestRunListVaultFilter(t *testing.T) {
	var gotVault, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		gotVault = q.Get("vaultIds[]")
		gotQuery = q.Get("query")
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v42"}]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--vault", "v42"}, srv.URL, "token", "") })
	if gotVault != "v42" {
		t.Fatalf("expected vaultIds[]=v42, got %q", gotVault)
	}
	if gotQuery != "" {
		t.Fatalf("expected empty query, got %q", gotQuery)
	}
	if !strings.Contains(out, "alpha") {
		t.Fatalf("expected item in output, got: %s", out)
	}
}

func TestRunListQueryFilter(t *testing.T) {
	var gotVault, gotQuery string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		gotVault = q.Get("vaultIds[]")
		gotQuery = q.Get("query")
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"prod-db","vaultId":"v1"}]}`))
	}))
	defer srv.Close()
	swapHTTPClient(t, srv.Client())

	out := captureStdout(t, func() error { return runList([]string{"--query", "prod"}, srv.URL, "token", "") })
	if gotQuery != "prod" {
		t.Fatalf("expected query=prod, got %q", gotQuery)
	}
	if gotVault != "" {
		t.Fatalf("expected no vault filter, got %q", gotVault)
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
		_, _ = w.Write([]byte(`{"items":[{"id":"a1","name":"alpha","vaultId":"v1"}]}`))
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
