package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRunGetCSERequiresMasterKey(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items/item-1" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		_, _ = w.Write([]byte(`{"vaultMasterKeyEncrypted":"encrypted-vault-key"}`))
	}))
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	_, err := runGet([]string{"--password-id", "item-1"}, srv.URL, "token", "", nil)
	if err == nil {
		t.Fatalf("expected CSE master key error")
	}
	if !strings.Contains(err.Error(), "PASSWORK_MASTER_KEY") {
		t.Fatalf("expected PASSWORK_MASTER_KEY error, got: %v", err)
	}
}

// storeServingServer serves the three endpoints used by name resolution:
// the vault list, the per-vault item list, and a single item fetch.
func storeServingServer(t *testing.T, itemsVault *string, fetchedPath *string) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store"}]}`))
		case "/api/v1/items":
			if itemsVault != nil {
				*itemsVault = r.URL.Query().Get("vaultId")
			}
			_, _ = w.Write([]byte(`{"items":[{"id":"item-1","name":"Prod DB","vaultId":"v1"}]}`))
		case "/api/v1/items/item-1":
			if fetchedPath != nil {
				*fetchedPath = r.URL.Path
			}
			_, _ = w.Write([]byte(`{"name":"Prod DB","login":"admin","url":"https://db","passwordEncrypted":"cGFzcw=="}`))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
}

func TestRunGetByNameResolvesID(t *testing.T) {
	// Name resolution lists the vault's items and matches locally, so the
	// request goes to /api/v1/items?vaultId=... (not the tokenizing search).
	var itemsVault, fetchedPath string
	srv := storeServingServer(t, &itemsVault, &fetchedPath)
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	out, err := runGet([]string{"--name", "prod db", "--store-id", "v1", "--field", "password"}, srv.URL, "token", "", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "pass" {
		t.Fatalf("expected decoded password, got %q", out)
	}
	if itemsVault != "v1" {
		t.Fatalf("expected items listed with vaultId=v1, got %q", itemsVault)
	}
	if fetchedPath != "/api/v1/items/item-1" {
		t.Fatalf("expected fetch of /api/v1/items/item-1, got %q", fetchedPath)
	}
}

func TestRunGetStoreByName(t *testing.T) {
	var itemsVault, fetchedPath string
	srv := storeServingServer(t, &itemsVault, &fetchedPath)
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	out, err := runGet([]string{"--name", "prod db", "--store", "store", "--field", "password"}, srv.URL, "token", "", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "pass" {
		t.Fatalf("expected decoded password, got %q", out)
	}
	if itemsVault != "v1" {
		t.Fatalf("expected items listed with vaultId=v1, got %q", itemsVault)
	}
}

func TestRunGetStoreUnknown(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/vaults" {
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	_, err := runGet([]string{"--name", "x", "--store", "nope"}, srv.URL, "token", "", nil)
	if err == nil {
		t.Fatalf("expected error")
	}
	if !strings.Contains(err.Error(), `store "nope" not found`) || !strings.Contains(err.Error(), "Store") {
		t.Fatalf("expected not-found error listing available stores, got: %v", err)
	}
}

func TestRunGetStoreIDConflict(t *testing.T) {
	_, err := runGet([]string{"--name", "x", "--store", "a", "--store-id", "b"}, "http://unused", "token", "", nil)
	if err == nil {
		t.Fatalf("expected conflict error")
	}
	if !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected 'not both' error, got: %v", err)
	}
}

func TestRunGetAllFieldsOutput(t *testing.T) {
	var itemsVault, fetchedPath string
	srv := storeServingServer(t, &itemsVault, &fetchedPath)
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	out, err := runGet([]string{"--name", "prod db", "--store", "v1"}, srv.URL, "token", "", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	want := "name: Prod DB\nlogin: admin\nurl: https://db\npassword: pass"
	if out != want {
		t.Fatalf("expected all-fields output %q, got %q", want, out)
	}
}

func TestRunGetFieldName(t *testing.T) {
	var itemsVault, fetchedPath string
	srv := storeServingServer(t, &itemsVault, &fetchedPath)
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	out, err := runGet([]string{"--name", "prod db", "--store", "v1", "--field", "name"}, srv.URL, "token", "", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if out != "Prod DB" {
		t.Fatalf("expected item name, got %q", out)
	}
}

func TestRunGetJSONFlag(t *testing.T) {
	var itemsVault, fetchedPath string
	srv := storeServingServer(t, &itemsVault, &fetchedPath)
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	out, err := runGet([]string{"--name", "prod db", "--store", "v1", "--json"}, srv.URL, "token", "", nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.Contains(out, `"name": "Prod DB"`) || !strings.Contains(out, `"login": "admin"`) {
		t.Fatalf("expected JSON output, got: %s", out)
	}
}

func TestRunGetByNameNoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store"}]}`))
		case "/api/v1/items":
			_, _ = w.Write([]byte(`{"items":[]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	_, err := runGet([]string{"--name", "nope"}, srv.URL, "token", "", nil)
	if err == nil {
		t.Fatalf("expected no-match error")
	}
	if !strings.Contains(err.Error(), "no item named") {
		t.Fatalf("expected no-item error, got: %v", err)
	}
}

func TestRunGetByNameAmbiguous(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/vaults":
			_, _ = w.Write([]byte(`{"items":[{"id":"v1","name":"Store"}]}`))
		case "/api/v1/items":
			_, _ = w.Write([]byte(`{"items":[{"id":"item-1","name":"dup"},{"id":"item-2","name":"dup"}]}`))
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	oldClient := apiHTTPClient
	apiHTTPClient = srv.Client()
	t.Cleanup(func() { apiHTTPClient = oldClient })

	_, err := runGet([]string{"--name", "dup"}, srv.URL, "token", "", nil)
	if err == nil {
		t.Fatalf("expected ambiguous error")
	}
	if !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous error, got: %v", err)
	}
}

func TestRunGetByNameConflictsWithID(t *testing.T) {
	_, err := runGet([]string{"--name", "x", "--password-id", "y"}, "http://unused", "token", "", nil)
	if err == nil {
		t.Fatalf("expected conflict error")
	}
	if !strings.Contains(err.Error(), "not both") {
		t.Fatalf("expected 'not both' error, got: %v", err)
	}
}
