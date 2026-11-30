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

func TestRunGetByNameResolvesID(t *testing.T) {
	var searchQuery, searchVault, fetchedPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/items/search":
			q := r.URL.Query()
			searchQuery = q.Get("query")
			searchVault = q.Get("vaultIds[]")
			_, _ = w.Write([]byte(`{"items":[{"id":"item-1","name":"Prod DB","vaultId":"v1"}]}`))
		case "/api/v1/items/item-1":
			fetchedPath = r.URL.Path
			_, _ = w.Write([]byte(`{"name":"Prod DB","login":"admin","url":"https://db","passwordEncrypted":"cGFzcw=="}`))
		default:
			t.Errorf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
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
	if searchQuery != "prod db" {
		t.Fatalf("expected query=prod db, got %q", searchQuery)
	}
	if searchVault != "v1" {
		t.Fatalf("expected vaultIds[]=v1, got %q", searchVault)
	}
	if fetchedPath != "/api/v1/items/item-1" {
		t.Fatalf("expected fetch of /api/v1/items/item-1, got %q", fetchedPath)
	}
}

func TestRunGetByNameNoMatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/items/search" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"items":[]}`))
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
		_, _ = w.Write([]byte(`{"items":[{"id":"item-1","name":"dup"},{"id":"item-2","name":"dup"}]}`))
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
