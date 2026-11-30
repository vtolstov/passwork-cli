package main

import "testing"

func TestKeychainAccount(t *testing.T) {
	cases := map[string]string{
		"https://pswk.mtsbank.ru":               "pswk.mtsbank.ru",
		"https://pswk.mtsbank.ru/":              "pswk.mtsbank.ru",
		"https://passwork.example.com:8443/api": "passwork.example.com:8443",
		"http://localhost":                      "localhost",
		"not-a-url":                             "not-a-url",
	}
	for in, want := range cases {
		if got := keychainAccount(in); got != want {
			t.Fatalf("keychainAccount(%q)=%q, want %q", in, got, want)
		}
	}
}
