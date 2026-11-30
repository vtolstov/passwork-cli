package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"strings"
)

func getFieldValue(data map[string]any, field string) (*string, error) {
	switch field {
	case "name":
		return stringField(data["name"])
	case "url":
		return stringField(data["url"])
	case "login":
		return stringField(data["login"])
	case "password":
		return stringField(data["passwordEncrypted"])
	default:
		customsVal, ok := data["customs"]
		if !ok || customsVal == nil {
			return nil, fmt.Errorf("field %q not found: no customs", field)
		}
		customsSlice, ok := customsVal.([]any)
		if !ok || len(customsSlice) == 0 {
			return nil, fmt.Errorf("field %q not found: customs empty", field)
		}
		for i := range customsSlice {
			item, ok := customsSlice[i].(map[string]any)
			if !ok {
				continue
			}
			name, _ := item["name"].(string)
			if name != field {
				continue
			}
			return stringField(item["value"])
		}
		return nil, fmt.Errorf("field %q not found in customs", field)
	}
}

func stringField(v any) (*string, error) {
	if v == nil {
		return nil, fmt.Errorf("field value is empty")
	}
	s, ok := v.(string)
	if !ok {
		return nil, fmt.Errorf("field value is not a string")
	}
	out := s
	return &out, nil
}

func runGet(args []string, pwk_url, pwk_access, mph string, userPrivateKeyPEM []byte) (string, error) {
	var pwk_endpoint string
	getCmd := flag.NewFlagSet("get", flag.ExitOnError)
	passwordID := getCmd.String("password-id", "", "Password record ID")
	shortcutID := getCmd.String("shortcut-id", "", "Shortcut ID")
	itemName := getCmd.String("name", "", "Item name to resolve (optionally inside a store)")
	store := getCmd.String("store", "", "Store (vault) name or ID to restrict --name resolution to")
	storeID := getCmd.String("store-id", "", "Deprecated: use --store (vault name or ID)")
	field := getCmd.String("field", "", "Output only this field: name, password, url, login, or custom field name")
	outputJSON := getCmd.Bool("json", false, "Output the full item JSON instead of the field list")
	getCmd.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: passwork-cli get --password-id <ID>\n")
		fmt.Fprintf(os.Stderr, "       passwork-cli get --password-id <ID> [--field <name>]\n")
		fmt.Fprintf(os.Stderr, "       passwork-cli get --name <item-name> [--store <name-or-id>] [--field <name>]\n")
		fmt.Fprintf(os.Stderr, "       passwork-cli get --shortcut-id <ID>\n")
		fmt.Fprintf(os.Stderr, "       passwork-cli get --shortcut-id <ID> [--field <name>]\n\n")
		fmt.Fprintf(os.Stderr, "Fetch an item or shortcut by ID, or by item name (inside a store).\n")
		fmt.Fprintf(os.Stderr, "Output full JSON or a single field.\n\n")
		getCmd.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  passwork-cli get --password-id <item-id>\n")
		fmt.Fprintf(os.Stderr, "  passwork-cli get --password-id <item-id> --field password\n")
		fmt.Fprintf(os.Stderr, "  passwork-cli get --name <item-name> --store <store-name> --field password\n")
		fmt.Fprintf(os.Stderr, "  passwork-cli get --shortcut-id <shortcut-id> --field login\n")
	}
	for _, a := range args {
		if a == "-h" || a == "--help" {
			getCmd.Usage()
			os.Exit(0)
		}
	}
	getCmd.Parse(args)
	if *passwordID != "" && *itemName != "" {
		return "", fmt.Errorf("get: use either --password-id or --name, not both")
	}
	if *shortcutID != "" && (*itemName != "" || *passwordID != "") {
		return "", fmt.Errorf("get: use either --shortcut-id or --password-id/--name, not both")
	}
	if *store != "" && *storeID != "" {
		return "", fmt.Errorf("get: use either --store or --store-id, not both")
	}
	switch {
	case *passwordID != "":
		pwk_endpoint = "/api/v1/items/" + *passwordID
	case *shortcutID != "":
		pwk_endpoint = "/api/v1/shortcuts/" + *shortcutID
	case *itemName != "":
		storeRef := *store
		if storeRef == "" {
			storeRef = *storeID
		}
		storeIDValue := ""
		if storeRef != "" {
			id, err := resolveVaultIDByName(pwk_url, pwk_access, storeRef)
			if err != nil {
				return "", err
			}
			storeIDValue = id
		}
		resolved, err := resolveItemIDByName(pwk_url, pwk_access, mph, *itemName, storeIDValue)
		if err != nil {
			return "", err
		}
		pwk_endpoint = "/api/v1/items/" + resolved
	default:
		return "", fmt.Errorf("password-id, shortcut-id, or name is required")
	}
	code, pwk_response, err := doAPIRequest("GET", pwk_url, pwk_endpoint, pwk_access, mph, nil)
	if err != nil {
		return "", err
	}
	if code < 200 || code >= 300 {
		return "", fmt.Errorf("HTTP %d: %s", code, apiErrorMessage(pwk_response))
	}
	var pwk_data_map map[string]any
	err = json.Unmarshal([]byte(pwk_response), &pwk_data_map)
	if err != nil {
		return "", err
	}

	isCSE := isCSERecord(pwk_data_map)
	if isCSE {
		if len(userPrivateKeyPEM) == 0 {
			return "", fmt.Errorf("client-side encrypted item/shortcut: PASSWORK_MASTER_KEY is required")
		}
		if err := decodeItemFieldsCSE(pwk_data_map, userPrivateKeyPEM); err != nil {
			return "", err
		}
	} else {
		decodeItemFieldsBase64(pwk_data_map)
	}

	if *field != "" {
		v, err := getFieldValue(pwk_data_map, *field)
		if err != nil {
			return "", err
		}
		if v != nil {
			return *v, nil
		}
		return "", nil
	}

	if *outputJSON {
		pwk_data_str, err := json.MarshalIndent(pwk_data_map, "", "  ")
		if err != nil {
			return "", err
		}
		return string(pwk_data_str), nil
	}

	return formatItemFields(pwk_data_map), nil
}

// formatItemFields renders an item without a specific --field as
// "name: value" lines, one per populated field: name, login, url,
// password, description, tags, then the custom fields.
func formatItemFields(item map[string]any) string {
	var b strings.Builder
	add := func(name, value string) {
		if value == "" {
			return
		}
		fmt.Fprintf(&b, "%s: %s\n", name, value)
	}
	for _, f := range []struct{ label, key string }{
		{"name", "name"},
		{"login", "login"},
		{"url", "url"},
		{"password", "passwordEncrypted"},
		{"description", "description"},
	} {
		if s, ok := getString(item, f.key); ok {
			add(f.label, s)
		}
	}
	if tags, ok := item["tags"].([]any); ok {
		parts := make([]string, 0, len(tags))
		for _, t := range tags {
			if s, ok := t.(string); ok {
				parts = append(parts, s)
			}
		}
		add("tags", strings.Join(parts, ", "))
	}
	if customs, ok := item["customs"].([]any); ok {
		for _, c := range customs {
			entry, ok := c.(map[string]any)
			if !ok {
				continue
			}
			n, _ := getString(entry, "name")
			v, _ := getString(entry, "value")
			if n == "" {
				continue
			}
			add(n, v)
		}
	}
	return strings.TrimRight(b.String(), "\n")
}
