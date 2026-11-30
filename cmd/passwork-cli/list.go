package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
)

func runList(args []string, pwkURL, pwkAccess, mph string) error {
	listCmd := flag.NewFlagSet("list", flag.ExitOnError)
	vaultID := listCmd.String("vault", "", "Show only items in this store (vault) ID")
	showVaults := listCmd.Bool("vaults", false, "List the stores (vaults) instead of items")
	query := listCmd.String("query", "", "Filter items by name")
	outputJSON := listCmd.Bool("json", false, "Output raw JSON instead of a table")
	listCmd.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: passwork-cli list [--vault <id>] [--query <text>] [--vaults] [--json]")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "List the stores (vaults) and the items they contain.")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "  list              List items across all stores")
		fmt.Fprintln(os.Stderr, "  list --vault ID   List items in a single store (vault)")
		fmt.Fprintln(os.Stderr, "  list --vaults     List the stores (vaults) themselves")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Items are resolved with the Passwork items/search endpoint, so encrypted values stay encrypted here; use `get` to decrypt.")
		fmt.Fprintln(os.Stderr)
		listCmd.PrintDefaults()
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Examples:")
		fmt.Fprintln(os.Stderr, "  passwork-cli list")
		fmt.Fprintln(os.Stderr, "  passwork-cli list --vault <vault-id>")
		fmt.Fprintln(os.Stderr, "  passwork-cli list --query prod")
		fmt.Fprintln(os.Stderr, "  passwork-cli list --vaults")
	}
	for _, a := range args {
		if a == "-h" || a == "--help" {
			listCmd.Usage()
			os.Exit(0)
		}
	}
	listCmd.Parse(args)

	if *showVaults {
		if *vaultID != "" {
			return fmt.Errorf("list: --vault and --vaults are mutually exclusive")
		}
		return runListVaults(pwkURL, pwkAccess)
	}
	if *vaultID != "" && *query != "" {
		return fmt.Errorf("list: use either --query or --vault, not both")
	}
	items, err := searchItems(pwkURL, pwkAccess, mph, *vaultID, *query)
	if err != nil {
		return err
	}
	if *outputJSON {
		raw, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			return err
		}
		fmt.Println(string(raw))
		return nil
	}
	printItemsTable(items)
	return nil
}

func runListVaults(pwkURL, pwkAccess string) error {
	code, body, err := doAPIRequest("GET", pwkURL, "/api/v1/vaults", pwkAccess, "", nil)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("HTTP %d: %s", code, apiErrorMessage(body))
	}
	var payload any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return err
	}
	vaults, ok := vaultListFromPayload(payload)
	if !ok {
		return fmt.Errorf("list: could not parse vaults response")
	}
	sort.SliceStable(vaults, func(i, j int) bool {
		return vaultName(vaults[i]) < vaultName(vaults[j])
	})
	w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tNAME\tITEMS")
	for _, v := range vaults {
		count := vaultItemCount(v)
		countStr := "n/a"
		if count >= 0 {
			countStr = fmt.Sprintf("%d", count)
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", vaultIDOf(v), vaultName(v), countStr)
	}
	return w.Flush()
}

func searchItems(pwkURL, pwkAccess, mph, vaultID, query string) ([]map[string]any, error) {
	q := ""
	if vaultID != "" {
		q = "vaultIds[]=" + url.QueryEscape(vaultID)
	}
	if query != "" {
		if q != "" {
			q += "&"
		}
		q += "query=" + url.QueryEscape(query)
	}
	endpoint := "/api/v1/items/search"
	if q != "" {
		endpoint += "?" + q
	}
	code, body, err := doAPIRequest("GET", pwkURL, endpoint, pwkAccess, mph, nil)
	if err != nil {
		return nil, err
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("HTTP %d: %s", code, apiErrorMessage(body))
	}
	var payload any
	if err := json.Unmarshal([]byte(body), &payload); err != nil {
		return nil, err
	}
	items, ok := itemSearchResult(payload)
	if !ok {
		return nil, fmt.Errorf("list: could not parse items/search response")
	}
	sort.SliceStable(items, func(i, j int) bool {
		return itemName(items[i]) < itemName(items[j])
	})
	return items, nil
}

func itemSearchResult(payload any) ([]map[string]any, bool) {
	switch v := payload.(type) {
	case map[string]any:
		for _, key := range []string{"items", "results", "data"} {
			if arr, ok := v[key].([]any); ok {
				return asStringMaps(arr), true
			}
		}
	case []any:
		return asStringMaps(v), true
	}
	return nil, false
}

func vaultListFromPayload(payload any) ([]map[string]any, bool) {
	switch v := payload.(type) {
	case map[string]any:
		for _, key := range []string{"vaults", "items", "data"} {
			if arr, ok := v[key].([]any); ok {
				return asStringMaps(arr), true
			}
		}
	case []any:
		return asStringMaps(v), true
	}
	return nil, false
}

func asStringMaps(arr []any) []map[string]any {
	out := make([]map[string]any, 0, len(arr))
	for _, e := range arr {
		if m, ok := e.(map[string]any); ok {
			out = append(out, m)
		}
	}
	return out
}

func itemID(m map[string]any) string {
	s, _ := getString(m, "id")
	return s
}

func itemName(m map[string]any) string {
	s, _ := getString(m, "name")
	return s
}

func itemVaultID(m map[string]any) string {
	s, _ := getString(m, "vaultId")
	return s
}

func printItemsTable(items []map[string]any) {
	if len(items) == 0 {
		fmt.Println("No items found.")
		return
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 8, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tSTORE\tNAME")
	for _, it := range items {
		fmt.Fprintf(w, "%s\t%s\t%s\n", itemID(it), itemVaultID(it), itemName(it))
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}

func vaultIDOf(m map[string]any) string {
	s, _ := getString(m, "id")
	return s
}

func vaultName(m map[string]any) string {
	s, _ := getString(m, "name")
	return s
}

func vaultItemCount(m map[string]any) int {
	for _, key := range []string{"passwordCount", "itemsCount", "count", "itemCount"} {
		v, ok := m[key]
		if !ok {
			continue
		}
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		case json.Number:
			if i, err := n.Int64(); err == nil {
				return int(i)
			}
		case string:
			if strings.TrimSpace(n) != "" {
				var i int
				if _, err := fmt.Sscanf(strings.TrimSpace(n), "%d", &i); err == nil {
					return i
				}
			}
		}
	}
	return -1
}

// resolveItemIDByName finds an item by its (case-insensitive) name and
// returns its ID. An empty vaultID searches all stores the caller can see;
// a non-empty one restricts the search to that store. If several items share
// the same name, an error lists their IDs so the caller can disambiguate
// with a more specific store or by ID.
func resolveItemIDByName(pwkURL, pwkAccess, mph, name, vaultID string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("item name is required")
	}
	items, err := searchItems(pwkURL, pwkAccess, mph, vaultID, name)
	if err != nil {
		return "", err
	}
	want := strings.ToLower(strings.TrimSpace(name))
	var matched []map[string]any
	for _, it := range items {
		if strings.ToLower(strings.TrimSpace(itemName(it))) == want {
			matched = append(matched, it)
		}
	}
	if len(matched) == 0 {
		scope := "all stores"
		if vaultID != "" {
			scope = "store " + vaultID
		}
		return "", fmt.Errorf("no item named %q found in %s (see `passwork-cli list`)", name, scope)
	}
	if len(matched) > 1 {
		ids := make([]string, 0, len(matched))
		for _, it := range matched {
			ids = append(ids, itemID(it))
		}
		return "", fmt.Errorf("item name %q is ambiguous (matches IDs: %s); narrow with --store-id or use --password-id", name, strings.Join(ids, ", "))
	}
	return itemID(matched[0]), nil
}
