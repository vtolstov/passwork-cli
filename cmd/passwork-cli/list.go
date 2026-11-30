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
	vaultID := listCmd.String("vault", "", "Show only items in this store (vault); name or ID")
	showVaults := listCmd.Bool("vaults", false, "List the stores (vaults) instead of items")
	query := listCmd.String("query", "", "Filter items by name")
	outputJSON := listCmd.Bool("json", false, "Output raw JSON instead of a table")
	listCmd.Usage = func() {
		fmt.Fprintln(os.Stderr, "Usage: passwork-cli list [--vault <name-or-id>] [--query <text>] [--vaults] [--json]")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "List the stores (vaults) and the items they contain.")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "  list              List items across all stores")
		fmt.Fprintln(os.Stderr, "  list --vault ID   List items in a single store (vault)")
		fmt.Fprintln(os.Stderr, "  list --query TEXT Filter items by name (search)")
		fmt.Fprintln(os.Stderr, "  list --vaults     List the stores (vaults) themselves")
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Items stay encrypted here (no master key needed); use `get` to decrypt a value.")
		fmt.Fprintln(os.Stderr)
		listCmd.PrintDefaults()
		fmt.Fprintln(os.Stderr)
		fmt.Fprintln(os.Stderr, "Examples:")
		fmt.Fprintln(os.Stderr, "  passwork-cli list")
		fmt.Fprintln(os.Stderr, "  passwork-cli list --vault ED-prod")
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
	resolvedVault := *vaultID
	if resolvedVault != "" {
		var err error
		resolvedVault, err = resolveVaultIDByName(pwkURL, pwkAccess, resolvedVault)
		if err != nil {
			return err
		}
	}
	items, err := searchItems(pwkURL, pwkAccess, mph, resolvedVault, *query)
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
	vaults, err := listVaults(pwkURL, pwkAccess)
	if err != nil {
		return err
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

// searchItems lists items. Behavior depends on the arguments:
//   - query != "": GET /api/v1/items/search?query=... (the search endpoint
//     returns nothing at all without a query on some servers);
//   - vaultID != "": GET /api/v1/items?vaultId=... (one store);
//   - neither: every visible store is listed and their items are merged
//     (a bare search cannot enumerate items on servers where it requires
//     a query or a vault).
func searchItems(pwkURL, pwkAccess, mph, vaultID, query string) ([]map[string]any, error) {
	if query != "" {
		endpoint := "/api/v1/items/search?query=" + url.QueryEscape(query)
		if vaultID != "" {
			endpoint += "&vaultIds[]=" + url.QueryEscape(vaultID)
		}
		return fetchItems(pwkURL, pwkAccess, mph, endpoint)
	}
	if vaultID != "" {
		endpoint := "/api/v1/items?vaultId=" + url.QueryEscape(vaultID)
		return fetchItems(pwkURL, pwkAccess, mph, endpoint)
	}
	// Enumerate all stores, then merge their items.
	vaults, err := listVaults(pwkURL, pwkAccess)
	if err != nil {
		return nil, err
	}
	var all []map[string]any
	failed := 0
	for _, v := range vaults {
		items, err := fetchItems(pwkURL, pwkAccess, mph, "/api/v1/items?vaultId="+url.QueryEscape(vaultIDOf(v)))
		if err != nil {
			failed++
			if failed == 1 {
				fmt.Fprintf(os.Stderr, "warning: could not list items in store %s: %v\n", vaultName(v), err)
			}
			continue
		}
		all = append(all, items...)
	}
	if len(all) == 0 && failed == len(vaults) && len(vaults) > 0 {
		return nil, fmt.Errorf("list: no items found (all %d store requests failed)", failed)
	}
	sort.SliceStable(all, func(i, j int) bool {
		return itemName(all[i]) < itemName(all[j])
	})
	return all, nil
}

func fetchItems(pwkURL, pwkAccess, mph, endpoint string) ([]map[string]any, error) {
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
	items, ok := extractObjectList(payload)
	if !ok {
		return nil, fmt.Errorf("could not parse items response")
	}
	return items, nil
}

// listVaults fetches and unwraps the /api/v1/vaults payload.
func listVaults(pwkURL, pwkAccess string) ([]map[string]any, error) {
	code, body, err := doAPIRequest("GET", pwkURL, "/api/v1/vaults", pwkAccess, "", nil)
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
	vaults, ok := extractObjectList(payload)
	if !ok {
		return nil, fmt.Errorf("could not parse vaults response")
	}
	return vaults, nil
}

// extractObjectList digs a list of JSON objects out of an API payload,
// tolerating the common wrapper shapes: a bare array, an object with the
// array under a well-known key ("items", "results", "data", ...), the same
// one level deeper (e.g. {"data": {"items": [...]}}), or any object that
// carries a list of objects somewhere near the top.
func extractObjectList(payload any) ([]map[string]any, bool) {
	return extractObjectListDepth(payload, 0)
}

func extractObjectListDepth(payload any, depth int) ([]map[string]any, bool) {
	switch v := payload.(type) {
	case []any:
		return asStringMaps(v), true
	case map[string]any:
		// Well-known wrapper keys first, in priority order.
		for _, key := range []string{"items", "results", "data", "vaults", "passwords", "records"} {
			if arr, ok := v[key].([]any); ok {
				return asStringMaps(arr), true
			}
		}
		// Otherwise take the largest array of objects at this level.
		var best []map[string]any
		for _, val := range v {
			if arr, ok := val.([]any); ok {
				if maps := asStringMaps(arr); len(maps) > len(best) {
					best = maps
				}
			}
		}
		if best != nil {
			return best, true
		}
		// Finally recurse into nested objects (bounded, deterministic).
		if depth < 3 {
			keys := make([]string, 0, len(v))
			for key := range v {
				keys = append(keys, key)
			}
			sort.Strings(keys)
			for _, key := range keys {
				if obj, ok := v[key].(map[string]any); ok {
					if out, ok := extractObjectListDepth(obj, depth+1); ok {
						return out, true
					}
				}
			}
		}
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

// resolveVaultIDByName resolves the --store value: it passes through a value
// that exactly matches a known vault ID and resolves a store name
// case-insensitively (the same name the user sees in `list --vaults`). If
// nothing matches, the error lists the available store names; if several
// names match (case-insensitive duplicates), it lists the matching names.
func resolveVaultIDByName(pwkURL, pwkAccess, nameOrID string) (string, error) {
	vaults, err := listVaults(pwkURL, pwkAccess)
	if err != nil {
		return "", fmt.Errorf("resolving store: %w", err)
	}
	matches := []string{}
	for _, v := range vaults {
		if v["id"] == nameOrID {
			return nameOrID, nil
		}
		if strings.EqualFold(vaultName(v), nameOrID) {
			matches = append(matches, v["id"].(string))
		}
	}
	switch len(matches) {
	case 1:
		return matches[0], nil
	case 0:
		available := []string{}
		for _, v := range vaults {
			available = append(available, vaultName(v))
		}
		sort.Strings(available)
		return "", fmt.Errorf("store %q not found; available stores: %s", nameOrID, strings.Join(available, ", "))
	default:
		names := make([]string, 0, len(matches))
		for _, id := range matches {
			for _, v := range vaults {
				if v["id"] == id {
					names = append(names, vaultName(v))
					break
				}
			}
		}
		return "", fmt.Errorf("store name %q is ambiguous: %s", nameOrID, strings.Join(names, ", "))
	}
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
	// List items and match the name locally instead of using the search
	// endpoint: the server's search tokenizes the query (a full name with
	// spaces or parentheses like "AKHQ (Kafka)" returns nothing), whereas
	// listing the vault and filtering by exact name is deterministic.
	// Empty query => list the given vault, or every visible vault when
	// no store is specified.
	items, err := searchItems(pwkURL, pwkAccess, mph, vaultID, "")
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
		return "", fmt.Errorf("item name %q is ambiguous (matches IDs: %s); narrow with --store or use --password-id", name, strings.Join(ids, ", "))
	}
	return itemID(matched[0]), nil
}
