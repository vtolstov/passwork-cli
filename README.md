# Passwork CLI

`passwork-cli` is a cross-platform command-line utility for the Passwork API.

This is an independent third-party CLI project and is not officially affiliated with or endorsed by Passwork.

It supports both Passwork encryption modes in one binary:

- default encryption mode
- client-side encryption (CSE)

Core capabilities:

- list stores (vaults) and the items they contain (`list`)
- fetch and decrypt records (`get`)
- run commands with secrets injected into the child environment (`exec`)
- update records (`update`)
- call raw API endpoints (`api`)
- use crypto helpers compatible with the Passwork format (`crypto`)

## Requirements

- Go `1.25+` for local builds; use the latest patch release of your Go version
- Passwork API URL and access token for API commands

Environment variables:

- `PASSWORK_URL` - Passwork API base URL, for example `https://passwork.example.com`
- `PASSWORK_ACCESS_TOKEN` - API access token. If not set, the CLI runs an interactive login (username + password + 2FA code) for API commands: `get`, `list`, `exec`, `update`, `api`
- `PASSWORK_MASTER_KEY` - optional base64 user master key for CSE records

## Install

From source:

```bash
go install github.com/vtolstov/passwork-cli/cmd/passwork-cli@latest
```

For a local checkout:

```bash
go build -o passwork-cli ./cmd/passwork-cli
./passwork-cli --help
```

Tagged releases publish Linux, macOS, and Windows binaries with SHA-256 checksums.

## Global Flags

- `--no-ssl-verify` - disable TLS certificate verification for API calls (`get`, `exec`, `update`, `api`)

Examples:

```bash
passwork-cli --no-ssl-verify api --method GET --endpoint "v1/vaults"
passwork-cli get --password-id "<item-id>" --no-ssl-verify
```

## Commands

| Command | Purpose |
|---|---|
| `get` | Fetch item/shortcut by ID or by item name in a store; print JSON or a single field |
| `list` | List stores (vaults) and the items they contain |
| `exec` | Fetch item/shortcut, inject secrets as `pwk_*` env vars, run a child process |
| `update` | Update item/shortcut fields; supports CSE password update |
| `api` | Raw API request mode (`GET`, `POST`, `PATCH`, `DELETE`, `PUT`) |
| `login` | Interactive login (username, password, 2FA code); stores the token in the keychain |
| `crypto` | Encrypt/decrypt values and keys without API calls |
| `version` | Print CLI version |

## Encryption Modes

Default encryption requires:

- `PASSWORK_URL`
- `PASSWORK_ACCESS_TOKEN`

Client-side encryption (CSE) also requires:

- `PASSWORK_MASTER_KEY`

For CSE, the CLI computes `Passwork-MasterKeyHash`, fetches the encrypted user private key, decrypts it, and uses it for item operations.

## `get`

Fetch an item or shortcut and decode/decrypt fields. Address the item by ID,
or **by name inside a store** (stores are addressed by name too):

```bash
passwork-cli get --password-id "<item-id>" --field password

# By item name in a store (store is matched by name, case-insensitively, or by ID):
passwork-cli get --name "<item-name>" --store "<store-name>"
passwork-cli get --name "<item-name>" --store "<store-name>" --field password

# Default output (no --field) is a "name: value" list of all fields:
  name: AKHQ (Kafka)
  login: serviceplatform
  url: https://akhq.ump-prod.mbrd.ru/
  password: LnqUVgaqLyXQI865

# --field prints only that field's value; --json restores raw JSON.
```

`--name` works without knowing the item ID: the CLI lists the items in the
store (or every store when `--store` is omitted) and matches the name
exactly. Matching locally — rather than relying on the server's search — makes
names with spaces, parentheses, or other special characters resolve reliably.
Notes:

- `--name` is mutually exclusive with `--password-id` and `--shortcut-id`
- `--store` narrows the name lookup to one store by name (case-insensitive) or ID
  (use `list` or `list --vaults` to find store names)
- if several items share the same name the CLI errors and lists their IDs, so you can disambiguate
- if no item matches, the CLI tells you to check `passwork-cli list`

`--field` supports:

- `password`
- `url`
- `login`
- custom field name

## `list`

List the stores (vaults) and the items they contain. A bare `list` merges the
items of every visible store; `--vault` lists one store; `--query` uses the
search endpoint. Values stay **encrypted** here — use `get` to decrypt.

```bash
passwork-cli list                       # all items across all stores (ID / STORE / NAME)
passwork-cli list --vault "<store-name>" # items in a single store (name or ID)
passwork-cli list --query "prod"        # items whose name matches the query
passwork-cli list --vaults              # the stores (vaults) themselves, with item counts
passwork-cli list --json                # raw JSON instead of a table
```

Notes:

- `--vault` and `--query` are mutually exclusive; `--vaults` and `--vault` are too
- `list` does not need `PASSWORK_MASTER_KEY` (it does not decrypt)
- `list --vaults` prints each store's `ID`, `NAME`, and item `ITEMS` count
  (the count shows `n/a` when the server does not expose it)

## `exec`

Fetch an item or shortcut, inject password values as `pwk_*` environment variables, and run a child process.

```bash
passwork-cli exec --password-id "<item-id>" --cmd "./deploy.sh"
passwork-cli exec --password-id "<item-id>" --cmd "env"
passwork-cli exec --password-id "<item-id>" --cmd "echo \$pwk_pwd" --shell
passwork-cli exec --name "<item-name>" --store "<store-name>" --cmd "echo \$pwk_pwd" --shell
```

As with `get`, an item can also be addressed with `--name` (and an optional
`--store`) instead of `--password-id`.

Notes:

- direct mode runs the command without shell expansion
- direct mode can pass exact arguments after `--`, for example `--cmd /bin/echo -- "value with spaces"`
- `--shell` executes through `cmd /C` on Windows or `sh -c` on Unix
- the CLI exits with the child process exit code

## `update`

Update item or shortcut fields:

```bash
passwork-cli update --password-id "<item-id>" --name "New name"
passwork-cli update --password-id "<item-id>" --login "user@example.com" --password "secret"
passwork-cli update --shortcut-id "<shortcut-id>" --tags "tag1,tag2"

# By name inside a store (no ID needed):
passwork-cli update --item-name "<item-name>" --store "<store-name>" --password "new secret"
```

`--item-name` + `--store` is an alternative to `--password-id` (they are mutually
exclusive). For CSE records, updating a password requires `PASSWORK_MASTER_KEY`.

## `api`

Raw API mode with method, endpoint, and optional JSON body.

```bash
passwork-cli api --method GET --endpoint "v1/vaults"
passwork-cli api --method POST --endpoint "v1/vaults" --params '{"name":"cli vault"}'
passwork-cli api --method PATCH --endpoint "/api/v1/items/<item-id>" --params '{"name":"updated"}'
```

Accepted endpoint forms:

- `/api/v1/items/...`
- `api/v1/items/...`
- `v1/items/...`
- `items/...`

The CLI normalizes API endpoints to `/api/v1/...` when needed. `--method` is case-insensitive.

## `crypto`

Crypto helpers in Passwork-compatible format.

```bash
passwork-cli crypto enc --value "secret" --key "master"
passwork-cli crypto dec "<ciphertext>" --key "<master>"
passwork-cli crypto dec-mk "<vaultMasterKeyEncrypted>" -key-file user_private.pem
passwork-cli crypto enc-mk "<vaultMasterKey>" -key-file user_public.pem
passwork-cli crypto gen-rsa -key "$PASSWORK_MASTER_KEY"
```

Also supported:

- `passwork-cli crypto dec "<ciphertext>" "<key>"` (positional fallback)

## Typical Profiles

Default mode:

```bash
export PASSWORK_ACCESS_TOKEN="<access-token>"
export PASSWORK_URL="https://passwork.example.com"
unset PASSWORK_MASTER_KEY
```

CSE mode:

```bash
export PASSWORK_ACCESS_TOKEN="<access-token>"
export PASSWORK_MASTER_KEY="<base64-master-key>"
export PASSWORK_URL="https://passwork.example.com"
```

## Interactive Login

If `PASSWORK_ACCESS_TOKEN` is not set, the API commands (`get`, `list`,
`exec`, `update`, `api`) fall back to an interactive login that mirrors the browser
flow:

1. enter your **username**
2. enter your **password** (read without echo)
3. if 2FA is enabled for your account, enter the **6-digit TOTP code**

Some servers (e.g. Passwork with enforced 2FA) return an access token right
after step 2, but the session stays unusable until the TOTP code is confirmed
(the browser completes 2FA on a separate page after logging in). The CLI
detects this: after a successful login it checks `sessions/current/info` and,
if the session still requires 2FA, completes the `2fa/totp/authorize` step
with the code you enter.

On macOS the token is stored in the Keychain (service `passwork-cli`,
account = server host) and is **not printed** — a short confirmation line
is shown instead. On platforms without keychain support (or if storing
fails) the token is printed so it can be captured manually. To inspect
or remove a stored token:

```bash
security find-generic-password -s passwork-cli -w -a pswk.mtsbank.ru
security delete-generic-password -s passwork-cli -a pswk.mtsbank.ru
```

## Kubernetes

Ready-to-adapt Kubernetes templates are in `examples/k8s/`.

## Development

Run local checks:

```bash
gofmt -w cmd
go test ./...
go vet ./...
```

If available, also run:

```bash
govulncheck ./...
```

Cross-platform build examples:

```bash
GOOS=linux GOARCH=amd64 go build -o passwork-cli-linux-amd64 ./cmd/passwork-cli
GOOS=darwin GOARCH=arm64 go build -o passwork-cli-darwin-arm64 ./cmd/passwork-cli
GOOS=windows GOARCH=amd64 go build -o passwork-cli-windows-amd64.exe ./cmd/passwork-cli
```

## Security Notes

- `--no-ssl-verify` weakens transport security; use only in controlled environments.
- `exec` passes secrets via child environment variables; avoid logging child environments.
- Keep `PASSWORK_ACCESS_TOKEN` and `PASSWORK_MASTER_KEY` out of shell history and CI logs.
- Prefer least-privileged API tokens for automation.
- Crypto helpers exist for compatibility with Passwork data formats; they are not a recommendation for new application cryptography.

## License

MIT