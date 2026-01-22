# Configuration

The backend reads a TOML file to configure the bind address and web port.

## Config file format

Create a `config.toml` with these fields:

```toml
# Server bind address (host/interface to listen on)
bind_address = "0.0.0.0"

# HTTP/WebSocket port
web_port = 8080

```

Encryption mode is selected by the user in the frontend when connecting (X25519, X25519+ML‑KEM‑768, ML‑KEM‑768, SM2, or none).

## Config file lookup order

The backend searches for `config.toml` in this order:

1. `-config /path/to/config.toml` (if provided)
2. `CONFIG_PATH` environment variable (if set)
3. `./config.toml` (current working directory)
4. `../config.toml` (useful when running from `backend/`)
5. Next to the running binary

If no config is found, defaults are used:

- `bind_address = "0.0.0.0"`
- `web_port = 8080`

## Usage examples

Run with a config in the repo root:

```bash
go run ./backend
```

Run with an explicit config path:

```bash
./dist/web-text-transfer-darwin-arm64 -config /path/to/config.toml
```

Or via environment variable:

```bash
CONFIG_PATH=/path/to/config.toml ./dist/web-text-transfer-darwin-arm64
```

Run in the backend folder (uses `../config.toml`):

```bash
cd backend
go run .
```
