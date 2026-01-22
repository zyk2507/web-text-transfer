# Web Text Transfer

A simple real-time shared text page with a Go backend and a Next.js frontend.

## Requirements

- Go 1.25+ (for `crypto/mlkem`)
- Node.js 20+ (for frontend build)

## Quick start

Run the backend:

```bash
cd backend
go run .
```

Run the frontend:

```bash
cd frontend
npm install
npm run dev
```

Open the app at `http://localhost:3000`, enter the backend URL (default `http://localhost:8080`), choose a channel ID, and connect.

## Build (cross-compile)

```bash
./scripts/build.sh
```

This builds backend binaries for multiple OS/arch targets into `dist/`, runs the Next.js production build, and embeds the web UI into the Go binary.

To skip steps:

```bash
SKIP_FRONTEND=1 ./scripts/build.sh
SKIP_BACKEND=1 ./scripts/build.sh
```

Note: backend binaries embed whatever is currently in `backend/static`. Run the build script after frontend changes to refresh the embedded UI.

## Configuration

`config.toml` is searched in this order: `-config` (if set), `CONFIG_PATH` (if set), `./config.toml`, `../config.toml`, then next to the running binary.

Example:

```toml
bind_address = "0.0.0.0"
web_port = 8080
```

More details: `docs/CONFIGURATION.md`.

## Usage notes

- Channel IDs are alphanumeric, max 8 characters.
- Optional password: enter in the password field or use `channel:password`.
- Encryption is selected in the frontend: `x25519`, `x25519mlkem768` (hybrid), `mlkem768` (post-quantum), `sm2`, or `none`.
- App-layer encryption only: the server decrypts and stores plaintext.
- Max text size: 1 MB (UTF-8 bytes). Max lines: 5000.
- Latency, signal strength, and people count update live.

## Reconnect behavior

- Auto-reconnect on network drop.
- Manual reconnect button.
- Page refresh attempts to re-establish the last connection.
- Reconnect uses up to 5 parallel connections and keeps the first that succeeds; the rest are dropped.
- People count dedupes by a stable browser client ID.

## Exit behavior

- Exit prompts for confirmation.
- If the exiting user is the last person in the channel, the channel text and password are cleared immediately.
- Otherwise, channels are removed 5 minutes after the last user leaves (password remains during this grace period).

## Troubleshooting

- If you update the frontend, re-run `./scripts/build.sh` so the embedded UI stays in sync.
- If you see missing static assets, confirm you are running the latest binary from `dist/`.
