# cem-mail Setup & Recovery Shard

Load this shard only when credentials are missing, authentication fails, or the user asks how to attach remote or local MCP.

## Credential Onboarding
When `CEM_BASE_URL` or `CEM_TOKEN` is missing:
1. Instruct the user to copy or regenerate the API Token in Cloudflare Email Manager Web UI: System Settings -> API Token.
2. Instruct the user to run `cem config set --base-url <origin> --token <api_token> [--from <addr>]` (writes `~/.config/cem/config.json` with mode `0600`), or export `CEM_BASE_URL`, `CEM_TOKEN`, and `CEM_FROM`.
3. Verify connectivity with `cem health` after the user confirms setup.

## Remote MCP Endpoints
Cloudflare Email Manager exposes stateless Streamable HTTP MCP directly:
- Discovery card: `GET <origin>/.well-known/mcp.json` (aliases: `/.well-known/mcp`, `/.well-known/mcp/server-card.json`)
- JSON-RPC endpoint: `POST <origin>/mcp` with header `Authorization: Bearer <api_token>`

## Local Stdio MCP
Start a local stdio MCP server reusing the configured `cem` credentials:
- Command: `cem mcp` (with `CEM_BASE_URL`/`CEM_TOKEN` or `~/.config/cem/config.json`).

## Error Recovery
- `401 Unauthorized`: missing, expired, or invalid `CEM_TOKEN`; ask the user to verify or regenerate the API Token in System Settings.
- `403 Forbidden`: token lacks permission or origin/CF Access blocked the request; verify Cloudflare Access rules or token validity.
- Missing `from` on `send_email` / `cem send`: pass `--from <addr>` or set default sender via `cem config set --from <addr>` / `CEM_FROM`.
