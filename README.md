# Koru Shield MCP Server

<p align="center"><img src="assets/logo.png" width="128" alt="Koru Shield logo"></p>

Manage Koru Shield DNS filtering through AI assistants: profiles, rules, categories, schedules, logs, pause with parent PIN, Protected device checks, plane and hotel WiFi support, whole-home protection. Free account at [korushield.com](https://korushield.com). Support: summit@korushield.com, [contact](https://korushield.com/contact/), [privacy](https://korushield.com/privacy/).

![Protection active](assets/01-protection-active.png)
![See why it was blocked](assets/02-see-why-blocked.png)
![Pause with a parent PIN](assets/03-pause-parent-pin.png)
![Works on plane and hotel WiFi](assets/04-plane-hotel-wifi.png)
![Protect the whole home](assets/05-whole-home.png)

[![Koru Shield - listed on Serverdex](https://serverdex.io/brand/badge.svg)](https://serverdex.io/server/com-korushield-koru-shield?utm_source=badge)

Manage your [Koru Shield](https://korushield.com) DNS protection through AI assistants. Block domains, check policies, review blocked queries, manage schedules, and more, all through natural language.

## What it does

Exposes your Koru Shield account as [Model Context Protocol](https://modelcontextprotocol.io) tools:

| Tool | What it does |
|---|---|
| `list_profiles` / `get_profile` | List and inspect DNS protection profiles |
| `create_rule` / `list_rules` / `delete_rule` | Block or allow domains per profile |
| `list_filter_categories` / `set_filter_category` | Toggle categories (adult, gambling, social media...) |
| `simulate_policy` | Check if a domain would be blocked right now |
| `get_logs` | Recent DNS queries: allowed, blocked, when |
| `analytics_summary` | Totals, blocked percentage, encrypted queries |
| `list_schedules` / `create_schedule` / `delete_schedule` | Time windows (bedtime, homework hours) |
| `list_devices` | Devices enrolled per profile |
| `get_entitlements` | Plan, limits, current usage |
| `get_referral_code` | Your referral link |
| `pause_profile` / `resume_profile` | Pause filtering up to 24 hours (parent PIN required if set) |
| `get_device_diagnostics` | Protected check: protected, silent, or not seen |

Example prompts once connected:

- "Block tiktok.com on the Kids profile"
- "Would youtube.com be blocked on Kids right now?"
- "Show me what got blocked today"
- "Turn on adult content filtering for the whole house"
- "Add a bedtime schedule 9pm to 7am on weekdays for the Kids profile"


Parent PIN management and support tickets are not MCP tools by design:
both require a browser session in the portal. Pausing through MCP still
requires the PIN when one is set. Plans (Option A, Dec 30, 2026): Free
$0 with caps (3 profiles, 5 linked clients, 25 rules, 7-day history),
Guardian $8/month or $80/year, Business $10 per seat per month.
Pre-existing Founding accounts stay unlimited. `get_entitlements`
reports the live plan and limits.

## Setup

### 1. Get a Koru Shield API key

Sign in at https://my.korushield.com, go to API keys, and create one. Copy the key.

### 2. Install

No install needed. Run directly with npx:

```bash
npx -y korushield-mcp-server
```

Set your key as an environment variable:

```bash
export KORU_SHIELD_API_KEY="your-key-here"
```

Optional: `KORU_SHIELD_API_URL` overrides the API base URL (default `https://my.korushield.com/api`).

### 3. Connect your AI client

**Claude Code**

```bash
claude mcp add koru-shield -- npx -y korushield-mcp-server
```

(Claude Code passes environment through, so export `KORU_SHIELD_API_KEY` first. Or use the HTTP transport below with a header.)

**Cursor / VS Code**

Add to your MCP config (`~/.cursor/mcp.json` or VS Code `mcp.json`):

```json
{
  "mcpServers": {
    "koru-shield": {
      "command": "npx",
      "args": ["-y", "korushield-mcp-server"],
      "env": {
        "KORU_SHIELD_API_KEY": "your-key-here"
      }
    }
  }
}
```

**Claude Desktop**

Add to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "koru-shield": {
      "command": "npx",
      "args": ["-y", "korushield-mcp-server"],
      "env": {
        "KORU_SHIELD_API_KEY": "your-key-here"
      }
    }
  }
}
```

### HTTP transport (remote)

For clients that connect over HTTP (agents, hosted setups):

```bash
MCP_TRANSPORT=http PORT=3000 KORU_SHIELD_API_KEY="your-key-here" npx -y korushield-mcp-server
```

Or pass the key per-request instead of the env var:

```
POST https://your-host/mcp
Authorization: Bearer <koru-shield-api-key>
```

Health check: `GET /healthz`.

## Security notes

- Your API key grants full control of your Koru Shield account, including deleting rules and schedules. Treat it like a password.
- Prefer a dedicated API key for AI assistants so you can revoke it independently.
- The server never logs or transmits your key anywhere except to the Koru Shield API.

## Development

```bash
npm install
npm run build
npm start
```

Test with the MCP Inspector:

```bash
KORU_SHIELD_API_KEY="your-key-here" npm run inspector
```

## License

MIT
