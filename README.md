# specpulse-hub

Official zero-dependency CLI & SDK for [SpecPulse Hub](https://specpulse.dev/hub) — verify MCP servers and AI agent manifests for hidden tool-poisoning instructions and lock them with deterministic SHA-256 Rug-Pull pins before execution.

## Zero-Secret Transmission Guarantee

When auditing local MCP configurations (`claude_desktop_config.json`, `.cursor/mcp.json`, `mcp.json`), **`sanitizeMcpConfigForAudit()` strips all secrets locally BEFORE any network request**:

- All `env` objects and environment variable values are completely stripped.
- All `headers` (`Authorization`, cookies, API key headers) are completely stripped.
- Inline tokens (`sk_*`, `ghp_*`, `github_pat_*`, `xoxb-*`, `AKIA*`, `Bearer ...`, `Basic ...`), passwords, and URL credentials (`user:pass@`, `?token=...`) are redacted locally.
- **Only** tool names, sanitized URLs, descriptions, and input schemas are sent to `https://specpulse.dev/hub/api/scan`.

Zero runtime npm dependencies (`dependencies: {}`). Uses only Node.js built-ins (`node:crypto`, `node:fs`, `node:path`, `node:os`) and `fetch`.

## SHA-256 Rug-Pull Pinning (`specpulse-lock.json`)

Generate a deterministic, secret-free `specpulse-lock.json` pin for your MCP servers:

```bash
npx -y specpulse-hub lock ./mcp.json
```

Verify your configuration against `specpulse-lock.json` and run a live tool-poisoning scan in CI or locally:

```bash
npx -y specpulse-hub check ./mcp.json
```

If an upstream MCP server mutates its tool descriptions or schema after installation (a "rug-pull" attack), `specpulse-hub check` detects the SHA-256 mismatch and exits with code `1`.

## CLI Usage

```bash
# Audit local MCP configuration (auto-detects mcp.json / .cursor/mcp.json / Claude config)
npx -y specpulse-hub check

# Scan a remote MCP server or local manifest file
npx -y specpulse-hub scan https://example.com/.well-known/agent.json
npx -y specpulse-hub scan ./manifest.json

# Create deterministic SHA-256 lockfile locally
npx -y specpulse-hub lock ./mcp.json

# Search verified MCP & AI Agent catalog
npx -y specpulse-hub search github

# Read any web page into clean Markdown with prompt-injection firewall
npx -y specpulse-hub clean https://example.com

# Route a task intent to the safest SHA-256 pinned MCP server
npx -y specpulse-hub route "query postgres safely"
```

## Programmatic SDK

```js
import {
  scanManifest,
  scanRemoteUrl,
  verifyPin,
  searchServers,
  cleanUrl,
  routeCapability,
  sanitizeMcpConfigForAudit,
} from "specpulse-hub";

const cleanOnly = sanitizeMcpConfigForAudit(rawLocalConfig);
const report = await scanManifest(rawLocalConfig);
const pinStatus = await verifyPin("github-official-mcp", "sha256-...");
const catalog = await searchServers("github");
const cleanPage = await cleanUrl("https://example.com");
const routed = await routeCapability("process stripe payments");
```

## Support & Security

- Trust Hub: https://specpulse.dev/hub
- Security & Virus-Free Proof: https://specpulse.dev/security
- Support: `specpulse.ai@gmail.com`
