#!/usr/bin/env node
/**
 * SpecPulse Hub Official Zero-Dependency CLI (v1.0.0)
 * Commands:
 *   specpulse-hub check [path-to-mcp.json]
 *   specpulse-hub scan <url-or-file>
 *   specpulse-hub lock [path-to-mcp.json]
 *   specpulse-hub search <query>
 */

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import {
  sanitizeMcpConfigForAudit,
  computeCanonicalSha256,
  scanManifest,
  scanRemoteUrl,
  searchServers,
  cleanUrl,
  routeCapability,
} from "../index.mjs";

function printHelp() {
  console.log(`SpecPulse Hub CLI v1.1.0 — MCP & AI Agent Verification, CleanReader & Exchange
Usage:
  specpulse-hub check [path-to-mcp.json] [--lock=specpulse-lock.json] [--json]
  specpulse-hub scan <url-or-file> [--no-store] [--json]
  specpulse-hub clean <https-url> [--json]
  specpulse-hub route "<task-intent>" [--limit=5] [--json]
  specpulse-hub lock [path-to-mcp.json] [--out=specpulse-lock.json] [--json]
  specpulse-hub search <query> [--limit=20] [--json]

Options:
  --origin=<url>    Override SpecPulse Hub API origin (default: https://specpulse.dev)
  --key=<api-key>   API key for private --no-store scans (or set SPECPULSE_API_KEY)
  --no-store        Request ephemeral scan without saving public report
  --json            Output machine-readable JSON
  -h, --help        Show this help message

Zero-Secret Guarantee:
  All env values, HTTP headers, sk_ / ghp_ tokens, and passwords are stripped
  locally via sanitizeMcpConfigForAudit() BEFORE sending tool names/URLs/schemas.

Verify & inspect online: https://specpulse.dev/hub`);
}

function getFlagValue(args, prefix) {
  const hit = args.find((a) => a.startsWith(`${prefix}=`));
  return hit ? hit.slice(prefix.length + 1) : "";
}

function findDefaultMcpConfigPath() {
  const candidates = [
    path.resolve(process.cwd(), "mcp.json"),
    path.resolve(process.cwd(), ".cursor", "mcp.json"),
    path.resolve(process.cwd(), "claude_desktop_config.json"),
    path.join(os.homedir(), ".cursor", "mcp.json"),
  ];
  if (process.platform === "win32" && process.env.APPDATA) {
    candidates.push(path.join(process.env.APPDATA, "Claude", "claude_desktop_config.json"));
  } else if (process.platform === "darwin") {
    candidates.push(
      path.join(os.homedir(), "Library", "Application Support", "Claude", "claude_desktop_config.json")
    );
  } else {
    candidates.push(path.join(os.homedir(), ".config", "Claude", "claude_desktop_config.json"));
  }
  return candidates.find((p) => fs.existsSync(p)) || "";
}

function readJsonFile(filePath) {
  const resolved = path.resolve(process.cwd(), filePath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`File not found: ${resolved}`);
  }
  const raw = fs.readFileSync(resolved, "utf8").replace(/^\uFEFF/, "");
  return { resolved, data: JSON.parse(raw) };
}

function buildDeterministicLockObject(sanitized) {
  const serverPins = {};
  if (sanitized.mcpServers && typeof sanitized.mcpServers === "object") {
    for (const key of Object.keys(sanitized.mcpServers).sort()) {
      const def = sanitized.mcpServers[key];
      serverPins[key] = {
        url: def.url || def.endpoint || null,
        command: def.command || null,
        sha256: computeCanonicalSha256(def),
      };
    }
  } else if (sanitized.servers && typeof sanitized.servers === "object" && !Array.isArray(sanitized.servers)) {
    for (const key of Object.keys(sanitized.servers).sort()) {
      const def = sanitized.servers[key];
      serverPins[key] = {
        url: def.url || def.endpoint || null,
        command: def.command || null,
        sha256: computeCanonicalSha256(def),
      };
    }
  }

  return {
    lockfileVersion: 1,
    algorithm: "sha256-canonical-json",
    manifestSha256: computeCanonicalSha256(sanitized),
    servers: serverPins,
  };
}

function printScanSummary(res) {
  const verdict = String(res?.verdict || "PASS").toUpperCase();
  const score = res?.score ?? res?.safetyScore ?? "-";
  const sha = res?.sha256 || res?.canonicalSha256 || "-";
  console.log(`Verdict: ${verdict} | Safety Score: ${score}/100`);
  console.log(`SHA-256: ${sha}`);
  if (res?.reportUrl) console.log(`Report:  ${res.reportUrl}`);
  const findings = Array.isArray(res?.findings) ? res.findings : [];
  if (findings.length > 0) {
    console.log(`Findings (${findings.length}):`);
    for (const f of findings) {
      const sev = String(f?.severity || "HIGH").toUpperCase();
      const rule = f?.ruleId || f?.rule || f?.vector || f?.category || "policy";
      const tgt = f?.location || f?.target || f?.tool || "-";
      const msg = f?.detail || f?.message || "";
      console.log(`  - [${sev}] ${rule} (${tgt}): ${msg}`);
    }
  }
}

async function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    printHelp();
    process.exit(0);
  }

  const cmd = args[0];
  const positional = args.slice(1).filter((a) => !a.startsWith("--") && a !== "-h");
  const asJson = args.includes("--json");
  const noStore = args.includes("--no-store");
  const origin = getFlagValue(args, "--origin") || undefined;
  const apiKey = getFlagValue(args, "--key") || process.env.SPECPULSE_API_KEY || undefined;
  const opts = { origin, noStore, apiKey, source: "specpulse-hub-cli" };

  if (cmd === "lock") {
    const targetPath = positional[0] || findDefaultMcpConfigPath();
    if (!targetPath) {
      console.error("Error: No MCP config file specified or auto-detected (e.g. specpulse-hub lock ./mcp.json).");
      process.exit(1);
    }
    const { resolved, data } = readJsonFile(targetPath);
    const sanitized = sanitizeMcpConfigForAudit(data);
    const lockObj = buildDeterministicLockObject(sanitized);
    const outPath = path.resolve(process.cwd(), getFlagValue(args, "--out") || "specpulse-lock.json");
    fs.writeFileSync(outPath, `${JSON.stringify(lockObj, null, 2)}\n`, "utf8");
    if (asJson) {
      console.log(JSON.stringify({ ok: true, source: resolved, lockfile: outPath, ...lockObj }, null, 2));
    } else {
      console.log(`Locked: ${resolved}`);
      console.log(`Output: ${outPath}`);
      console.log(`Pin:    ${lockObj.manifestSha256}`);
      console.log(`Servers pinned: ${Object.keys(lockObj.servers).length}`);
    }
    process.exit(0);
  }

  if (cmd === "check") {
    const targetPath = positional[0] || findDefaultMcpConfigPath();
    if (!targetPath) {
      console.error("Error: No MCP config file found. Pass a path: specpulse-hub check ./mcp.json");
      process.exit(1);
    }
    const { data } = readJsonFile(targetPath);
    const sanitized = sanitizeMcpConfigForAudit(data);
    const localPin = computeCanonicalSha256(sanitized);

    const lockPath = path.resolve(process.cwd(), getFlagValue(args, "--lock") || "specpulse-lock.json");
    let lockMismatch = null;
    if (fs.existsSync(lockPath)) {
      const lockData = JSON.parse(fs.readFileSync(lockPath, "utf8"));
      if (lockData?.manifestSha256 && lockData.manifestSha256 !== localPin) {
        lockMismatch = { expected: lockData.manifestSha256, actual: localPin };
      }
    }

    const res = await scanManifest(data, opts);
    if (asJson) {
      console.log(JSON.stringify({ ...res, localSha256: localPin, lockMismatch }, null, 2));
    } else {
      console.log(`Local SHA-256: ${localPin}`);
      if (lockMismatch) {
        console.error(
          `RUG-PULL ALERT: specpulse-lock.json mismatch! Expected ${lockMismatch.expected}, got ${lockMismatch.actual}`
        );
      }
      printScanSummary(res);
    }

    if (lockMismatch || String(res?.verdict || "").toUpperCase() === "BLOCK") {
      process.exit(1);
    }
    process.exit(0);
  }

  if (cmd === "scan") {
    const target = positional[0];
    if (!target) {
      console.error("Error: Specify a URL or JSON file (e.g. specpulse-hub scan https://example.com/mcp).");
      process.exit(1);
    }
    const res = /^https?:\/\//i.test(target)
      ? await scanRemoteUrl(target, opts)
      : await scanManifest(readJsonFile(target).data, opts);

    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      printScanSummary(res);
    }
    if (String(res?.verdict || "").toUpperCase() === "BLOCK") {
      process.exit(1);
    }
    process.exit(0);
  }

  if (cmd === "clean") {
    const targetUrl = positional[0];
    if (!targetUrl) {
      console.error("Error: Specify an HTTP/HTTPS URL (e.g. specpulse-hub clean https://example.com).");
      process.exit(1);
    }
    const res = await cleanUrl(targetUrl, opts);
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Firewall: ${res.firewallVerdict || "CLEAN"} | Threats stripped: ${res.threatsStripped ?? 0} | Token savings: ${res.tokenSavingsPct ?? 0}%`);
      console.log(`SHA-256:  ${res.contentSha256 || "-"}`);
      console.log("---");
      console.log(res.markdown || "");
    }
    process.exit(0);
  }

  if (cmd === "route") {
    const intent = positional.join(" ").trim();
    if (!intent) {
      console.error('Error: Specify a task intent (e.g. specpulse-hub route "query postgres safely").');
      process.exit(1);
    }
    const limitVal = Number(getFlagValue(args, "--limit") || 5);
    const res = await routeCapability(intent, { origin, limit: limitVal });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      const items = Array.isArray(res?.recommendations) ? res.recommendations : [];
      if (items.length === 0) {
        console.log("No verified servers matched your intent.");
      } else {
        for (const item of items) {
          console.log(`${item.name} (${item.slug}) | Score: ${item.safetyScore ?? 100}/100 | ${item.endpointUrl || ""} | ${item.sha256 || ""}`);
        }
      }
    }
    process.exit(0);
  }

  if (cmd === "search") {
    const query = positional.join(" ").trim();
    const limitVal = Number(getFlagValue(args, "--limit") || 20);
    const res = await searchServers(query, { origin, limit: limitVal });
    if (asJson) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      const items = Array.isArray(res?.servers)
        ? res.servers
        : Array.isArray(res?.items)
          ? res.items
          : Array.isArray(res)
            ? res
            : [];
      if (items.length === 0) {
        console.log("No verified servers matched your query.");
      } else {
        for (const item of items) {
          const slug = item.slug || item.id || "server";
          const name = item.name || slug;
          const score = item.score ?? item.safetyScore ?? "-";
          const sha = item.sha256 || item.canonicalSha256 || item.pinHash || "sha256-pending";
          console.log(`${name} (${slug}) | Score: ${score}/100 | ${sha}`);
        }
      }
    }
    process.exit(0);
  }

  console.error(`Unknown command: ${cmd}`);
  printHelp();
  process.exit(1);
}

main().catch((err) => {
  console.error(`Error: ${err?.message || err}`);
  process.exit(1);
});
