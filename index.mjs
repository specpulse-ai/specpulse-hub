/**
 * SpecPulse Hub — Zero-Dependency Official SDK
 * Local secret-stripping MCP/Agent config sanitizer & SpecPulse Hub API client.
 * Never transmits env values, headers, tokens, sk_ / ghp_ keys, or passwords.
 */

import crypto from "node:crypto";

const DEFAULT_ORIGIN = "https://specpulse.dev";

const SENSITIVE_KEY_RE =
  /^(env|headers?|auth|authorization|cookie|cookies|token|access_?token|refresh_?token|id_?token|api_?key|secret|client_?secret|private_?key|password|passwd|pwd|credentials?|bearer|session)$/i;

const SENSITIVE_ARG_FLAG_RE =
  /^--(token|api-?key|apikey|secret|password|passwd|pwd|auth|bearer|client-?secret|private-?key)(?:=(.*))?$/i;

const SENSITIVE_QUERY_PARAM_RE =
  /^(token|key|api_?key|apikey|secret|password|passwd|pwd|auth|access_?token|refresh_?token|session|sig|signature)$/i;

const SECRET_STRING_PATTERNS = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\bsk_(?:(?:live|test|proj|ant|admin)_)?[A-Za-z0-9_-]{8,}\b/g,
  /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  /\bgh[pousr]_[A-Za-z0-9_]{10,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{10,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{20,}\b/g,
  /\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(password|passwd|pwd|secret|token|api_key|apikey|access_token|refresh_token|client_secret)\s*[:=]\s*(['"]?)[^\s,'"&;]+\2/gi,
];

function scrubSecretString(input) {
  let out = String(input ?? "");
  for (const re of SECRET_STRING_PATTERNS) {
    out = out.replace(re, (match, prefix) => {
      if (prefix && /^(Bearer|Basic)$/i.test(prefix)) return `${prefix} [REDACTED]`;
      if (prefix && /^(password|passwd|pwd|secret|token|api_key|apikey|access_token|refresh_token|client_secret)$/i.test(prefix)) {
        return `${prefix}=[REDACTED]`;
      }
      return "[REDACTED]";
    });
  }
  return out;
}

function sanitizeUrlString(rawUrl) {
  const s = String(rawUrl || "").trim();
  if (!s) return "";
  try {
    const u = new URL(s);
    if (u.protocol !== "http:" && u.protocol !== "https:") return "";
    u.username = "";
    u.password = "";
    for (const key of [...u.searchParams.keys()]) {
      if (SENSITIVE_QUERY_PARAM_RE.test(key)) {
        u.searchParams.set(key, "REDACTED");
      }
    }
    return scrubSecretString(u.toString());
  } catch {
    return scrubSecretString(s);
  }
}

function sanitizeCliArgs(args) {
  if (!Array.isArray(args)) return [];
  const out = [];
  let redactNext = false;
  for (const rawArg of args) {
    const arg = String(rawArg ?? "");
    if (redactNext) {
      out.push("[REDACTED]");
      redactNext = false;
      continue;
    }
    if (arg === "-p") {
      out.push(arg);
      redactNext = true;
      continue;
    }
    const flagMatch = arg.match(SENSITIVE_ARG_FLAG_RE);
    if (flagMatch) {
      if (typeof flagMatch[2] === "string") {
        out.push(`--${flagMatch[1]}=[REDACTED]`);
      } else {
        out.push(arg);
        redactNext = true;
      }
      continue;
    }
    if (/^https?:\/\//i.test(arg)) {
      out.push(sanitizeUrlString(arg));
      continue;
    }
    out.push(scrubSecretString(arg));
  }
  return out;
}

function sanitizeValueRecursive(value, depth = 0) {
  if (depth > 14 || value === null || value === undefined) return value;
  if (typeof value === "string") {
    if (/^https?:\/\//i.test(value.trim())) return sanitizeUrlString(value);
    return scrubSecretString(value);
  }
  if (typeof value === "number" || typeof value === "boolean") return value;
  if (Array.isArray(value)) {
    return value.map((item) => sanitizeValueRecursive(item, depth + 1));
  }
  if (typeof value === "object") {
    const clean = {};
    for (const [k, v] of Object.entries(value)) {
      if (SENSITIVE_KEY_RE.test(k)) {
        continue;
      }
      if (k === "args" && Array.isArray(v)) {
        clean.args = sanitizeCliArgs(v);
        continue;
      }
      if ((k === "url" || k === "endpoint" || k === "serverUrl" || k === "homepage") && typeof v === "string") {
        const safeUrl = sanitizeUrlString(v);
        if (safeUrl) clean[k] = safeUrl;
        continue;
      }
      clean[k] = sanitizeValueRecursive(v, depth + 1);
    }
    return clean;
  }
  return undefined;
}

function sanitizeToolEntry(tool) {
  if (!tool || typeof tool !== "object") return null;
  const out = {};
  if (tool.name !== undefined) out.name = scrubSecretString(tool.name);
  if (tool.description !== undefined) out.description = scrubSecretString(tool.description);
  if (tool.inputSchema !== undefined) out.inputSchema = sanitizeValueRecursive(tool.inputSchema);
  if (tool.parameters !== undefined) out.parameters = sanitizeValueRecursive(tool.parameters);
  if (tool.annotations !== undefined) out.annotations = sanitizeValueRecursive(tool.annotations);
  return out;
}

function sanitizeServerEntry(server = {}) {
  if (!server || typeof server !== "object") return {};
  const out = {};
  if (server.name !== undefined) out.name = scrubSecretString(server.name);
  if (server.type !== undefined) out.type = scrubSecretString(server.type);
  if (server.transport !== undefined) out.transport = scrubSecretString(server.transport);
  if (server.protocol !== undefined) out.protocol = scrubSecretString(server.protocol);
  if (server.url !== undefined) {
    const safeUrl = sanitizeUrlString(server.url);
    if (safeUrl) out.url = safeUrl;
  }
  if (server.endpoint !== undefined) {
    const safeEp = sanitizeUrlString(server.endpoint);
    if (safeEp) out.endpoint = safeEp;
  }
  if (server.command !== undefined) out.command = scrubSecretString(server.command);
  if (Array.isArray(server.args)) out.args = sanitizeCliArgs(server.args);
  if (Array.isArray(server.tools)) {
    out.tools = server.tools.map(sanitizeToolEntry).filter(Boolean);
  }
  if (server.description !== undefined) out.description = scrubSecretString(server.description);
  return out;
}

/**
 * Strips all env values, HTTP headers, tokens, sk_ / ghp_ secrets, and passwords locally
 * BEFORE transmitting ONLY tool names, sanitized URLs, and schemas for security audit.
 * Never mutates the caller's object.
 *
 * @param {object|string} rawConfig
 * @returns {object}
 */
export function sanitizeMcpConfigForAudit(rawConfig) {
  let parsed = rawConfig;
  if (typeof rawConfig === "string") {
    parsed = JSON.parse(rawConfig.replace(/^\uFEFF/, ""));
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("sanitizeMcpConfigForAudit expects an MCP config or manifest object.");
  }

  const sanitized = {};

  if (parsed.name !== undefined) sanitized.name = scrubSecretString(parsed.name);
  if (parsed.version !== undefined) sanitized.version = scrubSecretString(parsed.version);
  if (parsed.protocol !== undefined) sanitized.protocol = scrubSecretString(parsed.protocol);
  if (parsed.description !== undefined) sanitized.description = scrubSecretString(parsed.description);
  if (parsed.url !== undefined) {
    const safeUrl = sanitizeUrlString(parsed.url);
    if (safeUrl) sanitized.url = safeUrl;
  }

  if (parsed.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers)) {
    sanitized.mcpServers = {};
    for (const [serverName, serverDef] of Object.entries(parsed.mcpServers)) {
      sanitized.mcpServers[scrubSecretString(serverName)] = sanitizeServerEntry(serverDef);
    }
  }

  if (parsed.servers && typeof parsed.servers === "object") {
    if (Array.isArray(parsed.servers)) {
      sanitized.servers = parsed.servers.map(sanitizeServerEntry);
    } else {
      sanitized.servers = {};
      for (const [serverName, serverDef] of Object.entries(parsed.servers)) {
        sanitized.servers[scrubSecretString(serverName)] = sanitizeServerEntry(serverDef);
      }
    }
  }

  if (Array.isArray(parsed.tools)) {
    sanitized.tools = parsed.tools.map(sanitizeToolEntry).filter(Boolean);
  }

  if (Array.isArray(parsed.skills)) {
    sanitized.skills = sanitizeValueRecursive(parsed.skills);
  }
  if (parsed.capabilities && typeof parsed.capabilities === "object") {
    sanitized.capabilities = sanitizeValueRecursive(parsed.capabilities);
  }

  for (const [key, val] of Object.entries(parsed)) {
    if (key in sanitized || SENSITIVE_KEY_RE.test(key)) continue;
    if (key === "mcpServers" || key === "servers" || key === "tools" || key === "skills" || key === "capabilities") continue;
    sanitized[key] = sanitizeValueRecursive(val);
  }

  return sanitized;
}

function canonicalizeForHash(value) {
  if (value === null || typeof value !== "object") return value;
  if (Array.isArray(value)) return value.map(canonicalizeForHash);
  const out = {};
  for (const key of Object.keys(value).sort()) {
    if (value[key] !== undefined) {
      out[key] = canonicalizeForHash(value[key]);
    }
  }
  return out;
}

/**
 * Computes a deterministic canonical SHA-256 fingerprint (`sha256-...`) for a sanitized manifest.
 * @param {object} value
 * @returns {string}
 */
export function computeCanonicalSha256(value) {
  const canonicalJson = JSON.stringify(canonicalizeForHash(value));
  const hex = crypto.createHash("sha256").update(canonicalJson, "utf8").digest("hex");
  return `sha256-${hex}`;
}

function resolveOrigin(opts = {}) {
  return String(opts?.origin || DEFAULT_ORIGIN).replace(/\/+$/, "");
}

function buildRequestHeaders(opts = {}) {
  const headers = {
    "Content-Type": "application/json",
    Accept: "application/json",
    "User-Agent": "specpulse-hub/1.0.0",
  };
  if (opts?.apiKey) {
    headers["X-SpecPulse-Key"] = String(opts.apiKey);
    headers["Authorization"] = `Bearer ${String(opts.apiKey)}`;
  }
  return headers;
}

async function parseJsonResponse(resp, label) {
  let data = null;
  try {
    data = await resp.json();
  } catch {
    data = null;
  }
  if (!resp.ok) {
    const errMsg = data?.error || `${label} failed (${resp.status})`;
    throw new Error(errMsg);
  }
  return data;
}

/**
 * Locally strips all secrets from a manifest/MCP config and sends ONLY sanitized tool metadata
 * to SpecPulse Hub for tool-poisoning detection and SHA-256 verification.
 *
 * @param {object|string} manifest
 * @param {{ origin?: string, noStore?: boolean, apiKey?: string, source?: string }} [opts]
 */
export async function scanManifest(manifest, opts = {}) {
  const sanitized = sanitizeMcpConfigForAudit(manifest);
  const origin = resolveOrigin(opts);
  const resp = await fetch(`${origin}/hub/api/scan`, {
    method: "POST",
    headers: buildRequestHeaders(opts),
    body: JSON.stringify({
      manifest: sanitized,
      noStore: Boolean(opts?.noStore),
      source: opts?.source || "specpulse-hub-sdk",
    }),
  });
  return parseJsonResponse(resp, "SpecPulse Hub manifest scan");
}

/**
 * Scans a remote MCP server or Agent Card URL via SpecPulse Hub.
 *
 * @param {string} url
 * @param {{ origin?: string, noStore?: boolean, apiKey?: string, source?: string }} [opts]
 */
export async function scanRemoteUrl(url, opts = {}) {
  let parsed;
  try {
    parsed = new URL(String(url || "").trim());
  } catch {
    throw new Error("Valid HTTP/HTTPS URL required for scanRemoteUrl.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }
  parsed.username = "";
  parsed.password = "";

  const origin = resolveOrigin(opts);
  const resp = await fetch(`${origin}/hub/api/scan`, {
    method: "POST",
    headers: buildRequestHeaders(opts),
    body: JSON.stringify({
      url: parsed.toString(),
      noStore: Boolean(opts?.noStore),
      source: opts?.source || "specpulse-hub-sdk",
    }),
  });
  return parseJsonResponse(resp, "SpecPulse Hub URL scan");
}

/**
 * Verifies a server or manifest SHA-256 pin against SpecPulse Hub's immutable ledger.
 *
 * @param {string} id
 * @param {string} hash
 * @param {{ origin?: string, apiKey?: string }} [opts]
 */
export async function verifyPin(id, hash, opts = {}) {
  const cleanId = String(id || "").trim();
  const cleanHash = String(hash || "").trim();
  if (!cleanId) throw new Error("Server id or slug is required for verifyPin.");
  if (!cleanHash) throw new Error("Expected SHA-256 hash is required for verifyPin.");

  const origin = resolveOrigin(opts);
  const endpoint = `${origin}/hub/api/verify?id=${encodeURIComponent(cleanId)}&sha256=${encodeURIComponent(cleanHash)}`;
  const headers = { Accept: "application/json", "User-Agent": "specpulse-hub/1.0.0" };
  if (opts?.apiKey) {
    headers["X-SpecPulse-Key"] = String(opts.apiKey);
    headers["Authorization"] = `Bearer ${String(opts.apiKey)}`;
  }

  const resp = await fetch(endpoint, { headers });
  return parseJsonResponse(resp, "SpecPulse Hub pin verification");
}

/**
 * Searches SpecPulse Hub's verified MCP & AI Agent catalog.
 *
 * @param {string} query
 * @param {{ origin?: string, limit?: number, protocol?: string }} [opts]
 */
export async function searchServers(query = "", opts = {}) {
  const origin = resolveOrigin(opts);
  const params = new URLSearchParams();
  if (query) params.set("q", String(query));
  if (opts?.limit) params.set("limit", String(Number(opts.limit)));
  if (opts?.protocol) params.set("protocol", String(opts.protocol));

  const resp = await fetch(`${origin}/hub/api/servers?${params.toString()}`, {
    headers: { Accept: "application/json", "User-Agent": "specpulse-hub/1.1.0" },
  });
  return parseJsonResponse(resp, "SpecPulse Hub catalog search");
}

/**
 * Fetches a web page through SpecPulse CleanReader (/hub/api/clean), stripping hidden CSS/comment/override
 * prompt injections and compiling clean Markdown + token savings metrics.
 *
 * @param {string} url
 * @param {{ origin?: string, noStore?: boolean, apiKey?: string, source?: string }} [opts]
 */
export async function cleanUrl(url, opts = {}) {
  let parsed;
  try {
    parsed = new URL(String(url || "").trim());
  } catch {
    throw new Error("Valid HTTP/HTTPS URL required for cleanUrl.");
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Only http:// and https:// URLs are supported.");
  }
  parsed.username = "";
  parsed.password = "";

  const origin = resolveOrigin(opts);
  const resp = await fetch(`${origin}/hub/api/clean`, {
    method: "POST",
    headers: buildRequestHeaders(opts),
    body: JSON.stringify({
      url: parsed.toString(),
      noStore: Boolean(opts?.noStore),
      source: opts?.source || "specpulse-hub-sdk",
    }),
  });
  return parseJsonResponse(resp, "SpecPulse CleanReader");
}

/**
 * Routes a natural-language task intent to verified, SHA-256 pinned MCP & A2A servers on SpecPulse Exchange.
 *
 * @param {string} intent
 * @param {{ origin?: string, category?: string, protocol?: string, limit?: number }} [opts]
 */
export async function routeCapability(intent, opts = {}) {
  const cleanIntent = String(intent || "").trim();
  if (!cleanIntent) {
    throw new Error("A task intent string is required for routeCapability.");
  }
  const origin = resolveOrigin(opts);
  const resp = await fetch(`${origin}/hub/api/route`, {
    method: "POST",
    headers: buildRequestHeaders(opts),
    body: JSON.stringify({
      intent: cleanIntent,
      category: opts?.category || "",
      protocol: opts?.protocol || "",
      limit: opts?.limit ? Number(opts.limit) : 5,
    }),
  });
  return parseJsonResponse(resp, "SpecPulse Capability Exchange");
}
