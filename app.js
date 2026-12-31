"use strict";

const MAX_FILE_BYTES = 2 * 1024 * 1024; // 2 MB cap keeps browser responsive
const MAX_PAYLOAD_CHARS = 500_000;

const state = {
  rules: null,
  findings: [],
  reportMeta: null
};

const elements = {
  dropZone: document.getElementById("drop-zone"),
  fileInput: document.getElementById("file-input"),
  input: document.getElementById("audit-input"),
  sampleButton: document.getElementById("sample-button"),
  analyzeButton: document.getElementById("analyze-button"),
  clearButton: document.getElementById("clear-button"),
  status: document.getElementById("inline-status"),
  rulesStatus: document.getElementById("rules-status"),
  totalCount: document.getElementById("total-count"),
  criticalHighCount: document.getElementById("critical-high-count"),
  scoreCard: document.getElementById("score-card"),
  scoreValue: document.getElementById("score-value"),
  severityChips: document.getElementById("severity-chips"),
  searchFilter: document.getElementById("search-filter"),
  severityFilter: document.getElementById("severity-filter"),
  categoryFilter: document.getElementById("category-filter"),
  findingsBody: document.getElementById("findings-body"),
  emptyState: document.getElementById("empty-state"),
  copyMdButton: document.getElementById("copy-md-button"),
  exportJsonButton: document.getElementById("export-json-button"),
  exportMdButton: document.getElementById("export-md-button")
};

const samplePayload = `HTTP/1.1 200 OK
Server: nginx/1.24.0
Content-Type: text/html; charset=utf-8
X-Powered-By: Express
Content-Security-Policy: default-src * 'unsafe-inline'
Strict-Transport-Security: max-age=0
Set-Cookie: session=abc123; HttpOnly

GET /api/v1/users HTTP/1.1
Host: app.example.com
Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjMifQ.signature123

server_log: 2026-12-31 client=192.0.2.41 host=api.example.com endpoint=/api/v1/users
config:
api_key = "sk_live_1234567890ABCDEFGHIJKLMN"
password = CorrectHorseBatteryStaple
`;

const severityWeights = { CRITICAL: 18, HIGH: 12, MEDIUM: 7, LOW: 3, INFO: 0 };

const nonDomainExtensions = new Set([
  "js", "ts", "jsx", "tsx", "json", "css", "scss", "html", "htm", "xml",
  "yaml", "yml", "ini", "cfg", "conf", "env", "log", "txt", "md", "py",
  "php", "rb", "go", "rs", "java", "c", "cpp", "h", "sh", "ps1", "bat",
  "sql", "csv", "png", "jpg", "jpeg", "gif", "svg", "webp", "pdf", "zip"
]);

const fileProtocolFallbackRules = {
  version: "2.0-file-fallback",
  securityHeaders: [
    { name: "Content-Security-Policy", severity: "MEDIUM", remediation: "Define a restrictive CSP using nonce or hash directives and avoid unsafe-inline, unsafe-eval, or wildcard sources." },
    { name: "Strict-Transport-Security", severity: "MEDIUM", remediation: "Enable HSTS on HTTPS responses (for example: max-age=31536000; includeSubDomains; preload)." },
    { name: "X-Frame-Options", severity: "MEDIUM", remediation: "Set X-Frame-Options to DENY or SAMEORIGIN, or enforce framing via CSP frame-ancestors." },
    { name: "X-Content-Type-Options", severity: "LOW", remediation: "Set X-Content-Type-Options to nosniff on responses that could be MIME-sniffed." },
    { name: "Referrer-Policy", severity: "LOW", remediation: "Set Referrer-Policy to strict-origin-when-cross-origin or no-referrer to limit URL leakage." },
    { name: "Permissions-Policy", severity: "INFO", remediation: "Set Permissions-Policy to explicitly disable unused browser features such as camera, microphone, and geolocation." }
  ],
  secretRules: [
    { id: "private-key", label: "Private key header", pattern: "-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----", flags: "gi", severity: "CRITICAL", remediation: "Revoke and rotate the private key immediately, remove it from logs or repositories, and review access logs." },
    { id: "aws-access-key", label: "AWS access key", pattern: "\\b((?:AKIA|ASIA)[0-9A-Z]{16})\\b", flags: "g", severity: "CRITICAL", remediation: "Revoke the AWS key, rotate credentials, and inspect CloudTrail activity for unauthorized use." },
    { id: "github-token", label: "GitHub token", pattern: "\\b((?:gh[pousr]_[A-Za-z0-9]{36,255}|github_pat_[A-Za-z0-9_]{20,255}))\\b", flags: "g", severity: "CRITICAL", remediation: "Revoke the GitHub token immediately, rotate it, and inspect repository and account audit logs." },
    { id: "bearer-token", label: "Bearer token", pattern: "\\bBearer\\s+([A-Za-z0-9._~+\\-/]{20,500}={0,2})", flags: "gi", severity: "HIGH", remediation: "Invalidate the token, rotate credentials, and review authorization logs." },
    { id: "api-key", label: "Hardcoded API key", pattern: "(?:api[_-]?key|x-api-key|apikey)\\s*[:=]\\s*[\"']?([A-Za-z0-9_\\-.]{16,128})[\"']?", flags: "gi", severity: "HIGH", remediation: "Remove the key from source or logs, rotate it, and load it from a protected secret manager." },
    { id: "password", label: "Hardcoded password", pattern: "(?:password|passwd|pwd)\\s*[:=]\\s*(?:[\"']([^\"'\\r\\n]{8,128})[\"']|([^\\s\"'`;,]{8,128}))", flags: "gi", severity: "CRITICAL", remediation: "Change the password, remove it from source or logs, and use a secret manager or environment variables." },
    { id: "generic-token", label: "Hardcoded token/secret", pattern: "(?:auth[_-]?token|access[_-]?token|refresh[_-]?token|client[_-]?secret|session[_-]?secret)\\s*[:=]\\s*[\"']?([A-Za-z0-9_\\-.]{16,256})[\"']?", flags: "gi", severity: "HIGH", remediation: "Revoke the token or secret, remove it from source or logs, and inject it securely at runtime." },
    { id: "jwt-token", label: "JWT token", pattern: "\\b(eyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{6,})\\b", flags: "g", severity: "MEDIUM", remediation: "Verify the JWT is not a live credential, avoid logging raw tokens, and rotate signing secrets if leaked." }
  ],
  technologyPatterns: [
    { name: "nginx", pattern: "\\bnginx(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "Apache", pattern: "\\bApache(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "Microsoft IIS", pattern: "\\bMicrosoft-IIS(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "PHP", pattern: "\\bPHP(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "Express", pattern: "\\bExpress(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "Cloudflare", pattern: "\\bcloudflare\\b", flags: "gi" },
    { name: "ASP.NET", pattern: "\\bASP\\.NET(?:/[0-9.]+)?\\b", flags: "gi" },
    { name: "Node.js", pattern: "\\bNode\\.js(?:/[0-9.]+)?\\b", flags: "gi" }
  ]
};

function setStatus(message, type = "") {
  elements.status.textContent = message;
  elements.status.className = `inline-status ${type}`.trim();
}

function setRulesStatus(message, type = "") {
  elements.rulesStatus.textContent = message;
  elements.rulesStatus.className = `status-pill ${type}`.trim();
}

async function loadRules() {
  try {
    const response = await fetch("./rules.json", { cache: "no-store" });
    if (!response.ok) {
      throw new Error(`rules.json returned HTTP ${response.status}`);
    }
    const rules = await response.json();
    if (!rules || !Array.isArray(rules.securityHeaders) || !Array.isArray(rules.secretRules)) {
      throw new Error("rules.json has an invalid schema");
    }
    state.rules = rules;
    setRulesStatus(`Rules v${rules.version || "1.0"} ready`, "ready");
    elements.analyzeButton.disabled = false;
  } catch (error) {
    if (window.location.protocol === "file:") {
      state.rules = fileProtocolFallbackRules;
      setRulesStatus("Fallback rules ready", "ready");
      setStatus("rules.json is unavailable under file://; embedded v2.0 fallback rules are active.", "success");
      elements.analyzeButton.disabled = false;
      return;
    }
    setRulesStatus("Rules unavailable", "error");
    setStatus(`Rules could not be loaded: ${error.message}. Serve this folder with HTTP or deploy it.`, "error");
    elements.analyzeButton.disabled = true;
  }
}

function createFinding(category, severity, evidence, remediation, title = "") {
  return {
    id: "",
    category,
    severity,
    evidence: evidence.trim().slice(0, 240) || "[empty evidence]",
    remediation,
    title
  };
}

function uniqueMatches(text, pattern, flags = "g") {
  const matches = [];
  const regex = new RegExp(pattern, flags.includes("g") ? flags : `${flags}g`);
  let match;
  while ((match = regex.exec(text)) !== null) {
    matches.push(match[0]);
    if (match[0].length === 0) regex.lastIndex += 1;
  }
  return [...new Set(matches)];
}

function maskSecret(value) {
  const clean = value.trim();
  if (clean.length <= 10) return "*".repeat(Math.max(4, clean.length));
  return `${clean.slice(0, 4)}${"*".repeat(Math.min(12, clean.length - 8))}${clean.slice(-4)}`;
}

// Safely replaces the exact matched substring without regex-escaping bugs.
function maskMatch(fullMatch, secretValue) {
  if (!secretValue) return maskSecret(fullMatch);
  const idx = fullMatch.indexOf(secretValue);
  if (idx === -1) return maskSecret(fullMatch);
  return `${fullMatch.slice(0, idx)}${maskSecret(secretValue)}${fullMatch.slice(idx + secretValue.length)}`;
}

function extractHeaders(text) {
  const headerMap = new Map();
  const headerRegex = /^([!#$%&'*+.^_`|~0-9A-Za-z-]+):\s*(.+)$/gm;
  let match;
  while ((match = headerRegex.exec(text)) !== null) {
    const key = match[1].toLowerCase();
    const val = match[2].trim();
    if (!headerMap.has(key)) headerMap.set(key, []);
    headerMap.get(key).push({ rawName: match[1], value: val });
  }
  return headerMap;
}

function analyzeRecon(text, headerMap) {
  const findings = [];
  const seenFingerprints = new Set();

  for (const name of ["server", "x-powered-by", "x-aspnet-version"]) {
    const entries = headerMap.get(name) || [];
    for (const entry of entries) {
      const evidence = `${entry.rawName}: ${entry.value}`;
      const key = evidence.toLowerCase();
      if (seenFingerprints.has(key)) continue;
      seenFingerprints.add(key);
      findings.push(createFinding(
        "Recon / Fingerprint",
        "INFO",
        evidence,
        "Remove verbose server fingerprints where feasible and keep patch levels current.",
        "Server fingerprint"
      ));
    }
  }

  for (const tech of state.rules.technologyPatterns || []) {
    const matches = uniqueMatches(text, tech.pattern, tech.flags || "gi");
    for (const found of matches.slice(0, 5)) {
      findings.push(createFinding(
        "Recon / Fingerprint",
        "INFO",
        found,
        "Keep the identified component patched and minimize unnecessary version disclosure.",
        `${tech.name} detected`
      ));
    }
  }

  // Match full URLs or whitespace/punctuation-delimited paths (ignores nginx/1.24.0 & text/html)
  const urls = uniqueMatches(text, "\\bhttps?:\\/\\/[^\\s\"'<>()]+", "gi");
  const paths = uniqueMatches(text, "(?:^|[\\s\"'=(])(\\/[A-Za-z0-9_\\-.~:@%/?#\\[\\]]{2,160})", "g")
    .map(raw => raw.replace(/^[\s"'=(]+/, ""));
  const endpoints = [...new Set([...urls, ...paths])].filter(ep => !/^\/\/\w/.test(ep));
  for (const endpoint of endpoints.slice(0, 40)) {
    findings.push(createFinding(
      "Recon / Fingerprint",
      "INFO",
      endpoint,
      "Review exposed endpoints for authorization, data minimization, and unnecessary public reachability.",
      "Endpoint observed"
    ));
  }

  const ipMatches = uniqueMatches(text, "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b", "g");
  for (const ip of ipMatches.slice(0, 30)) {
    findings.push(createFinding(
      "Recon / Fingerprint",
      "INFO",
      ip,
      "Confirm the IP address is intended for disclosure and restrict management interfaces.",
      "IP address observed"
    ));
  }

  const domainMatches = uniqueMatches(text, "\\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\\.)+(?:[A-Za-z]{2,63})\\b", "gi");
  for (const domain of domainMatches.slice(0, 40)) {
    const ext = domain.split(".").pop().toLowerCase();
    if (nonDomainExtensions.has(ext)) continue;
    findings.push(createFinding(
      "Recon / Fingerprint",
      "INFO",
      domain,
      "Confirm the domain is intended for disclosure and review DNS exposure.",
      "Domain observed"
    ));
  }

  return findings;
}

function analyzeHeaders(text, headerMap) {
  const findings = [];
  const responseLike = /(?:^|\n)HTTP\/(?:1\.[01]|2|3)(?:\s|$)/i.test(text) ||
    headerMap.has("server") ||
    headerMap.has("content-type") ||
    headerMap.has("content-security-policy") ||
    headerMap.has("strict-transport-security") ||
    headerMap.has("x-frame-options") ||
    headerMap.has("x-content-type-options") ||
    headerMap.has("set-cookie");

  if (!responseLike) return findings;

  for (const rule of state.rules.securityHeaders) {
    const normalized = rule.name.toLowerCase();
    if (!headerMap.has(normalized)) {
      findings.push(createFinding(
        "Policy / Header Check",
        rule.severity,
        `Missing header: ${rule.name}`,
        rule.remediation,
        `${rule.name} missing`
      ));
    }
  }

  // Deep check: weak CSP
  for (const entry of headerMap.get("content-security-policy") || []) {
    const val = entry.value.toLowerCase();
    if (val.includes("'unsafe-inline'") || val.includes("'unsafe-eval'") || /(?:^|\s|\*)default-src\s+\*(?:;|\s|$)/.test(val)) {
      findings.push(createFinding(
        "Policy / Header Check",
        "MEDIUM",
        `Weak CSP: ${entry.value}`,
        "Remove 'unsafe-inline', 'unsafe-eval', and wildcard (*) sources; use nonces or hashes instead.",
        "Permissive Content-Security-Policy"
      ));
    }
  }

  // Deep check: weak HSTS
  for (const entry of headerMap.get("strict-transport-security") || []) {
    const ageMatch = /max-age\s*=\s*(\d+)/i.exec(entry.value);
    const maxAge = ageMatch ? Number(ageMatch[1]) : 0;
    if (maxAge < 31536000) {
      findings.push(createFinding(
        "Policy / Header Check",
        maxAge === 0 ? "MEDIUM" : "LOW",
        `Strict-Transport-Security: ${entry.value}`,
        "Set HSTS max-age to at least 31536000 (1 year) and consider includeSubDomains.",
        maxAge === 0 ? "HSTS effectively disabled" : "Short HSTS max-age"
      ));
    }
  }

  // Deep check: X-Frame-Options
  for (const entry of headerMap.get("x-frame-options") || []) {
    if (!/^(?:deny|sameorigin)$/i.test(entry.value)) {
      findings.push(createFinding(
        "Policy / Header Check",
        "LOW",
        `X-Frame-Options: ${entry.value}`,
        "Use DENY or SAMEORIGIN, or replace with CSP frame-ancestors.",
        "Weak X-Frame-Options"
      ));
    }
  }

  // Deep check: Set-Cookie flags
  for (const entry of headerMap.get("set-cookie") || []) {
    const missing = [];
    if (!/;\s*secure\b/i.test(entry.value)) missing.push("Secure");
    if (!/;\s*httponly\b/i.test(entry.value)) missing.push("HttpOnly");
    if (!/;\s*samesite=/i.test(entry.value)) missing.push("SameSite");
    if (missing.length > 0) {
      const cookieName = entry.value.split("=")[0].trim();
      findings.push(createFinding(
        "Policy / Header Check",
        missing.includes("Secure") ? "MEDIUM" : "LOW",
        `Set-Cookie (${cookieName}) missing: ${missing.join(", ")}`,
        "Add Secure, HttpOnly, and SameSite=Lax/Strict attributes to sensitive session cookies.",
        "Insecure cookie attributes"
      ));
    }
  }

  return findings;
}

function analyzeSecrets(text) {
  const findings = [];
  const seen = new Set();

  for (const rule of state.rules.secretRules) {
    let regex;
    try {
      regex = new RegExp(rule.pattern, rule.flags || "g");
    } catch {
      continue;
    }

    let match;
    while ((match = regex.exec(text)) !== null) {
      // Pick first non-empty capture group (supports alternation like quoted/unquoted passwords)
      const captured = match.slice(1).find(group => typeof group === "string" && group.length > 0);
      const rawSecret = captured || match[0];
      const dedupeKey = `${rule.id}:${rawSecret}`;

      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        const maskedFull = maskMatch(match[0], captured || match[0]);
        findings.push(createFinding(
          "Secret / Leak Detector",
          rule.severity,
          maskedFull.slice(0, 160),
          rule.remediation,
          rule.label
        ));
      }

      if (match[0].length === 0) regex.lastIndex += 1;
      if (!regex.global) break;
    }
  }
  return findings;
}

function calculateScore(findings) {
  const deductions = findings.reduce((sum, finding) => sum + (severityWeights[finding.severity] || 0), 0);
  return Math.max(0, 100 - deductions);
}

function assignIds(findings) {
  const rank = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
  findings.sort((a, b) => (rank[a.severity] ?? 9) - (rank[b.severity] ?? 9));
  findings.forEach((finding, index) => {
    finding.id = `SR-${String(index + 1).padStart(4, "0")}`;
  });
}

function runAnalysis() {
  const rawText = elements.input.value;
  if (!rawText.trim()) {
    setStatus("Paste a payload or load a file before running analysis.", "error");
    elements.input.focus();
    return;
  }
  if (!state.rules) {
    setStatus("Rules are unavailable. Serve this directory with an HTTP server.", "error");
    return;
  }

  const text = rawText.length > MAX_PAYLOAD_CHARS ? rawText.slice(0, MAX_PAYLOAD_CHARS) : rawText;
  const headerMap = extractHeaders(text);
  const findings = [
    ...analyzeSecrets(text),
    ...analyzeHeaders(text, headerMap),
    ...analyzeRecon(text, headerMap)
  ];

  assignIds(findings);
  state.findings = findings;
  state.reportMeta = {
    generatedAt: new Date().toISOString(),
    sourceLength: text.length,
    truncated: rawText.length > MAX_PAYLOAD_CHARS,
    rulesVersion: state.rules.version || "unknown"
  };

  renderDashboard();
  const suffix = state.reportMeta.truncated ? " (input truncated at 500,000 chars)" : "";
  setStatus(`Analysis complete: ${findings.length} finding(s) generated.${suffix}`, "success");
}

function renderDashboard() {
  const findings = state.findings;
  const score = calculateScore(findings);

  elements.totalCount.textContent = String(findings.length);
  elements.criticalHighCount.textContent = String(
    findings.filter(f => f.severity === "CRITICAL" || f.severity === "HIGH").length
  );
  elements.scoreValue.textContent = String(score);
  elements.scoreCard.classList.remove("score-warn", "score-bad");
  if (score < 50) elements.scoreCard.classList.add("score-bad");
  else if (score < 80) elements.scoreCard.classList.add("score-warn");

  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const labels = { CRITICAL: "CRIT", HIGH: "HIGH", MEDIUM: "MED", LOW: "LOW", INFO: "INFO" };
  elements.severityChips.replaceChildren();
  for (const sev of ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]) {
    const chip = document.createElement("button");
    chip.type = "button";
    chip.className = `chip ${sev}`;
    chip.dataset.severity = sev;
    chip.textContent = `${labels[sev]} ${counts[sev]}`;
    chip.addEventListener("click", () => {
      elements.severityFilter.value = elements.severityFilter.value === sev ? "ALL" : sev;
      renderFindings();
    });
    elements.severityChips.append(chip);
  }

  const categories = [...new Set(findings.map(f => f.category))].sort();
  const currentCategory = elements.categoryFilter.value;
  elements.categoryFilter.replaceChildren();
  const allOption = document.createElement("option");
  allOption.value = "ALL";
  allOption.textContent = "All categories";
  elements.categoryFilter.append(allOption);
  for (const category of categories) {
    const option = document.createElement("option");
    option.value = category;
    option.textContent = category;
    elements.categoryFilter.append(option);
  }
  if (categories.includes(currentCategory)) elements.categoryFilter.value = currentCategory;

  renderFindings();
}

function renderFindings() {
  const severity = elements.severityFilter.value;
  const category = elements.categoryFilter.value;
  const query = elements.searchFilter.value.trim().toLowerCase();

  const filtered = state.findings.filter(f => {
    if (severity !== "ALL" && f.severity !== severity) return false;
    if (category !== "ALL" && f.category !== category) return false;
    if (!query) return true;
    return (
      f.id.toLowerCase().includes(query) ||
      f.title.toLowerCase().includes(query) ||
      f.category.toLowerCase().includes(query) ||
      f.evidence.toLowerCase().includes(query) ||
      f.remediation.toLowerCase().includes(query)
    );
  });

  elements.findingsBody.replaceChildren();
  elements.emptyState.hidden = filtered.length !== 0;
  if (filtered.length === 0) {
    elements.emptyState.textContent = state.findings.length
      ? "No findings match the active search or filters."
      : "No findings yet. Paste a payload and run analysis.";
  }

  for (const finding of filtered) {
    const row = document.createElement("tr");

    const idCell = document.createElement("td");
    idCell.className = "finding-id";
    idCell.textContent = finding.id;

    const metaCell = document.createElement("td");
    const titleEl = document.createElement("div");
    titleEl.className = "finding-title";
    titleEl.textContent = finding.title || finding.category;
    const catEl = document.createElement("div");
    catEl.className = "finding-category";
    catEl.textContent = finding.category;
    metaCell.append(titleEl, catEl);

    const severityCell = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = `badge ${finding.severity}`;
    badge.textContent = finding.severity;
    severityCell.append(badge);

    const evidenceCell = document.createElement("td");
    const evidence = document.createElement("code");
    evidence.className = "evidence";
    evidence.textContent = finding.evidence;
    evidenceCell.append(evidence);

    const remediationCell = document.createElement("td");
    remediationCell.textContent = finding.remediation;

    row.append(idCell, metaCell, severityCell, evidenceCell, remediationCell);
    elements.findingsBody.append(row);
  }
}

function clearSession() {
  elements.input.value = "";
  elements.fileInput.value = "";
  elements.searchFilter.value = "";
  state.findings = [];
  state.reportMeta = null;
  elements.severityFilter.value = "ALL";
  elements.categoryFilter.replaceChildren();
  const allOption = document.createElement("option");
  allOption.value = "ALL";
  allOption.textContent = "All categories";
  elements.categoryFilter.append(allOption);
  renderDashboard();
  setStatus("In-memory session cleared.", "success");
  elements.input.focus();
}

function sanitizeMdCell(text) {
  return String(text)
    .replace(/\r?\n/g, " ")
    .replace(/\|/g, "\\|")
    .replace(/`/g, "'");
}

function buildMarkdownReport() {
  const lines = [
    "# SafeRecon Studio Audit",
    "",
    `- Generated: ${state.reportMeta.generatedAt}`,
    `- Rules version: ${state.reportMeta.rulesVersion}`,
    `- Posture score: ${calculateScore(state.findings)}/100`,
    `- Findings: ${state.findings.length}`,
    "",
    "| ID | Title | Category | Severity | Evidence | Remediation |",
    "|---|---|---|---|---|---|"
  ];
  for (const finding of state.findings) {
    lines.push(
      `| ${finding.id} | ${sanitizeMdCell(finding.title || finding.category)} | ${sanitizeMdCell(finding.category)} | ${finding.severity} | \`${sanitizeMdCell(finding.evidence)}\` | ${sanitizeMdCell(finding.remediation)} |`
    );
  }
  return lines.join("\n");
}

function downloadFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.append(anchor);
  anchor.click();
  anchor.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function exportJson() {
  if (!state.reportMeta) {
    setStatus("Run analysis before exporting a report.", "error");
    return;
  }
  const report = {
    project: "SafeRecon Studio",
    generatedAt: state.reportMeta.generatedAt,
    rulesVersion: state.reportMeta.rulesVersion,
    sourceLength: state.reportMeta.sourceLength,
    postureScore: calculateScore(state.findings),
    findings: state.findings
  };
  downloadFile("saferecon-audit.json", JSON.stringify(report, null, 2), "application/json");
  setStatus("JSON report downloaded.", "success");
}

function exportMarkdown() {
  if (!state.reportMeta) {
    setStatus("Run analysis before exporting a report.", "error");
    return;
  }
  downloadFile("saferecon-audit.md", buildMarkdownReport(), "text/markdown");
  setStatus("Markdown report downloaded.", "success");
}

async function copyMarkdown() {
  if (!state.reportMeta) {
    setStatus("Run analysis before copying a report.", "error");
    return;
  }
  try {
    await navigator.clipboard.writeText(buildMarkdownReport());
    setStatus("Markdown report copied to clipboard.", "success");
  } catch {
    setStatus("Clipboard copy was blocked by browser permissions. Use Export Markdown instead.", "error");
  }
}

function loadLocalFile(file) {
  if (!file) return;
  if (file.size > MAX_FILE_BYTES) {
    setStatus(`File exceeds 2 MB limit (${(file.size / 1024 / 1024).toFixed(1)} MB).`, "error");
    return;
  }
  const reader = new FileReader();
  reader.onload = () => {
    elements.input.value = String(reader.result || "");
    setStatus(`Loaded local file "${file.name}" (${file.size.toLocaleString()} bytes). Ready to analyze.`, "success");
  };
  reader.onerror = () => {
    setStatus(`Could not read "${file.name}".`, "error");
  };
  reader.readAsText(file);
}

elements.sampleButton.addEventListener("click", () => {
  elements.input.value = samplePayload;
  setStatus("Built-in sample payload loaded.", "success");
});
elements.analyzeButton.addEventListener("click", runAnalysis);
elements.clearButton.addEventListener("click", clearSession);
elements.searchFilter.addEventListener("input", renderFindings);
elements.severityFilter.addEventListener("change", renderFindings);
elements.categoryFilter.addEventListener("change", renderFindings);
elements.copyMdButton.addEventListener("click", copyMarkdown);
elements.exportJsonButton.addEventListener("click", exportJson);
elements.exportMdButton.addEventListener("click", exportMarkdown);

elements.input.addEventListener("keydown", event => {
  if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
    event.preventDefault();
    runAnalysis();
  }
});

elements.fileInput.addEventListener("change", event => {
  loadLocalFile(event.target.files?.[0]);
});

["dragenter", "dragover"].forEach(evtName => {
  elements.dropZone.addEventListener(evtName, event => {
    event.preventDefault();
    elements.dropZone.classList.add("drag-over");
  });
});
["dragleave", "drop"].forEach(evtName => {
  elements.dropZone.addEventListener(evtName, event => {
    event.preventDefault();
    elements.dropZone.classList.remove("drag-over");
  });
});
elements.dropZone.addEventListener("drop", event => {
  const file = event.dataTransfer?.files?.[0];
  loadLocalFile(file);
});

elements.analyzeButton.disabled = true;
loadRules();
