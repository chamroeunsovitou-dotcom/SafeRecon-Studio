# SafeRecon Studio

A **100% client-side defensive security auditor** for triaging HTTP headers, cookies, server logs, configuration files, and source snippets directly in your browser. Zero backend, zero telemetry, zero network requests.

## Features

- **Secret & Leak Detection (with safe masking):** Detects private key headers, AWS access keys, GitHub tokens, Google API keys, Stripe keys, Slack tokens, Bearer tokens, JWTs, API keys, and quoted/unquoted passwords. Secrets are masked **before** rendering or exporting.
- **HTTP Policy & Cookie Audit:** Checks for missing security headers (`Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`), permissive CSP (`unsafe-inline`, `unsafe-eval`, `*`), weak/disabled HSTS, weak `X-Frame-Options`, and `Set-Cookie` attributes (`Secure`, `HttpOnly`, `SameSite`).
- **Recon / Fingerprint Analysis:** Extracts server fingerprints, technology versions, URLs/endpoints (filtering out version strings like `nginx/1.24.0` and MIME subtypes), IPs, and domains (filtering out common code/file extensions).
- **Local-Only Workflow:** Paste text, drag & drop a file, or click **Load File** (max 2 MB, processed via `FileReader`).
- **Search, Filter & Export:** Clickable severity chips, live search, category/severity filters, Copy Markdown, and Export JSON/Markdown.
- **Hardened Static App:** Ships with a strict `Content-Security-Policy` meta tag and `no-referrer` policy.

## Run Locally

```powershell
cd "D:\My tool\ai_output"
python -m http.server 8000
```

Open `http://localhost:8000` in your browser.

## Deploy for Free (GitHub Pages)

1. Push the contents of this folder to a GitHub repository.
2. Open **Settings → Pages**.
3. Under **Build and deployment**, set **Source** to **Deploy from a branch**.
4. Select `main` and `/ (root)`, then click **Save**.

Your site will be live at `https://<your-username>.github.io/<repo-name>/`.

## Push to GitHub

```powershell
git init
git add .
git commit -m "Initial release: SafeRecon Studio v2.0"
git branch -M main
git remote add origin https://github.com/<your-username>/<repo-name>.git
git push -u origin main
```

## Security Model

- All analysis runs inside the browser tab with no external API calls.
- DOM updates use `textContent` (no `innerHTML`), preventing XSS from pasted payloads.
- Do not paste production secrets into shared or untrusted computers; rotate any real credential detected by the scanner.
