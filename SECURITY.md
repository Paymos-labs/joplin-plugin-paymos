# Security Policy — `joplin-plugin-paymos`

## Reporting a Vulnerability

Please report suspected security vulnerabilities privately to **support@paymos.io** (or via https://paymos.io/docs/overview). Do not open public GitHub issues for undisclosed security vulnerabilities.

## Security Architecture & Threat Model

### 1. Credential Least Privilege & Secure Storage
- **Payment Keys Only (`pk_live_*` / `pk_test_*`):** This plugin only invokes invoice endpoints (`POST /v1/invoices`, `GET /v1/invoices/{id}`) and unauthenticated server time (`GET /v1/time`). Payout keys (`rk_live_*` / `rk_test_*`), non-canonical secret prefixes (`rs_*`), and live/test environment mismatches are rejected fail-closed before any HTTP call.
- **Joplin Secure Settings:** `apiKey`, `apiSecret`, and `webhookSecret` are registered with `secure: true` so Joplin stores them in the operating system's native keychain/credential store rather than plaintext note content.
- **Zero Secret Leakage into Notes or Dialogs:** All error messages, status rows, and note updates pass through linear-time `redactSecrets()` and `scrubControlChars()`, covering raw, JSON-escaped, `\uXXXX`, `\u{...}`, `\xXX`, multi-level `\u005cu00XX`, `\/`, and URL/percent-encoded representations without ReDoS, Turkish `'İ'` index drift, or lone-surrogate `URIError`.

### 2. Transport & Anti-SSRF Controls
- **Strict Public HTTPS `apiBaseUrl`:** Defaults to `https://api.paymos.io`. Rejects cleartext `http://`, embedded userinfo (`@`), non-root paths, query strings, fragments, backslashes, non-ASCII characters, invalid/zero ports, loopback (`localhost`, `127.0.0.1`, `[::1]`), RFC 1918 private networks, CGNAT (`100.64.0.0/10`), cloud metadata/link-local (`169.254.0.0/16`), non-global/special-purpose IPv6, octal/hex/decimal integer IPv4 obfuscation, and internal suffixes (`.localhost`, `.local`, `.internal`, `.home.arpa`, `.localdomain`, `.lan`, `.arpa`).
- **Fail-Closed Redirect Refusal & Electron-Safe TLS 1.2+ Transport:** Uses Node's built-in `https.request` (enforcing `minVersion: "TLSv1.2"`, certificate validation, exact `User-Agent`, and zero auto-redirects) in Joplin Desktop's Electron runtime with Fetch (`redirect: "manual"`) fallback, rejecting all `3xx` and `opaqueredirect` responses so signed `Authorization` headers are never forwarded to another origin.
- **Bounded Streaming & Safe JSON Parsing:** Enforces a 10 MiB streaming response byte cap, attempt-wide `AbortController` timeouts, safe retries (`GET`/`HEAD`/`OPTIONS` on `5xx`/transient errors and `GET`/`HEAD`/`OPTIONS`/`POST` on `429` with bounded `Retry-After`), strict UTF-8 decoding, O(N) JSON nesting-depth caps (64), and prototype-pollution rejection (`__proto__`, `constructor`, `prototype`).

### 3. Dialog XSS & Markdown Note Injection Defense
- **Sanitized Webview Dialogs:** All dynamic values rendered into Joplin dialog HTML pass through `escapeHtml()` with zero inline `<script>` tags.
- **Safe Hosted Checkout URLs:** Returned `payment_url` values are validated via `validateSafePaymentUrl()` — requiring public `https://` on `paymos.io` / `*.paymos.io` without whitespace, control characters, quotes, angle brackets, backslashes, backticks, brackets, or parentheses (preventing `javascript:`, `data:`, phishing, and Markdown link breakout).
- **Escaped Markdown Content:** Untrusted titles, statuses, and metadata inserted into Joplin notes are stripped of control and Unicode `Cf` invisible/bidi format characters and escaped against Markdown syntax injection (`\`, `[`, `]`, `(`, `)`, `<`, `>`, `` ` ``, `*`, `_`, `~`, `|`, `#`, `!`).

### 4. Offline Webhook Integrity
- **100% Offline Web Crypto Verification:** `verifyPaymosWebhookSignature()` validates `X-Webhook-Signature: t={unix},v1={64-lower-hex}[,v1={64-lower-hex}]` strictly offline using constant-time `crypto.subtle.verify` across every `(secret, signature)` pair without short-circuiting, supporting dual-`v1=` secret rotation and configurable replay tolerance (`0..86400s`, default `300s`).
