# Paymos Crypto Payments for Joplin (`joplin-plugin-paymos`)

Official Joplin desktop plugin (`io.paymos.joplin`, v1.0.0) by **Paymos Labs** for creating Paymos crypto payment invoices, inserting hosted checkout links into Markdown notes, refreshing live invoice statuses in place, and verifying `X-Webhook-Signature` webhooks 100% offline — shipped as a self-contained `.jpl` bundle with **zero runtime dependencies**.

- **Paymos Platform:** https://paymos.io
- **Developer Documentation:** https://paymos.io/docs/overview
- **Webhooks Guide:** https://paymos.io/docs/webhooks
- **Supported Assets & Currencies:** https://paymos.io/docs/supported-currencies
- **Source Repository:** https://github.com/Paymos-labs/joplin-plugin-paymos
- **Support:** support@paymos.io
- **License:** MIT

## Supported Assets, Networks & Currencies

Paymos is a custodial crypto payment processor with a unified double-entry merchant balance per asset and a standard **1.0%** incoming processing fee (no Paymos withdrawal commission — standard network fee only):

- **4 stablecoins:** `USDT`, `USDC`, `USD1`, `DAI`
- **1 gold-backed asset:** `XAUT` *(gold-backed asset, tracked separately from stablecoins)*
- **13 mainnet deposit networks (canonical API wire codes):**
  `TRC20` (Tron), `ERC20` (Ethereum), `BEP20` (BNB Smart Chain), `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`
- **11 mainnet withdrawal networks:** `NEAR` and `SUI` are deposit-only.
- **45 ISO-4217 fiat invoicing currencies:** `USD`, `EUR`, `GBP`, `CHF`, `CAD`, `AUD`, `NZD`, `JPY`, `PLN`, `CZK`, `DKK`, `SEK`, `NOK`, `HUF`, `RUB`, `UAH`, `GEL`, `CNY`, `HKD`, `KRW`, `INR`, `IDR`, `MYR`, `PHP`, `THB`, `VND`, `PKR`, `SGD`, `BRL`, `MXN`, `ARS`, `CLP`, `TRY`, `AED`, `ILS`, `NGN`, `ZAR`, `BDT`, `BHD`, `BMD`, `KWD`, `LKR`, `MMK`, `SAR`, `TWD`
- **Single canonical API origin:** `https://api.paymos.io` (shared by Sandbox `pk_test_*` and Live `pk_live_*` keys)

## Installation

### From the Joplin Plugin Repository

1. Open Joplin Desktop (`>= 2.8`).
2. Go to **Tools → Options → Plugins** (macOS: **Joplin → Settings → Plugins**).
3. Search for **Paymos Crypto Payments** (`io.paymos.joplin`) and click **Install**.
4. Restart Joplin and open **Tools → Options → Paymos** to configure your credentials.

### Manual `.jpl` Installation

1. Download `io.paymos.joplin.jpl` from the [GitHub Releases](https://github.com/Paymos-labs/joplin-plugin-paymos/releases) or npm package (`publish/io.paymos.joplin.jpl`).
2. In Joplin Desktop, open **Tools → Options → Plugins → Manage your plugins → Install from file** and select `io.paymos.joplin.jpl`.

## Configuration (`Tools → Options → Paymos`)

| Setting | Storage | Description |
|---|---|---|
| **Paymos Payment API Key** (`apiKey`) | `secure: true` (OS keychain) | Payment key starting with `pk_live_*` (Production) or `pk_test_*` (Sandbox). Payout keys (`rk_*`) are explicitly rejected. |
| **Paymos API Signing Secret** (`apiSecret`) | `secure: true` (OS keychain) | HMAC-SHA256 signing secret (`sk_live_*` or `sk_test_*`) matching your Payment API key environment. |
| **Paymos Webhook Secret** (`webhookSecret`) | `secure: true` (OS keychain) | Optional `whsec_*` signing secret for 100% offline `X-Webhook-Signature` verification. |
| **Default Project ID** (`projectId`) | Standard setting | Default `prj_*` project identifier prefilled in the invoice dialog. |
| **Default Invoice Currency** (`defaultCurrency`) | Standard setting | Default currency (`USD`) from the 45 supported ISO-4217 fiat currencies, 4 stablecoins, or gold-backed `XAUT`. |
| **Paymos API Base URL** (`apiBaseUrl`) | Advanced setting | Canonical API origin (default `https://api.paymos.io`). Strictly enforced as a public `https://` root origin. |

## Commands (`Tools → Paymos`)

| Command | ID | Description |
|---|---|---|
| **Create Crypto Invoice** | `paymos.createInvoice` | Opens a sanitized dialog to enter amount, currency, optional crypto deposit network, project ID, title, and order ID; calls `POST /v1/invoices` with canonical HMAC-SHA256 signing; validates the returned `https://` Paymos checkout URL; and inserts a formatted Markdown payment block with `<!-- paymos:invoice:inv_... -->` markers into the active note. Also available on the Editor Toolbar. |
| **Refresh Invoice Statuses in Note** | `paymos.refreshNoteInvoices` | Scans the active note for `<!-- paymos:invoice:inv_... -->` markers, fetches live statuses via `GET /v1/invoices/{id}`, updates inline blocks in place, and writes/updates a sanitized Markdown status table. |
| **Verify Webhook Signature (Offline)** | `paymos.verifyWebhookOffline` | Opens a dialog to paste a raw webhook JSON payload and `X-Webhook-Signature` header (`t={unix},v1={hex}[,v1={hex}]`), verifying HMAC-SHA256 with dual-`v1=` rotation, constant-time Web Crypto `crypto.subtle.verify`, and configurable replay tolerance completely offline without transmitting secrets over any network. |
| **Check API Server Time** | `paymos.checkServerTime` | Queries `GET /v1/time` (unauthenticated) to verify API reachability and check local clock skew for HMAC request signing. |

## Example Inserted Markdown Block

```markdown
<!-- paymos:invoice:inv_74BPZFhr9qy9Uz2fbRkdJX -->
**Paymos Invoice** (`inv_74BPZFhr9qy9Uz2fbRkdJX`) — **47.00 USD** — Consulting Milestone — Status: `awaiting_client`
[Pay 47.00 USD via Paymos](https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX)
<!-- /paymos:invoice:inv_74BPZFhr9qy9Uz2fbRkdJX -->
```

## Security Architecture

- **Payment keys only (`pk_live_*` / `pk_test_*`):** Rejects Payout keys (`rk_*`), wrong secret prefixes (`rs_*`), and `test`/`live` credential mismatches fail-closed before any network call.
- **OS keychain storage:** `apiKey`, `apiSecret`, and `webhookSecret` are registered with `secure: true` in Joplin's settings API and are never written into notes or dialog outputs.
- **Canonical Web Crypto HMAC-SHA256 signing:** Signs every authenticated request with `Authorization: HMAC-SHA256 {api_key}:{base64_sig}` and `X-Request-Timestamp: {unix_seconds}` using pure Web Crypto (`crypto.subtle`) with empty-string body hashes for body-less requests.
- **Strict transport & anti-SSRF hardening:** Public `https://`-only `apiBaseUrl` validation (rejecting `http://`, loopback, RFC 1918, CGNAT, cloud metadata `169.254.169.254`, non-global IPv6, userinfo, and internal suffixes), `redirect: "manual"` fail-closed refusal of all `3xx` responses, 10 MiB streaming response size cap, attempt-wide timeout, and O(N) nesting-depth + prototype-pollution-safe JSON parsing.
- **XSS & Markdown injection defense:** Dialog HTML escapes all dynamic values; note blocks escape Markdown metacharacters, strip invisible Unicode format/control characters, and validate `payment_url` strictly as a clean `https://` Paymos checkout URL.
- **Linear-time secret redaction:** All error messages and UI outputs scrub `pk_*`, `rk_*`, `sk_*`, `whsec_*`, and `HMAC-SHA256 ...` across raw, JSON-escaped, Unicode/hex-escaped, and percent-encoded forms in O(N) time.

See [SECURITY.md](SECURITY.md) for full details and vulnerability reporting.

## Development & Building Locally

```bash
npm ci
npm run build      # Bundles dist/index.js and creates publish/io.paymos.joplin.jpl + .json
npm run typecheck  # Strict TypeScript check
npm test           # Vitest unit, conformance, security, mock Joplin, and .jpl package suite
```
