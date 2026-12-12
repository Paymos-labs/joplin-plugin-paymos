import {
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_STABLECOINS,
} from "./constants.js";
import { redactSecrets, scrubControlChars } from "./errors.js";
import { escapeHtml } from "./markdown.js";

const UNICODE_FORMAT_RE = /\p{Cf}/gu;
const MAX_DIALOG_VALUE_LENGTH = 1_000;

const BASE_DIALOG_STYLE = `
<style>
  .paymos-dialog {
    font-family: var(--joplin-font-family, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif);
    color: var(--joplin-color, #222);
    font-size: 13px;
    line-height: 1.45;
    min-width: 380px;
    padding: 4px 2px;
  }
  .paymos-dialog h2 {
    margin: 0 0 8px 0;
    font-size: 16px;
    font-weight: 600;
  }
  .paymos-dialog p.paymos-hint {
    margin: 0 0 12px 0;
    opacity: 0.8;
    font-size: 12px;
  }
  .paymos-field {
    margin-bottom: 10px;
  }
  .paymos-field label {
    display: block;
    font-weight: 600;
    margin-bottom: 4px;
    font-size: 12px;
  }
  .paymos-field input,
  .paymos-field select,
  .paymos-field textarea {
    width: 100%;
    box-sizing: border-box;
    padding: 6px 8px;
    border: 1px solid var(--joplin-divider-color, #ccc);
    border-radius: 4px;
    background: var(--joplin-background-color, #fff);
    color: var(--joplin-color, #222);
    font-size: 13px;
  }
  .paymos-field textarea {
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    min-height: 96px;
    resize: vertical;
  }
  .paymos-badge-ok {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    background: #166534;
    color: #fff;
    font-weight: 600;
    font-size: 12px;
  }
  .paymos-badge-err {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    background: #991b1b;
    color: #fff;
    font-weight: 600;
    font-size: 12px;
  }
  .paymos-table {
    width: 100%;
    border-collapse: collapse;
    margin-top: 10px;
    font-size: 12px;
  }
  .paymos-table th,
  .paymos-table td {
    text-align: left;
    padding: 5px 6px;
    border-bottom: 1px solid var(--joplin-divider-color, #ddd);
    word-break: break-word;
  }
  .paymos-table th {
    width: 38%;
    font-weight: 600;
    opacity: 0.85;
  }
</style>`;

const NETWORK_LABELS: Readonly<Record<string, string>> = {
  TRC20: "TRC20 (Tron)",
  ERC20: "ERC20 (Ethereum)",
  BEP20: "BEP20 (BNB Smart Chain)",
  POLYGON: "POLYGON",
  ARBITRUM: "ARBITRUM",
  OPTIMISM: "OPTIMISM",
  BASE: "BASE",
  TON: "TON",
  AVAX: "AVAX",
  SOL: "SOL",
  NEAR: "NEAR (Deposit only)",
  SUI: "SUI (Deposit only)",
  PLASMA: "PLASMA",
};

function sanitizeDialogText(value: string, secrets: readonly string[] = []): string {
  const cleaned = scrubControlChars(redactSecrets(value, secrets)).replace(UNICODE_FORMAT_RE, "");
  const bounded =
    cleaned.length > MAX_DIALOG_VALUE_LENGTH
      ? `${cleaned.slice(0, MAX_DIALOG_VALUE_LENGTH - 3)}...`
      : cleaned;
  return escapeHtml(bounded);
}

export interface CreateInvoiceDialogOptions {
  readonly defaultCurrency: string;
  readonly defaultProjectId: string;
  readonly isTestMode: boolean;
}

export function buildCreateInvoiceDialogHtml(options: CreateInvoiceDialogOptions): string {
  const selectedCurrency = options.defaultCurrency.trim().toUpperCase() || "USD";
  const safeProjectId = sanitizeDialogText(options.defaultProjectId);
  const modeNote = options.isTestMode
    ? "Sandbox mode (pk_test_*) — test invoices only."
    : "Live mode (pk_live_*) — creates real Paymos hosted checkout invoices.";

  const renderOptions = (items: readonly string[]): string =>
    items
      .map((code) => {
        const safeCode = sanitizeDialogText(code);
        const sel = code === selectedCurrency ? " selected" : "";
        return `<option value="${safeCode}"${sel}>${safeCode}</option>`;
      })
      .join("");

  const networkOptions = [
    `<option value="">Auto (customer selects on hosted checkout)</option>`,
    ...PAYMOS_DEPOSIT_NETWORKS.map((net) => {
      const safeNet = sanitizeDialogText(net);
      const safeLabel = sanitizeDialogText(NETWORK_LABELS[net] ?? net);
      return `<option value="${safeNet}">${safeLabel}</option>`;
    }),
  ].join("");

  return `${BASE_DIALOG_STYLE}
<div class="paymos-dialog">
  <h2>Create Paymos Crypto Invoice</h2>
  <p class="paymos-hint">${sanitizeDialogText(modeNote)}</p>
  <form name="paymosInvoice">
    <div class="paymos-field">
      <label for="paymos-amount">Amount</label>
      <input id="paymos-amount" name="amount" type="text" placeholder="47.00" required />
    </div>
    <div class="paymos-field">
      <label for="paymos-currency">Currency (45 Fiat / 4 Stablecoins / Gold-Backed XAUT)</label>
      <select id="paymos-currency" name="currency">
        <optgroup label="Fiat Currencies (45)">${renderOptions(PAYMOS_FIAT_CURRENCIES)}</optgroup>
        <optgroup label="Stablecoins (4)">${renderOptions(PAYMOS_STABLECOINS)}</optgroup>
        <optgroup label="Gold-Backed Asset (1)">${renderOptions(PAYMOS_GOLD_BACKED_ASSETS)}</optgroup>
      </select>
    </div>
    <div class="paymos-field">
      <label for="paymos-network">Deposit Network (optional, crypto-priced invoices only)</label>
      <select id="paymos-network" name="network">${networkOptions}</select>
    </div>
    <div class="paymos-field">
      <label for="paymos-project-id">Project ID (prj_...)</label>
      <input id="paymos-project-id" name="projectId" type="text" value="${safeProjectId}" placeholder="prj_..." required />
    </div>
    <div class="paymos-field">
      <label for="paymos-title">Title / Line Item (optional)</label>
      <input id="paymos-title" name="title" type="text" placeholder="Consulting Milestone" />
    </div>
    <div class="paymos-field">
      <label for="paymos-order-id">External Order ID (optional, auto-generated if empty)</label>
      <input id="paymos-order-id" name="externalOrderId" type="text" placeholder="INV-2026-001" />
    </div>
  </form>
</div>`;
}

export function buildVerifyWebhookDialogHtml(hasSavedSecret: boolean): string {
  const secretHint = hasSavedSecret
    ? "Leave blank to use saved Webhook Secret setting, or enter whsec_* (comma-separated for rotation)."
    : "Enter your whsec_* signing secret (comma-separated for rotation). Verified 100% offline.";

  return `${BASE_DIALOG_STYLE}
<div class="paymos-dialog">
  <h2>Verify Paymos Webhook Signature (Offline)</h2>
  <p class="paymos-hint">Runs completely offline with Web Crypto constant-time HMAC-SHA256 verification. No secrets are transmitted over any network.</p>
  <form name="paymosWebhook">
    <div class="paymos-field">
      <label for="paymos-wh-sig">X-Webhook-Signature Header</label>
      <input id="paymos-wh-sig" name="signatureHeader" type="text" placeholder="t=1700000000,v1=..." required />
    </div>
    <div class="paymos-field">
      <label for="paymos-wh-body">Raw JSON Webhook Payload (exact bytes)</label>
      <textarea id="paymos-wh-body" name="rawBody" placeholder='{"event_id":"evt_...","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{}}' required></textarea>
    </div>
    <div class="paymos-field">
      <label for="paymos-wh-secret">Primary Webhook Secret (optional override)</label>
      <input id="paymos-wh-secret" name="secretOverride" type="password" autocomplete="off" placeholder="${sanitizeDialogText(secretHint)}" />
    </div>
    <div class="paymos-field">
      <label for="paymos-wh-secret-secondary">Secondary Rotation Secret (optional)</label>
      <input id="paymos-wh-secret-secondary" name="secondarySecretOverride" type="password" autocomplete="off" placeholder="Optional second whsec_* secret for zero-downtime key rotation" />
    </div>
    <div class="paymos-field">
      <label for="paymos-wh-tolerance">Replay Tolerance (seconds, 0..86400)</label>
      <input id="paymos-wh-tolerance" name="toleranceSeconds" type="text" value="300" />
    </div>
  </form>
</div>`;
}

export interface ResultDialogRow {
  readonly label: string;
  readonly value: string;
}

export interface ResultDialogOptions {
  readonly title: string;
  readonly ok: boolean;
  readonly statusLabel: string;
  readonly rows: readonly ResultDialogRow[];
  readonly note?: string | undefined;
  readonly secrets?: readonly string[] | undefined;
}

export function buildResultDialogHtml(options: ResultDialogOptions): string {
  const secrets = options.secrets ?? [];
  const safeTitle = sanitizeDialogText(options.title, secrets);
  const safeStatus = sanitizeDialogText(options.statusLabel, secrets);
  const badgeClass = options.ok ? "paymos-badge-ok" : "paymos-badge-err";

  const rowsHtml = options.rows
    .map((row) => {
      const k = sanitizeDialogText(row.label, secrets);
      const v = sanitizeDialogText(row.value, secrets);
      return `<tr><th>${k}</th><td>${v}</td></tr>`;
    })
    .join("");

  const noteHtml = options.note
    ? `<p class="paymos-hint" style="margin-top:10px;">${sanitizeDialogText(options.note, secrets)}</p>`
    : "";

  return `${BASE_DIALOG_STYLE}
<div class="paymos-dialog">
  <h2>${safeTitle}</h2>
  <div><span class="${badgeClass}">${safeStatus}</span></div>
  <table class="paymos-table"><tbody>${rowsHtml}</tbody></table>
  ${noteHtml}
</div>`;
}
