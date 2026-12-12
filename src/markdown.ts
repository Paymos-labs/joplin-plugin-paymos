import {
  isPrivateOrReservedHostname,
  isValidApiBaseUrl,
  validateInvoiceId,
  type PaymosInvoiceWire,
} from "./client.js";
import { redactSecrets, scrubControlChars, toAsciiLowerCase } from "./errors.js";
import { isWellFormedUtf8String } from "./utf8.js";

const UNSAFE_PAYMENT_URL_CHAR_RE = /[^\x21-\x7e]|["'<>\\`{}()[\]]/;
const CANONICAL_PORT_RE = /^[1-9]\d{0,4}$/;
const INVOICE_MARKER_RE = /<!--\s*paymos:invoice:(inv_[A-Za-z0-9_-]{1,96})\s*-->/g;
const INVOICE_BLOCK_TOKEN_RE = /<!--\s*(\/?)paymos:invoice:(inv_[A-Za-z0-9_-]{1,96})\s*-->/g;
const STATUS_SUMMARY_TOKEN_RE = /<!--\s*paymos:status-summary:(start|end)\s*-->/g;
const UNICODE_FORMAT_RE = /\p{Cf}/gu;
const MARKDOWN_ESCAPE_RE = /([\\[\]()<>`*_~|#!@])/g;
const SAFE_STATUS_TOKEN_RE = /^[a-z0-9_]{1,40}$/;

export const STATUS_SUMMARY_START = "<!-- paymos:status-summary:start -->";
export const STATUS_SUMMARY_END = "<!-- paymos:status-summary:end -->";
export const MAX_NOTE_INVOICES_PER_REFRESH = 50;

export interface ValidatePaymentUrlOptions {
  /**
   * When `false` (default), restricts checkout URLs to `paymos.io` and `*.paymos.io`
   * (e.g. `https://pay.paymos.io/i/inv_...`) to prevent phishing link injection.
   */
  readonly allowExternalPublicHttps?: boolean | undefined;
}

export interface FormatInvoiceMarkdownOptions {
  readonly title?: string | undefined;
  readonly allowExternalPublicHttps?: boolean | undefined;
  readonly secrets?: readonly string[] | undefined;
}

/**
 * Escapes HTML special characters for safe insertion into Joplin dialog webviews.
 */
export function escapeHtml(value: string): string {
  if (typeof value !== "string" || value.length === 0) return "";
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;")
    .replace(/`/g, "&#96;");
}

/**
 * Formats a string as a CommonMark §6.1 inline code span using a backtick fence strictly
 * longer than any contiguous backtick run inside `content`, with space padding if needed.
 */
export function formatMarkdownCodeSpan(content: string): string {
  const cleaned = scrubControlChars(content).replace(UNICODE_FORMAT_RE, "");
  let maxRun = 0;
  let currentRun = 0;
  for (let i = 0; i < cleaned.length; i += 1) {
    if (cleaned.charCodeAt(i) === 0x60) {
      currentRun += 1;
      if (currentRun > maxRun) maxRun = currentRun;
    } else {
      currentRun = 0;
    }
  }
  const fence = "`".repeat(maxRun + 1);
  if (cleaned.length === 0) {
    return `${fence} ${fence}`;
  }
  const needsPadding =
    cleaned.startsWith("`") ||
    cleaned.endsWith("`") ||
    (cleaned.startsWith(" ") && cleaned.endsWith(" ") && cleaned.trim().length > 0);
  return needsPadding ? `${fence} ${cleaned} ${fence}` : `${fence}${cleaned}${fence}`;
}

/**
 * Restricts invoice status values to canonical lowercase status tokens (`[a-z0-9_]{1,40}`),
 * falling back to `"unknown"` on unexpected or adversarial input.
 */
export function sanitizeInvoiceStatus(status: unknown): string {
  if (typeof status !== "string") return "unknown";
  const normalized = toAsciiLowerCase(scrubControlChars(status).replace(UNICODE_FORMAT_RE, ""));
  return SAFE_STATUS_TOKEN_RE.test(normalized) ? normalized : "unknown";
}

/**
 * Strips invisible Unicode format/bidi characters, control chars, redacts secrets,
 * escapes Markdown metacharacters, and neutralizes `markdown-it` / `linkify-it` autolinks
 * (`://`, `//`, `mailto:`, bare `www.`/domain TLDs, and `@` emails) while keeping numeric
 * decimals like `47.00` intact.
 */
export function escapeMarkdownText(value: unknown, secrets: readonly string[] = []): string {
  if (value === null || value === undefined) return "";
  const raw = typeof value === "string" ? value : String(value);
  const cleaned = scrubControlChars(redactSecrets(raw, secrets))
    .replace(UNICODE_FORMAT_RE, "")
    .trim();
  if (cleaned.length === 0) return "";
  return cleaned
    .replace(MARKDOWN_ESCAPE_RE, "\\$1")
    .replace(/:\/\//g, "\\:\\/\\/")
    .replace(/\/\//g, "\\/\\/")
    .replace(/\b(mailto):/gi, "$1\\:")
    .replace(/(?<=[\p{L}\p{N}_-])\.(?=\p{L})/gu, "\\.");
}

export function escapeMarkdownTableCell(value: unknown, secrets: readonly string[] = []): string {
  return escapeMarkdownText(value, secrets).replace(/\s+/g, " ").trim() || "—";
}

export function isPaymosCheckoutHostname(hostname: string): boolean {
  const lower = toAsciiLowerCase(hostname);
  return lower === "paymos.io" || lower.endsWith(".paymos.io");
}

/**
 * Strictly validates a hosted checkout `payment_url` against XSS (`javascript:`, `data:`),
 * Markdown link breakout (`()`, `[]`, whitespace), percent-encoded/octal host spoofing,
 * SSRF (private/loopback/metadata IPs), userinfo spoofing (`@`), and untrusted phishing domains
 * (defaults to `paymos.io` / `*.paymos.io`).
 */
export function validateSafePaymentUrl(
  url: unknown,
  options: ValidatePaymentUrlOptions = {},
): string | null {
  if (typeof url !== "string") return null;
  const cleaned = url.trim();
  if (cleaned.length === 0 || cleaned.length > 2_048) return null;
  if (!isWellFormedUtf8String(cleaned)) return null;
  if (UNSAFE_PAYMENT_URL_CHAR_RE.test(cleaned)) return null;
  if (toAsciiLowerCase(cleaned.slice(0, 8)) !== "https://") return null;

  const afterScheme = cleaned.slice(8);
  const authorityEnd = afterScheme.search(/[/?#]/);
  const rawAuthority = authorityEnd === -1 ? afterScheme : afterScheme.slice(0, authorityEnd);
  if (rawAuthority.length === 0 || rawAuthority.includes("@")) return null;

  let rawHost: string;
  let rawPort: string | undefined;
  if (rawAuthority.startsWith("[")) {
    const closeIdx = rawAuthority.indexOf("]");
    if (closeIdx === -1) return null;
    rawHost = rawAuthority.slice(0, closeIdx + 1);
    const afterBracket = rawAuthority.slice(closeIdx + 1);
    if (afterBracket.length > 0) {
      if (!afterBracket.startsWith(":")) return null;
      rawPort = afterBracket.slice(1);
    }
  } else {
    const colonIdx = rawAuthority.indexOf(":");
    if (colonIdx !== -1) {
      if (rawAuthority.indexOf(":", colonIdx + 1) !== -1) return null;
      rawHost = rawAuthority.slice(0, colonIdx);
      rawPort = rawAuthority.slice(colonIdx + 1);
    } else {
      rawHost = rawAuthority;
    }
  }

  if (rawHost.length === 0 || rawHost.includes("%")) return null;

  if (rawPort !== undefined) {
    if (!CANONICAL_PORT_RE.test(rawPort)) return null;
    const portNum = Number(rawPort);
    if (!Number.isSafeInteger(portNum) || portNum < 1 || portNum > 65_535) return null;
  }

  let parsed: URL;
  try {
    parsed = new URL(cleaned);
  } catch {
    return null;
  }

  if (parsed.protocol !== "https:") return null;
  if (parsed.username !== "" || parsed.password !== "") return null;
  const rawHostLower = toAsciiLowerCase(rawHost);
  const host = toAsciiLowerCase(parsed.hostname);
  if (host.length === 0 || host.includes("%")) return null;

  // Enforce strict raw-vs-parsed host equality for non-IPv6 hosts so percent-encoded
  // hostnames (e.g. `pay%2epaymos.io`) and octal/decimal IPv4 canonicalizations are rejected.
  if (!rawHostLower.startsWith("[") && rawHostLower !== host) {
    return null;
  }

  const hostForCheck = rawHostLower.startsWith("[")
    ? host.startsWith("[")
      ? host
      : `[${host}]`
    : host;
  if (isPrivateOrReservedHostname(hostForCheck)) return null;

  const rawOrigin = rawPort ? `https://${rawHostLower}:${rawPort}` : `https://${rawHostLower}`;
  if (!isValidApiBaseUrl(rawOrigin)) return null;

  if (options.allowExternalPublicHttps !== true && !isPaymosCheckoutHostname(host)) {
    return null;
  }

  return cleaned;
}

function getInvoiceAmountAndCurrency(invoice: PaymosInvoiceWire): {
  readonly amount: string;
  readonly currency: string;
} {
  const amount =
    typeof invoice.order?.amount === "string" && invoice.order.amount.trim() !== ""
      ? invoice.order.amount.trim()
      : typeof invoice.payment?.expected === "string" && invoice.payment.expected.trim() !== ""
        ? invoice.payment.expected.trim()
        : "";
  const currency =
    typeof invoice.order?.currency === "string" && invoice.order.currency.trim() !== ""
      ? invoice.order.currency.trim()
      : typeof invoice.payment?.currency === "string" && invoice.payment.currency.trim() !== ""
        ? invoice.payment.currency.trim()
        : "";
  return { amount, currency };
}

function getInvoiceNetwork(invoice: PaymosInvoiceWire): string {
  if (typeof invoice.payment?.network === "string" && invoice.payment.network.trim() !== "") {
    return invoice.payment.network.trim();
  }
  if (typeof invoice.order?.network === "string" && invoice.order.network.trim() !== "") {
    return invoice.order.network.trim();
  }
  return "";
}

function getInvoiceTitle(invoice: PaymosInvoiceWire, explicitTitle?: string): string {
  if (typeof explicitTitle === "string" && explicitTitle.trim() !== "") {
    return explicitTitle.trim();
  }
  const firstProduct = invoice.order?.products?.[0];
  if (firstProduct && typeof firstProduct.title === "string" && firstProduct.title.trim() !== "") {
    return firstProduct.title.trim();
  }
  return "";
}

export function buildInvoiceOpenMarker(invoiceId: string): string {
  const validId = validateInvoiceId(invoiceId);
  return `<!-- paymos:invoice:${validId} -->`;
}

export function buildInvoiceCloseMarker(invoiceId: string): string {
  const validId = validateInvoiceId(invoiceId);
  return `<!-- /paymos:invoice:${validId} -->`;
}

/**
 * Formats a Paymos invoice into a sanitized, Markdown-injection-safe note block
 * with machine-readable `<!-- paymos:invoice:inv_... -->` markers for later status refreshes.
 */
export function formatInvoiceMarkdownBlock(
  invoice: PaymosInvoiceWire,
  options: FormatInvoiceMarkdownOptions = {},
): string {
  const secrets = options.secrets ?? [];
  const invoiceId = validateInvoiceId(invoice.invoice_id);
  const safeUrl = validateSafePaymentUrl(invoice.payment_url, {
    allowExternalPublicHttps: options.allowExternalPublicHttps,
  });
  if (!safeUrl) {
    throw new Error(
      "Paymos API returned an invalid or unsafe payment_url; refusing to insert link into note.",
    );
  }

  const { amount, currency } = getInvoiceAmountAndCurrency(invoice);
  const network = getInvoiceNetwork(invoice);
  const title = getInvoiceTitle(invoice, options.title);
  const safeAmount = escapeMarkdownText(amount, secrets);
  const safeCurrency = escapeMarkdownText(currency, secrets);
  const safeStatus = sanitizeInvoiceStatus(invoice.status);
  const safeNetwork = escapeMarkdownText(network, secrets);
  const safeTitle = escapeMarkdownText(title, secrets);
  const modeTag = invoice.is_test === true ? " \\[Sandbox\\]" : "";

  const amountDisplay =
    safeAmount && safeCurrency
      ? `${safeAmount} ${safeCurrency}`
      : safeAmount || safeCurrency || "";

  const headerParts = [
    `**Paymos Invoice**${modeTag}`,
    `(${formatMarkdownCodeSpan(invoiceId)})`,
  ];
  if (amountDisplay) {
    headerParts.push(`— **${amountDisplay}**`);
  }
  if (safeNetwork) {
    headerParts.push(`(${safeNetwork})`);
  }
  if (safeTitle) {
    headerParts.push(`— ${safeTitle}`);
  }
  headerParts.push(`— Status: ${formatMarkdownCodeSpan(safeStatus)}`);

  const linkLabel = amountDisplay ? `Pay ${amountDisplay} via Paymos` : "Pay via Paymos";

  return [
    buildInvoiceOpenMarker(invoiceId),
    headerParts.join(" "),
    `[${linkLabel}](${safeUrl})`,
    buildInvoiceCloseMarker(invoiceId),
  ].join("\n");
}

/**
 * Extracts unique valid Paymos invoice IDs (`inv_*`) referenced by `<!-- paymos:invoice:... -->`
 * markers in a Joplin Markdown note, bounded by `maxIds`.
 */
export function extractInvoiceIdsFromNote(
  markdown: string,
  maxIds = MAX_NOTE_INVOICES_PER_REFRESH,
): string[] {
  if (typeof markdown !== "string" || markdown.length === 0) {
    return [];
  }
  const seen = new Set<string>();
  const ordered: string[] = [];
  INVOICE_MARKER_RE.lastIndex = 0;
  for (
    let match = INVOICE_MARKER_RE.exec(markdown);
    match !== null;
    match = INVOICE_MARKER_RE.exec(markdown)
  ) {
    const id = match[1]!;
    if (!seen.has(id)) {
      seen.add(id);
      ordered.push(id);
      if (ordered.length >= maxIds) {
        break;
      }
    }
  }
  return ordered;
}

/**
 * Renders a sanitized Markdown status summary table for one or more validated invoices.
 */
export function renderInvoiceStatusTable(
  invoices: readonly PaymosInvoiceWire[],
  options: {
    readonly allowExternalPublicHttps?: boolean | undefined;
    readonly secrets?: readonly string[] | undefined;
  } = {},
): string {
  const secrets = options.secrets ?? [];
  const rows: string[] = [
    STATUS_SUMMARY_START,
    "### Paymos Invoice Statuses",
    "",
    "| Invoice ID | Amount | Network | Status | Mode | Checkout |",
    "| --- | --- | --- | --- | --- | --- |",
  ];

  for (const invoice of invoices) {
    const invoiceId = validateInvoiceId(invoice.invoice_id);
    const { amount, currency } = getInvoiceAmountAndCurrency(invoice);
    const amountCell = escapeMarkdownTableCell(
      amount && currency ? `${amount} ${currency}` : amount || currency || "—",
      secrets,
    );
    const networkCell = escapeMarkdownTableCell(getInvoiceNetwork(invoice) || "Auto", secrets);
    const statusCell = formatMarkdownCodeSpan(sanitizeInvoiceStatus(invoice.status));
    const modeCell = invoice.is_test === true ? "Sandbox" : "Live";
    const safeUrl = validateSafePaymentUrl(invoice.payment_url, {
      allowExternalPublicHttps: options.allowExternalPublicHttps,
    });
    const linkCell = safeUrl ? `[Checkout](${safeUrl})` : "—";

    rows.push(
      `| ${formatMarkdownCodeSpan(invoiceId)} | ${amountCell} | ${networkCell} | ${statusCell} | ${modeCell} | ${linkCell} |`,
    );
  }

  rows.push(STATUS_SUMMARY_END);
  return rows.join("\n");
}

interface ReplacementSpan {
  readonly start: number;
  readonly end: number;
  readonly replacement: string;
}

function applyNonOverlappingReplacements(text: string, spans: readonly ReplacementSpan[]): string {
  if (spans.length === 0) return text;
  const sorted = [...spans].sort((a, b) => a.start - b.start);
  let out = "";
  let cursor = 0;
  for (const span of sorted) {
    if (span.start < cursor) continue;
    out += text.slice(cursor, span.start) + span.replacement;
    cursor = span.end;
  }
  out += text.slice(cursor);
  return out;
}

/**
 * Updates all valid inline Paymos invoice blocks (including duplicates and flexible-whitespace
 * markers) without ever deleting text after an unclosed open marker, then inserts or replaces
 * the bounded Paymos status summary table safely.
 */
export function updateNoteInvoiceStatuses(
  markdown: string,
  invoices: readonly PaymosInvoiceWire[],
  options: {
    readonly allowExternalPublicHttps?: boolean | undefined;
    readonly secrets?: readonly string[] | undefined;
  } = {},
): string {
  const validInvoices: PaymosInvoiceWire[] = [];
  const replacementById = new Map<string, string>();

  for (const invoice of invoices) {
    let invoiceId: string;
    try {
      invoiceId = validateInvoiceId(invoice.invoice_id);
    } catch {
      continue;
    }
    validInvoices.push(invoice);

    const safeUrl = validateSafePaymentUrl(invoice.payment_url, {
      allowExternalPublicHttps: options.allowExternalPublicHttps,
    });
    if (safeUrl) {
      replacementById.set(
        invoiceId,
        formatInvoiceMarkdownBlock(invoice, {
          allowExternalPublicHttps: options.allowExternalPublicHttps,
          secrets: options.secrets,
        }),
      );
    }
  }

  if (validInvoices.length === 0) {
    return markdown;
  }

  // Linear single-pass scan over invoice open/close tokens:
  // Any intervening open marker advances `pendingOpen`, ensuring an unclosed earlier marker
  // can never pair with a later closing marker and destroy arbitrary user note content.
  const blockSpans: ReplacementSpan[] = [];
  let pendingOpen: { readonly id: string; readonly start: number; readonly end: number } | null =
    null;

  INVOICE_BLOCK_TOKEN_RE.lastIndex = 0;
  for (
    let match = INVOICE_BLOCK_TOKEN_RE.exec(markdown);
    match !== null;
    match = INVOICE_BLOCK_TOKEN_RE.exec(markdown)
  ) {
    const isClose = match[1] === "/";
    const id = match[2]!;
    const tokenStart = match.index;
    const tokenEnd = tokenStart + match[0].length;

    if (!isClose) {
      pendingOpen = { id, start: tokenStart, end: tokenEnd };
    } else if (pendingOpen !== null && pendingOpen.id === id) {
      const replacement = replacementById.get(id);
      if (replacement !== undefined) {
        // Also ensure no status-summary marker sits inside the span.
        const inner = markdown.slice(pendingOpen.end, tokenStart);
        STATUS_SUMMARY_TOKEN_RE.lastIndex = 0;
        if (!STATUS_SUMMARY_TOKEN_RE.test(inner)) {
          blockSpans.push({
            start: pendingOpen.start,
            end: tokenEnd,
            replacement,
          });
        }
      }
      pendingOpen = null;
    } else {
      pendingOpen = null;
    }
  }

  const updated = applyNonOverlappingReplacements(markdown, blockSpans);
  const summaryTable = renderInvoiceStatusTable(validInvoices, options);

  // Linear single-pass scan over status-summary start/end markers with the same
  // intervening-open-marker guard so unclosed start markers never swallow user notes.
  let pendingSummaryStart: { readonly start: number; readonly end: number } | null = null;
  let matchedSummarySpan: { readonly start: number; readonly end: number } | null = null;

  STATUS_SUMMARY_TOKEN_RE.lastIndex = 0;
  for (
    let match = STATUS_SUMMARY_TOKEN_RE.exec(updated);
    match !== null;
    match = STATUS_SUMMARY_TOKEN_RE.exec(updated)
  ) {
    const kind = match[1]!;
    const tokenStart = match.index;
    const tokenEnd = tokenStart + match[0].length;

    if (kind === "start") {
      pendingSummaryStart = { start: tokenStart, end: tokenEnd };
    } else if (kind === "end" && pendingSummaryStart !== null) {
      const inner = updated.slice(pendingSummaryStart.end, tokenStart);
      INVOICE_BLOCK_TOKEN_RE.lastIndex = 0;
      if (!INVOICE_BLOCK_TOKEN_RE.test(inner)) {
        matchedSummarySpan = { start: pendingSummaryStart.start, end: tokenEnd };
        break;
      }
      pendingSummaryStart = null;
    }
  }

  if (matchedSummarySpan !== null) {
    return (
      updated.slice(0, matchedSummarySpan.start) +
      summaryTable +
      updated.slice(matchedSummarySpan.end)
    );
  }

  const trimmed = updated.trimEnd();
  return trimmed.length === 0 ? `${summaryTable}\n` : `${trimmed}\n\n${summaryTable}\n`;
}
