import {
  DEFAULT_BASE_DELAY_MS,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_RETRIES,
  DEFAULT_TIMEOUT_MS,
  MAX_RETRY_DELAY_MS,
  MAX_SAFE_UNIX_SECONDS,
  MAX_TIMEOUT_MS,
  MIN_TIMEOUT_MS,
  PAYMOS_API_BASE_URL,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_USER_AGENT,
  isPaymosCryptoAsset,
  isPaymosDepositNetwork,
  isPaymosSupportedCurrency,
  type PaymosCurrency,
  type PaymosDepositNetwork,
} from "./constants.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  redactSecrets,
  toAsciiLowerCase,
} from "./errors.js";
import {
  JsonNestingDepthError,
  UnsafeJsonKeyError,
  hasUnsafeOwnKeys,
  safeJsonParse,
} from "./json.js";
import { encodePathSegment, signPaymosRequest } from "./signing.js";
import { countUnicodeScalars, isWellFormedUtf8String } from "./utf8.js";

declare const require: ((id: string) => unknown) | undefined;

const PAYMENT_API_KEY_RE = /^pk_(test|live)_[\x21-\x39\x3b-\x7e]+$/;
const PAYOUT_API_KEY_RE = /^rk_(test|live)_/i;
const API_SECRET_RE = /^sk_(test|live)_[\x21-\x7e]+$/;
const FORBIDDEN_SECRET_PREFIX_RE = /^(?:rs|pk|rk|whsec)_/i;
const PROJECT_ID_RE = /^prj_[A-Za-z0-9_-]{1,64}$/;
const INVOICE_ID_RE = /^inv_[A-Za-z0-9_-]{1,96}$/;
const DECIMAL_AMOUNT_RE = /^(?:0|[1-9][0-9]{0,19})(?:\.[0-9]{1,18})?$/;
const NON_ZERO_DIGIT_RE = /[1-9]/;
const CONTROL_OR_C1_RE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029]/;
const NON_PRINTABLE_ASCII_RE = /[^\x21-\x7e]/;
const RAW_HTTPS_ORIGIN_RE = /^https:\/\/(\[[^\]]+\]|[^/?#:@\\[\]]+)(?::(\d{1,5}))?\/?$/i;
const CANONICAL_PORT_RE = /^[1-9]\d{0,4}$/;
const IPV4_STRICT_DECIMAL_RE =
  /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})$/;
const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const PUBLIC_DNS_TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$/;
const HEX_IPV4_LABEL_RE = /^0x[0-9a-f]+$/;
const DECIMAL_OR_OCTAL_LABEL_RE = /^[0-9]+$/;

const BLOCKED_HOSTNAMES: ReadonlySet<string> = new Set([
  "localhost",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".home.arpa",
  ".localdomain",
  ".lan",
  ".arpa",
] as const;

const fatalUtf8Decoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

export interface NodeHttpsRequestOptions {
  readonly protocol: "https:";
  readonly hostname: string;
  readonly port?: number | undefined;
  readonly path: string;
  readonly method: string;
  readonly headers: Record<string, string>;
  readonly minVersion: "TLSv1.2";
  readonly rejectUnauthorized: true;
}

export interface NodeHttpsIncomingMessageLike {
  readonly statusCode?: number | undefined;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  destroy(error?: Error): unknown;
  resume(): unknown;
}

export interface NodeHttpsClientRequestLike {
  on(event: string, listener: (...args: unknown[]) => void): unknown;
  write(chunk: Uint8Array): unknown;
  end(): unknown;
  destroy(error?: Error): unknown;
}

export interface NodeHttpsModuleLike {
  request(
    options: NodeHttpsRequestOptions,
    callback: (res: NodeHttpsIncomingMessageLike) => void,
  ): NodeHttpsClientRequestLike;
}

export interface PaymosInvoiceProductWire {
  readonly title: string;
  readonly description?: string;
  readonly quantity: number;
  readonly unit_amount: string;
}

export interface PaymosInvoiceOrderWire {
  readonly external_id?: string;
  readonly amount?: string;
  readonly currency?: string;
  readonly network?: string;
  readonly products?: readonly PaymosInvoiceProductWire[];
}

export interface PaymosInvoicePaymentWire {
  readonly currency?: string;
  readonly network?: string;
  readonly address?: string;
  readonly expected?: string;
  readonly paid?: string;
  readonly remaining?: string;
}

export interface PaymosInvoiceWire {
  readonly invoice_id: string;
  readonly project_id?: string;
  readonly status: string;
  readonly is_final?: boolean;
  readonly is_test?: boolean;
  readonly payment_url?: string;
  readonly order?: PaymosInvoiceOrderWire;
  readonly payment?: PaymosInvoicePaymentWire;
  readonly created_at?: number;
  readonly updated_at?: number;
  readonly expires_at?: number;
  readonly completed_at?: number;
}

export interface PaymosServerTimeResult {
  readonly serverTime: number;
  readonly localTime: number;
  readonly skewSeconds: number;
}

export interface CreateInvoiceInput {
  readonly projectId: string;
  readonly amount: string;
  readonly currency: string;
  readonly externalOrderId: string;
  readonly network?: string | undefined;
  readonly title?: string | undefined;
}

export interface PaymosClientOptions {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly baseUrl?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly maxRetries?: number | undefined;
  readonly baseDelayMs?: number | undefined;
  readonly fetch?: typeof globalThis.fetch | undefined;
  readonly clock?: (() => number) | undefined;
  readonly sleep?: ((ms: number) => Promise<void>) | undefined;
}

export interface FetchServerTimeOptions {
  readonly baseUrl?: string | undefined;
  readonly timeoutMs?: number | undefined;
  readonly maxResponseBytes?: number | undefined;
  readonly fetch?: typeof globalThis.fetch | undefined;
  readonly clock?: (() => number) | undefined;
}

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a > 255 || b > 255 || c > 255 || d > 255) return true;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function parseIpv6Groups(rawInner: string): number[] | null {
  if (rawInner.length === 0 || rawInner.includes("%")) {
    return null;
  }

  let normalized = rawInner;
  const lastColon = normalized.lastIndexOf(":");
  if (lastColon !== -1 && normalized.slice(lastColon + 1).includes(".")) {
    const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(normalized.slice(lastColon + 1));
    if (!ipv4Match) return null;
    const octets = [
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    ];
    if (octets.some((o) => o > 255)) return null;
    const high = ((octets[0]! << 8) | octets[1]!).toString(16);
    const low = ((octets[2]! << 8) | octets[3]!).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const doubleColonParts = normalized.split("::");
  if (doubleColonParts.length > 2) {
    return null;
  }

  const parseSegmentList = (part: string): number[] | null => {
    if (part === "") return [];
    const tokens = part.split(":");
    const result: number[] = [];
    for (const token of tokens) {
      if (!/^[0-9a-fA-F]{1,4}$/.test(token)) {
        return null;
      }
      result.push(Number.parseInt(token, 16));
    }
    return result;
  };

  if (doubleColonParts.length === 1) {
    const groups = parseSegmentList(doubleColonParts[0]!);
    return groups && groups.length === 8 ? groups : null;
  }

  const left = parseSegmentList(doubleColonParts[0]!);
  const right = parseSegmentList(doubleColonParts[1]!);
  if (!left || !right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateOrReservedHostname(hostname: string): boolean {
  const rawHost = toAsciiLowerCase(hostname);
  if (rawHost.length === 0 || rawHost.length > 253) return true;
  if (rawHost.startsWith(".") || rawHost.endsWith(".") || rawHost.includes("..")) {
    return true;
  }

  if (BLOCKED_HOSTNAMES.has(rawHost)) {
    return true;
  }
  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (rawHost.endsWith(suffix)) return true;
  }

  if (rawHost.startsWith("[") && rawHost.endsWith("]")) {
    const groups = parseIpv6Groups(rawHost.slice(1, -1));
    if (!groups) return true;

    const g0 = groups[0]!;
    const g1 = groups[1]!;

    if ((g0 & 0xe000) !== 0x2000) return true;
    if (g0 === 0x2001 && (g1 & 0xfe00) === 0x0000) return true;
    if (g0 === 0x2001 && g1 === 0x0db8) return true;
    if (g0 === 0x2002) return true;
    if (g0 === 0x3fff && (g1 & 0xf000) === 0x0000) return true;

    return false;
  }

  const ipv4Match = IPV4_STRICT_DECIMAL_RE.exec(rawHost);
  if (ipv4Match) {
    return isPrivateOrReservedIpv4Octets(
      Number(ipv4Match[1]),
      Number(ipv4Match[2]),
      Number(ipv4Match[3]),
      Number(ipv4Match[4]),
    );
  }

  const labels = rawHost.split(".");
  if (labels.length < 2) {
    return true;
  }
  for (const label of labels) {
    if (!DNS_LABEL_RE.test(label)) {
      return true;
    }
  }
  const tld = labels[labels.length - 1]!;
  if (
    DECIMAL_OR_OCTAL_LABEL_RE.test(tld) ||
    HEX_IPV4_LABEL_RE.test(tld) ||
    labels.every(
      (label) => DECIMAL_OR_OCTAL_LABEL_RE.test(label) || HEX_IPV4_LABEL_RE.test(label),
    )
  ) {
    return true;
  }
  return !PUBLIC_DNS_TLD_RE.test(tld);
}

/**
 * Strict HTTPS-only anti-SSRF validator for Paymos API `baseUrl`.
 * Accepts only public `https://` root origins (default `https://api.paymos.io`).
 */
export function isValidApiBaseUrl(rawUrl: unknown): rawUrl is string {
  if (typeof rawUrl !== "string" || rawUrl.length === 0 || rawUrl.length > 2_048) {
    return false;
  }
  if (!isWellFormedUtf8String(rawUrl) || NON_PRINTABLE_ASCII_RE.test(rawUrl)) {
    return false;
  }
  const match = RAW_HTTPS_ORIGIN_RE.exec(rawUrl);
  if (!match) {
    return false;
  }

  const rawHost = toAsciiLowerCase(match[1]!);
  const rawPort = match[2];

  if (rawHost.includes("%")) {
    return false;
  }
  if (rawPort !== undefined) {
    if (!CANONICAL_PORT_RE.test(rawPort)) return false;
    const portNum = Number(rawPort);
    if (!Number.isSafeInteger(portNum) || portNum < 1 || portNum > 65_535) return false;
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return false;
  }

  if (parsed.protocol !== "https:") return false;
  if (parsed.username !== "" || parsed.password !== "") return false;
  if (parsed.search !== "" || parsed.hash !== "") return false;
  if (parsed.pathname !== "" && parsed.pathname !== "/") return false;

  const parsedHost = toAsciiLowerCase(parsed.hostname);
  if (parsedHost.length === 0 || parsedHost.includes("%")) return false;
  if (rawHost.startsWith("[")) {
    const normalizedParsed = parsedHost.startsWith("[") ? parsedHost : `[${parsedHost}]`;
    if (isPrivateOrReservedHostname(normalizedParsed)) return false;
  } else {
    if (rawHost !== parsedHost) return false;
    if (isPrivateOrReservedHostname(parsedHost)) return false;
  }

  return true;
}

export function normalizeApiBaseUrl(rawUrl?: string | null): string {
  const candidate =
    rawUrl === undefined || rawUrl === null || rawUrl.trim() === ""
      ? PAYMOS_API_BASE_URL
      : rawUrl.trim();

  if (!isValidApiBaseUrl(candidate)) {
    throw new PaymosConfigurationError(
      `apiBaseUrl must be a valid public https:// root origin (default ${PAYMOS_API_BASE_URL}); ` +
        "cleartext http://, private/loopback/metadata hosts, userinfo, paths, queries, and fragments are rejected.",
    );
  }

  const parsed = new URL(candidate);
  const host = toAsciiLowerCase(parsed.hostname);
  const hostRepr = host.includes(":") && !host.startsWith("[") ? `[${host}]` : host;
  const portPart = parsed.port && parsed.port !== "443" ? `:${parsed.port}` : "";
  return `https://${hostRepr}${portPart}`;
}

export function validatePaymentApiKey(apiKey: unknown): {
  readonly apiKey: string;
  readonly env: "live" | "test";
} {
  if (typeof apiKey !== "string" || apiKey.trim() === "") {
    throw new PaymosConfigurationError(
      "apiKey must be a Paymos Payment key starting with 'pk_live_' or 'pk_test_'.",
    );
  }
  const trimmed = apiKey.trim();
  if (PAYOUT_API_KEY_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      "Payout API keys (rk_*) are not accepted by joplin-plugin-paymos; configure a Payment API key (pk_live_* or pk_test_*).",
      { secrets: [trimmed] },
    );
  }
  const match = PAYMENT_API_KEY_RE.exec(trimmed);
  if (!match) {
    throw new PaymosConfigurationError(
      "apiKey must be a valid Paymos Payment key (pk_live_* or pk_test_*) using printable ASCII without whitespace or ':'.",
      { secrets: [trimmed] },
    );
  }
  return {
    apiKey: trimmed,
    env: match[1] as "live" | "test",
  };
}

export function validatePaymentApiSecret(
  apiSecret: unknown,
  expectedEnv: "live" | "test",
): string {
  if (typeof apiSecret !== "string" || apiSecret.trim() === "") {
    throw new PaymosConfigurationError(
      `apiSecret must be a Paymos signing secret starting with 'sk_${expectedEnv}_'.`,
    );
  }
  const trimmed = apiSecret.trim();
  if (FORBIDDEN_SECRET_PREFIX_RE.test(trimmed)) {
    throw new PaymosConfigurationError(
      `apiSecret must start with 'sk_${expectedEnv}_' (do not use rs_*, pk_*, rk_*, or whsec_* values).`,
      { secrets: [trimmed] },
    );
  }
  const match = API_SECRET_RE.exec(trimmed);
  if (!match) {
    throw new PaymosConfigurationError(
      `apiSecret must be a valid Paymos signing secret ('sk_${expectedEnv}_*') using printable ASCII characters.`,
      { secrets: [trimmed] },
    );
  }
  if (match[1] !== expectedEnv) {
    throw new PaymosConfigurationError(
      `Credential environment mismatch: pk_${expectedEnv}_* apiKey cannot be paired with sk_${match[1]}_* apiSecret.`,
      { secrets: [trimmed] },
    );
  }
  return trimmed;
}

export function validateProjectId(projectId: unknown): string {
  if (typeof projectId !== "string" || !PROJECT_ID_RE.test(projectId.trim())) {
    throw new PaymosConfigurationError(
      "projectId must start with 'prj_' followed by 1 to 64 URL-safe identifier characters.",
    );
  }
  return projectId.trim();
}

export function validateInvoiceId(invoiceId: unknown): string {
  if (typeof invoiceId !== "string" || !INVOICE_ID_RE.test(invoiceId.trim())) {
    throw new PaymosConfigurationError(
      "invoiceId must start with 'inv_' followed by 1 to 96 URL-safe identifier characters.",
    );
  }
  return invoiceId.trim();
}

export function validatePositiveDecimalAmount(amount: unknown): string {
  if (typeof amount !== "string") {
    throw new PaymosConfigurationError("amount must be a positive decimal string (e.g. '47.00').");
  }
  const trimmed = amount.trim();
  if (
    trimmed.length === 0 ||
    trimmed.length > 40 ||
    !DECIMAL_AMOUNT_RE.test(trimmed) ||
    !NON_ZERO_DIGIT_RE.test(trimmed)
  ) {
    throw new PaymosConfigurationError(
      "amount must be a positive decimal string (e.g. '47.00') with up to 20 integer digits and 18 fractional digits.",
    );
  }
  return trimmed;
}

export function normalizeCurrency(currency: unknown): PaymosCurrency {
  if (typeof currency !== "string") {
    throw new PaymosConfigurationError(
      "currency must be one of the 45 supported ISO-4217 fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.",
    );
  }
  const upper = currency.trim().toUpperCase();
  if (!isPaymosSupportedCurrency(upper)) {
    throw new PaymosConfigurationError(
      `Unsupported Paymos currency '${redactSecrets(upper)}'. Must be one of the 45 supported fiat currencies, 4 stablecoins (USDT, USDC, USD1, DAI), or gold-backed XAUT.`,
    );
  }
  return upper;
}

export function normalizeOptionalDepositNetwork(
  network: unknown,
): PaymosDepositNetwork | undefined {
  if (network === undefined || network === null) return undefined;
  if (typeof network !== "string") {
    throw new PaymosConfigurationError("network must be a string when provided.");
  }
  const upper = network.trim().toUpperCase();
  if (upper === "") return undefined;
  if (!isPaymosDepositNetwork(upper)) {
    const hint = upper === "TRON" ? " Use canonical code 'TRC20' for Tron." : "";
    throw new PaymosConfigurationError(
      `Unsupported Paymos deposit network '${redactSecrets(upper)}'.${hint} Expected one of: ${PAYMOS_DEPOSIT_NETWORKS.join(", ")}.`,
    );
  }
  return upper;
}

class ResponseSizeLimitError extends PaymosError {}
class RedirectRefusedError extends PaymosError {}

function loadBuiltinNodeHttps(): NodeHttpsModuleLike | null {
  if (
    typeof process === "undefined" ||
    process === null ||
    typeof process.versions !== "object" ||
    !process.versions?.node
  ) {
    return null;
  }

  try {
    if (typeof require === "function") {
      const mod = require("https") as Partial<NodeHttpsModuleLike> | null;
      if (mod && typeof mod.request === "function") {
        return mod as NodeHttpsModuleLike;
      }
    }
  } catch {
    // Fallback below.
  }

  try {
    const globalReq = (globalThis as { readonly require?: (id: string) => unknown }).require;
    if (typeof globalReq === "function") {
      const mod = globalReq("https") as Partial<NodeHttpsModuleLike> | null;
      if (mod && typeof mod.request === "function") {
        return mod as NodeHttpsModuleLike;
      }
    }
  } catch {
    // Pure browser / non-Node sandbox fallback.
  }

  return null;
}

function toHeaderRecord(headersInit?: HeadersInit): Record<string, string> {
  const out: Record<string, string> = {};
  if (!headersInit) return out;
  if (headersInit instanceof Headers) {
    headersInit.forEach((value, key) => {
      out[key] = value;
    });
    return out;
  }
  if (Array.isArray(headersInit)) {
    for (const pair of headersInit) {
      if (pair && pair.length >= 2) {
        out[String(pair[0])] = String(pair[1]);
      }
    }
    return out;
  }
  for (const [k, v] of Object.entries(headersInit)) {
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  return out;
}

function nodeHeadersToWebHeaders(
  rawHeaders: Readonly<Record<string, string | readonly string[] | undefined>>,
): Headers {
  const headers = new Headers();
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (typeof value === "string") {
      headers.append(key, value);
    } else if (Array.isArray(value)) {
      for (const item of value) {
        if (typeof item === "string") {
          headers.append(key, item);
        }
      }
    }
  }
  return headers;
}

function normalizeBodyChunk(chunk: unknown): Uint8Array {
  if (ArrayBuffer.isView(chunk)) {
    const view = new Uint8Array(chunk.buffer, chunk.byteOffset, chunk.byteLength);
    const copy = new Uint8Array(view.byteLength);
    copy.set(view);
    return copy;
  }
  if (typeof chunk === "string") {
    return utf8Encoder.encode(chunk);
  }
  return new Uint8Array(0);
}

/**
 * Creates a Fetch-compatible transport backed by Node's built-in `https.request` module.
 * Prevents Electron/Chromium renderer CORS blocks and preserves `User-Agent` headers in
 * Joplin Desktop while enforcing TLS 1.2+, certificate verification, fail-closed `3xx`
 * redirect reporting, per-attempt `AbortSignal` cancellation, and streaming `maxResponseBytes`.
 */
export function createNodeHttpsFetch(
  httpsModule: NodeHttpsModuleLike,
  options: { readonly maxResponseBytes?: number | undefined } = {},
): typeof globalThis.fetch {
  const maxBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;

  return (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const rawUrl =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;

    let parsed: URL;
    try {
      parsed = new URL(rawUrl);
    } catch {
      return Promise.reject(new PaymosConfigurationError("Invalid request URL."));
    }

    if (parsed.protocol !== "https:") {
      return Promise.reject(
        new PaymosConfigurationError("Node HTTPS transport only permits https:// URLs."),
      );
    }

    const method = (init?.method ?? "GET").toUpperCase();
    const headers = toHeaderRecord(init?.headers);
    let bodyBytes: Uint8Array | null = null;
    if (typeof init?.body === "string") {
      bodyBytes = utf8Encoder.encode(init.body);
    } else if (ArrayBuffer.isView(init?.body)) {
      bodyBytes = normalizeBodyChunk(init.body);
    }

    if (bodyBytes !== null && bodyBytes.byteLength > 0) {
      const hasContentLength = Object.keys(headers).some(
        (k) => toAsciiLowerCase(k) === "content-length",
      );
      if (!hasContentLength) {
        headers["Content-Length"] = String(bodyBytes.byteLength);
      }
    }

    const hasAcceptEncoding = Object.keys(headers).some(
      (k) => toAsciiLowerCase(k) === "accept-encoding",
    );
    if (!hasAcceptEncoding) {
      headers["Accept-Encoding"] = "identity";
    }

    const signal = init?.signal ?? undefined;
    if (signal?.aborted) {
      return Promise.reject(new Error("The operation was aborted"));
    }

    const hostname = parsed.hostname.startsWith("[") && parsed.hostname.endsWith("]")
      ? parsed.hostname.slice(1, -1)
      : parsed.hostname;
    const port = parsed.port ? Number(parsed.port) : undefined;
    const reqPath = `${parsed.pathname || "/"}${parsed.search}`;

    return new Promise<Response>((resolve, reject) => {
      let settled = false;
      let activeRes: NodeHttpsIncomingMessageLike | null = null;
      let activeReq: NodeHttpsClientRequestLike | null = null;
      let failStream: ((err: Error) => void) | null = null;

      const onAbort = () => {
        const abortErr = new Error("The operation was aborted");
        if (activeRes) {
          activeRes.destroy(abortErr);
        }
        if (activeReq) {
          activeReq.destroy(abortErr);
        }
        if (!settled) {
          settled = true;
          cleanup();
          reject(abortErr);
        } else if (failStream) {
          failStream(abortErr);
        }
      };

      const cleanup = () => {
        signal?.removeEventListener("abort", onAbort);
      };

      const failBeforeSettle = (err: unknown) => {
        const errorObj = err instanceof Error ? err : new Error(String(err));
        if (!settled) {
          settled = true;
          cleanup();
          reject(errorObj);
        } else if (failStream) {
          failStream(errorObj);
        }
      };

      let req: NodeHttpsClientRequestLike;
      try {
        req = httpsModule.request(
          {
            protocol: "https:",
            hostname,
            port,
            path: reqPath,
            method,
            headers,
            minVersion: "TLSv1.2",
            rejectUnauthorized: true,
          },
          (res) => {
            activeRes = res;
            try {
              const status = typeof res.statusCode === "number" ? res.statusCode : Number.NaN;
              if (!Number.isInteger(status) || status < 200 || status > 599) {
                res.destroy();
                req.destroy();
                failBeforeSettle(
                  new PaymosError(
                    `Paymos API returned an unsupported HTTP status (${String(res.statusCode)}).`,
                  ),
                );
                return;
              }

              const webHeaders = nodeHeadersToWebHeaders(res.headers);

              // Node https.request never auto-follows redirects; destroy body and return 3xx status
              // directly so PaymosClient refuses it fail-closed.
              if (status >= 300 && status < 400) {
                res.destroy();
                req.destroy();
                if (!settled) {
                  settled = true;
                  cleanup();
                  resolve(new Response(null, { status, headers: webHeaders }));
                }
                return;
              }

              const contentLength = webHeaders.get("content-length");
              if (contentLength !== null && /^\d+$/.test(contentLength.trim())) {
                const declared = Number(contentLength.trim());
                if (Number.isFinite(declared) && declared > maxBytes) {
                  res.destroy();
                  req.destroy();
                  failBeforeSettle(
                    new ResponseSizeLimitError(
                      `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
                    ),
                  );
                  return;
                }
              }

              if (status === 204 || status === 205 || status === 304) {
                res.resume();
                if (!settled) {
                  settled = true;
                  cleanup();
                  resolve(new Response(null, { status, headers: webHeaders }));
                }
                return;
              }

              let streamClosed = false;
              let totalBytes = 0;

              const bodyStream = new ReadableStream<Uint8Array>({
                start(controller) {
                  const closeWithError = (err: Error) => {
                    if (streamClosed) return;
                    streamClosed = true;
                    failStream = null;
                    cleanup();
                    res.destroy();
                    req.destroy();
                    controller.error(err);
                  };
                  failStream = closeWithError;

                  res.on("data", (rawChunk: unknown) => {
                    if (streamClosed) return;
                    const chunk = normalizeBodyChunk(rawChunk);
                    totalBytes += chunk.byteLength;
                    if (totalBytes > maxBytes) {
                      closeWithError(
                        new ResponseSizeLimitError(
                          `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
                        ),
                      );
                      return;
                    }
                    if (chunk.byteLength > 0) {
                      controller.enqueue(chunk);
                    }
                  });

                  res.on("end", () => {
                    if (streamClosed) return;
                    streamClosed = true;
                    failStream = null;
                    cleanup();
                    controller.close();
                  });

                  res.on("error", (err: unknown) => {
                    closeWithError(err instanceof Error ? err : new Error(String(err)));
                  });

                  res.on("aborted", () => {
                    closeWithError(new Error("Paymos API response stream was aborted."));
                  });

                  res.on("close", () => {
                    if (!streamClosed) {
                      closeWithError(
                        new Error("Paymos API response connection closed prematurely."),
                      );
                    }
                  });
                },
                cancel() {
                  streamClosed = true;
                  failStream = null;
                  cleanup();
                  res.destroy();
                  req.destroy();
                },
              });

              const responseObj = new Response(bodyStream, { status, headers: webHeaders });
              if (!settled) {
                settled = true;
                resolve(responseObj);
              }
            } catch (err) {
              res.destroy();
              req.destroy();
              failBeforeSettle(err);
            }
          },
        );
        activeReq = req;
      } catch (err) {
        failBeforeSettle(err);
        return;
      }

      signal?.addEventListener("abort", onAbort, { once: true });

      req.on("error", (err: unknown) => {
        failBeforeSettle(err);
      });

      try {
        if (bodyBytes !== null && bodyBytes.byteLength > 0) {
          req.write(bodyBytes);
        }
        req.end();
      } catch (err) {
        req.destroy();
        failBeforeSettle(err);
      }
    });
  };
}

function resolveTransportFetch(
  explicitFetch: typeof globalThis.fetch | undefined,
  maxResponseBytes: number,
): typeof globalThis.fetch {
  if (typeof explicitFetch === "function") {
    return explicitFetch;
  }

  const nodeHttps = loadBuiltinNodeHttps();
  if (nodeHttps !== null) {
    return createNodeHttpsFetch(nodeHttps, { maxResponseBytes });
  }

  if (typeof globalThis.fetch === "function") {
    return (input, init) => globalThis.fetch(input, init);
  }

  throw new PaymosConfigurationError("An HTTPS or Fetch transport implementation is required.");
}

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
  secrets: readonly string[],
): Promise<Uint8Array> {
  const contentLengthHeader = response.headers.get("content-length");
  if (contentLengthHeader !== null && /^\d+$/.test(contentLengthHeader.trim())) {
    const declared = Number(contentLengthHeader.trim());
    if (Number.isFinite(declared) && declared > maxBytes) {
      await response.body?.cancel().catch(() => undefined);
      throw new ResponseSizeLimitError(
        `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
        { secrets },
      );
    }
  }

  if (response.body && typeof response.body.getReader === "function") {
    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => undefined);
            throw new ResponseSizeLimitError(
              `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
              { secrets },
            );
          }
          chunks.push(value);
        }
      }
    } finally {
      reader.releaseLock();
    }

    const merged = new Uint8Array(total);
    let offset = 0;
    for (const chunk of chunks) {
      merged.set(chunk, offset);
      offset += chunk.byteLength;
    }
    return merged;
  }

  const buffer = new Uint8Array(await response.arrayBuffer());
  if (buffer.byteLength > maxBytes) {
    throw new ResponseSizeLimitError(
      `Paymos API response exceeds the maximum allowed size (${maxBytes} bytes).`,
      { secrets },
    );
  }
  return buffer;
}

function isIdempotentMethod(method: string): boolean {
  const upper = method.toUpperCase();
  return upper === "GET" || upper === "HEAD" || upper === "OPTIONS";
}

function shouldRetryStatus(method: string, status: number): boolean {
  const upper = method.toUpperCase();
  if (status === 429) {
    return upper === "GET" || upper === "HEAD" || upper === "OPTIONS" || upper === "POST";
  }
  return status >= 500 && isIdempotentMethod(upper);
}

function parseRetryAfterMs(headerValue: string | null, nowMs: number): number | null {
  if (!headerValue) return null;
  const trimmed = headerValue.trim();
  if (/^\d+$/.test(trimmed)) {
    return Math.min(Number(trimmed) * 1000, MAX_RETRY_DELAY_MS);
  }
  const dateMs = Date.parse(trimmed);
  if (Number.isNaN(dateMs)) return null;
  return Math.min(Math.max(0, dateMs - nowMs), MAX_RETRY_DELAY_MS);
}

function computeBackoffMs(baseDelayMs: number, attempt: number): number {
  return Math.min(baseDelayMs * 2 ** Math.max(0, attempt - 1), MAX_RETRY_DELAY_MS);
}

function defaultSleep(ms: number): Promise<void> {
  return ms <= 0 ? Promise.resolve() : new Promise((resolve) => setTimeout(resolve, ms));
}

function extractServerTimeSeconds(payload: Record<string, unknown>): number | null {
  const candidates = [payload.server_time, payload.unix_time, payload.timestamp];
  for (const candidate of candidates) {
    if (
      typeof candidate === "number" &&
      Number.isSafeInteger(candidate) &&
      candidate >= 0 &&
      candidate <= MAX_SAFE_UNIX_SECONDS
    ) {
      return candidate;
    }
  }
  return null;
}

/**
 * Queries `GET /v1/time` without requiring merchant API credentials, using strict HTTPS anti-SSRF
 * validation, Node `https.request` (in Joplin Desktop Electron) or Fetch transport, redirect refusal,
 * response size caps, and safe JSON parsing.
 */
export async function fetchPaymosServerTime(
  options: FetchServerTimeOptions = {},
): Promise<PaymosServerTimeResult> {
  const baseUrl = normalizeApiBaseUrl(options.baseUrl);
  const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
    throw new PaymosConfigurationError(
      `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
    );
  }
  const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
  if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
    throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
  }
  const fetchImpl = resolveTransportFetch(options.fetch, maxResponseBytes);
  const clock = options.clock ?? Date.now;

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetchImpl(`${baseUrl}/v1/time`, {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      },
      redirect: "manual",
      signal: controller.signal,
    });

    if (
      response.type === "opaqueredirect" ||
      (response.status >= 300 && response.status < 400)
    ) {
      await response.body?.cancel().catch(() => undefined);
      throw new RedirectRefusedError(
        `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
      );
    }

    const rawBytes = await readBoundedResponseBytes(response, maxResponseBytes, []);
    if (!response.ok) {
      const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
      throw new PaymosApiError(response.status, text, response.headers);
    }

    const decoded = decodeAndParseJsonObject(rawBytes, []);
    const serverTime = extractServerTimeSeconds(decoded);
    if (serverTime === null) {
      throw new PaymosError("Paymos /v1/time response did not contain a valid server_time.");
    }
    const localTime = Math.floor(clock() / 1000);
    return {
      serverTime,
      localTime,
      skewSeconds: localTime - serverTime,
    };
  } catch (err) {
    if (err instanceof PaymosError) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    throw new PaymosError(`Paymos /v1/time request failed: ${msg}`, { cause: err });
  } finally {
    clearTimeout(timer);
  }
}

function decodeAndParseJsonObject(
  rawBytes: Uint8Array,
  secrets: readonly string[],
): Record<string, unknown> {
  let jsonText: string;
  try {
    jsonText = fatalUtf8Decoder.decode(rawBytes);
  } catch (err) {
    throw new PaymosError("Paymos API returned invalid UTF-8.", { cause: err, secrets });
  }

  let parsed: unknown;
  try {
    parsed = safeJsonParse(jsonText);
  } catch (err) {
    if (err instanceof UnsafeJsonKeyError) {
      throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
        secrets,
      });
    }
    if (err instanceof JsonNestingDepthError) {
      throw new PaymosError("Paymos API response exceeded maximum JSON nesting depth.", {
        secrets,
      });
    }
    throw new PaymosError("Paymos API returned invalid JSON.", { cause: err, secrets });
  }

  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new PaymosError("Paymos API returned a non-object JSON response.", { secrets });
  }
  if (hasUnsafeOwnKeys(parsed)) {
    throw new PaymosError("Paymos API response contained forbidden prototype-polluting keys.", {
      secrets,
    });
  }
  return parsed as Record<string, unknown>;
}

export class PaymosClient {
  readonly baseUrl: string;
  readonly isTestMode: boolean;

  private readonly apiKey: string;
  private readonly apiSecret: string;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly maxRetries: number;
  private readonly baseDelayMs: number;
  private readonly fetchImpl: typeof globalThis.fetch;
  private readonly clock: () => number;
  private readonly sleep: (ms: number) => Promise<void>;

  constructor(options: PaymosClientOptions) {
    if (!options || typeof options !== "object") {
      throw new PaymosConfigurationError("PaymosClient options are required.");
    }
    const { apiKey, env } = validatePaymentApiKey(options.apiKey);
    const apiSecret = validatePaymentApiSecret(options.apiSecret, env);
    this.apiKey = apiKey;
    this.apiSecret = apiSecret;
    this.isTestMode = env === "test";
    this.baseUrl = normalizeApiBaseUrl(options.baseUrl);

    const timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < MIN_TIMEOUT_MS || timeoutMs > MAX_TIMEOUT_MS) {
      throw new PaymosConfigurationError(
        `timeoutMs must be an integer between ${MIN_TIMEOUT_MS} and ${MAX_TIMEOUT_MS}.`,
      );
    }
    this.timeoutMs = timeoutMs;

    const maxResponseBytes = options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    if (!Number.isSafeInteger(maxResponseBytes) || maxResponseBytes < 1) {
      throw new PaymosConfigurationError("maxResponseBytes must be a positive safe integer.");
    }
    this.maxResponseBytes = maxResponseBytes;

    const maxRetries = options.maxRetries ?? DEFAULT_MAX_RETRIES;
    if (!Number.isSafeInteger(maxRetries) || maxRetries < 0 || maxRetries > 5) {
      throw new PaymosConfigurationError("maxRetries must be an integer between 0 and 5.");
    }
    this.maxRetries = maxRetries;

    const baseDelayMs = options.baseDelayMs ?? DEFAULT_BASE_DELAY_MS;
    if (!Number.isSafeInteger(baseDelayMs) || baseDelayMs < 0) {
      throw new PaymosConfigurationError("baseDelayMs must be a non-negative safe integer.");
    }
    this.baseDelayMs = baseDelayMs;

    this.fetchImpl = resolveTransportFetch(options.fetch, maxResponseBytes);
    this.clock = options.clock ?? Date.now;
    this.sleep = options.sleep ?? defaultSleep;
  }

  private get secrets(): readonly string[] {
    return [this.apiKey, this.apiSecret];
  }

  async request(
    method: string,
    path: string,
    payload?: Readonly<Record<string, unknown>>,
    query = "",
  ): Promise<Record<string, unknown>> {
    const upperMethod = method.toUpperCase();
    const bodyText = payload === undefined ? "" : JSON.stringify(payload);
    const url = `${this.baseUrl}${path}${query}`;

    const parsedTarget = new URL(url);
    const parsedBase = new URL(this.baseUrl);
    if (parsedTarget.origin !== parsedBase.origin) {
      throw new PaymosConfigurationError("Constructed request URL diverged from apiBaseUrl origin.");
    }

    const canRetryTransport = isIdempotentMethod(upperMethod);

    for (let attempt = 0; attempt <= this.maxRetries; attempt += 1) {
      const timestamp = Math.floor(this.clock() / 1000);
      const signed = await signPaymosRequest({
        apiKey: this.apiKey,
        apiSecret: this.apiSecret,
        timestamp,
        method: upperMethod,
        path,
        query,
        body: bodyText,
      });

      const headers = new Headers({
        Authorization: signed.authorization,
        [PAYMOS_TIMESTAMP_HEADER]: signed.timestamp,
        Accept: "application/json",
        "User-Agent": PAYMOS_USER_AGENT,
      });
      if (bodyText !== "") {
        headers.set("Content-Type", "application/json");
      }

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);
      let retryDelayMs: number | undefined;

      try {
        const init: RequestInit = {
          method: upperMethod,
          headers,
          redirect: "manual",
          signal: controller.signal,
        };
        if (bodyText !== "") {
          init.body = bodyText;
        }

        const fetchImpl = this.fetchImpl;
        const response = await fetchImpl(url, init);

        if (
          response.type === "opaqueredirect" ||
          (response.status >= 300 && response.status < 400)
        ) {
          await response.body?.cancel().catch(() => undefined);
          throw new RedirectRefusedError(
            `Paymos API returned an unexpected redirect (HTTP ${response.status}); redirects are disabled.`,
            { secrets: this.secrets },
          );
        }

        if (shouldRetryStatus(upperMethod, response.status) && attempt < this.maxRetries) {
          const retryAfter = parseRetryAfterMs(response.headers.get("retry-after"), this.clock());
          await response.body?.cancel().catch(() => undefined);
          retryDelayMs = Math.max(
            computeBackoffMs(this.baseDelayMs, attempt + 1),
            retryAfter ?? 0,
          );
        } else {
          const rawBytes = await readBoundedResponseBytes(
            response,
            this.maxResponseBytes,
            this.secrets,
          );
          if (!response.ok) {
            const text = new TextDecoder("utf-8", { fatal: false }).decode(rawBytes);
            throw new PaymosApiError(response.status, text, response.headers, {
              secrets: this.secrets,
            });
          }
          if (rawBytes.byteLength === 0) {
            return {};
          }
          return decodeAndParseJsonObject(rawBytes, this.secrets);
        }
      } catch (err) {
        if (err instanceof PaymosError) throw err;
        if (canRetryTransport && attempt < this.maxRetries) {
          retryDelayMs = computeBackoffMs(this.baseDelayMs, attempt + 1);
        } else {
          const msg = err instanceof Error ? err.message : String(err);
          throw new PaymosError(`Paymos request failed: ${msg}`, {
            cause: err,
            secrets: this.secrets,
          });
        }
      } finally {
        clearTimeout(timer);
      }

      if (retryDelayMs !== undefined && retryDelayMs > 0) {
        await this.sleep(retryDelayMs);
      }
    }

    throw new PaymosError("Paymos request exhausted retry attempts.", { secrets: this.secrets });
  }

  async getServerTime(): Promise<PaymosServerTimeResult> {
    return fetchPaymosServerTime({
      baseUrl: this.baseUrl,
      timeoutMs: this.timeoutMs,
      maxResponseBytes: this.maxResponseBytes,
      fetch: this.fetchImpl,
      clock: this.clock,
    });
  }

  async createInvoice(input: CreateInvoiceInput): Promise<PaymosInvoiceWire> {
    const projectId = validateProjectId(input.projectId);
    const amount = validatePositiveDecimalAmount(input.amount);
    const currency = normalizeCurrency(input.currency);
    const network = normalizeOptionalDepositNetwork(input.network);

    if (network !== undefined && !isPaymosCryptoAsset(currency)) {
      throw new PaymosConfigurationError(
        `Deposit network '${network}' can only be specified for crypto-priced invoices (USDT, USDC, USD1, DAI, or XAUT), not fiat currency '${currency}'.`,
      );
    }

    if (
      typeof input.externalOrderId !== "string" ||
      input.externalOrderId.trim() === "" ||
      !isWellFormedUtf8String(input.externalOrderId) ||
      countUnicodeScalars(input.externalOrderId.trim()) > 128 ||
      CONTROL_OR_C1_RE.test(input.externalOrderId)
    ) {
      throw new PaymosConfigurationError(
        "externalOrderId must be 1 to 128 valid UTF-8 characters without control characters.",
      );
    }

    const body: Record<string, unknown> = {
      project_id: projectId,
      amount,
      currency,
      external_order_id: input.externalOrderId.trim(),
    };

    if (network !== undefined) {
      body.network = network;
    }

    if (input.title !== undefined && input.title.trim() !== "") {
      const cleanTitle = input.title.trim();
      if (
        !isWellFormedUtf8String(cleanTitle) ||
        countUnicodeScalars(cleanTitle) > 200 ||
        CONTROL_OR_C1_RE.test(cleanTitle)
      ) {
        throw new PaymosConfigurationError(
          "title must be at most 200 valid UTF-8 characters without control characters.",
        );
      }
      body.products = [
        {
          title: cleanTitle,
          quantity: 1,
          unit_amount: amount,
        },
      ];
    }

    const result = await this.request("POST", "/v1/invoices", body);
    if (typeof result.invoice_id !== "string" || typeof result.status !== "string") {
      throw new PaymosError("Paymos createInvoice returned an unexpected invoice payload.", {
        secrets: this.secrets,
      });
    }
    let validReturnedId: string;
    try {
      validReturnedId = validateInvoiceId(result.invoice_id);
    } catch {
      throw new PaymosError("Paymos createInvoice returned an invalid invoice_id.", {
        secrets: this.secrets,
      });
    }
    if (result.invoice_id !== validReturnedId) {
      throw new PaymosError("Paymos createInvoice returned an invalid invoice_id.", {
        secrets: this.secrets,
      });
    }
    return result as unknown as PaymosInvoiceWire;
  }

  async getInvoice(invoiceId: string): Promise<PaymosInvoiceWire> {
    const validId = validateInvoiceId(invoiceId);
    const segment = encodePathSegment(validId, "invoice_id");
    const result = await this.request("GET", `/v1/invoices/${segment}`);
    if (typeof result.invoice_id !== "string" || typeof result.status !== "string") {
      throw new PaymosError("Paymos getInvoice returned an unexpected invoice payload.", {
        secrets: this.secrets,
      });
    }
    let returnedId: string;
    try {
      returnedId = validateInvoiceId(result.invoice_id);
    } catch {
      throw new PaymosError("Paymos getInvoice returned an invalid invoice_id.", {
        secrets: this.secrets,
      });
    }
    if (result.invoice_id !== returnedId || returnedId !== validId) {
      throw new PaymosError("Paymos getInvoice returned a mismatched invoice_id.", {
        secrets: this.secrets,
      });
    }
    return result as unknown as PaymosInvoiceWire;
  }
}
