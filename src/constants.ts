export const PAYMOS_PLUGIN_ID = "io.paymos.joplin" as const;
export const PAYMOS_PLUGIN_VERSION = "1.0.0" as const;
export const PAYMOS_USER_AGENT = `paymos-joplin/${PAYMOS_PLUGIN_VERSION}` as const;

export const PAYMOS_API_BASE_URL = "https://api.paymos.io" as const;
export const PAYMOS_TIMESTAMP_HEADER = "X-Request-Timestamp" as const;
export const PAYMOS_WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature" as const;

export const DEFAULT_TIMEOUT_MS = 15_000;
export const MIN_TIMEOUT_MS = 1_000;
export const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_RESPONSE_BYTES = 10 * 1024 * 1024; // 10 MiB
export const DEFAULT_MAX_RETRIES = 2;
export const DEFAULT_BASE_DELAY_MS = 150;
export const MAX_RETRY_DELAY_MS = 30_000;

export const DEFAULT_WEBHOOK_TOLERANCE_SECONDS = 300;
export const MIN_WEBHOOK_TOLERANCE_SECONDS = 0;
export const MAX_WEBHOOK_TOLERANCE_SECONDS = 86_400;
export const DEFAULT_WEBHOOK_MAX_BODY_BYTES = 1_048_576; // 1 MiB
export const MAX_SAFE_UNIX_SECONDS = 8_640_000_000_000;

/**
 * Supported Paymos stablecoins (4).
 * `XAUT` is a gold-backed asset tracked separately in {@link PAYMOS_GOLD_BACKED_ASSETS}.
 */
export const PAYMOS_STABLECOINS = ["USDT", "USDC", "USD1", "DAI"] as const;

/** Supported Paymos gold-backed asset (1). */
export const PAYMOS_GOLD_BACKED_ASSETS = ["XAUT"] as const;

/**
 * All 5 accepted Paymos crypto assets: 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`)
 * and 1 gold-backed asset (`XAUT`).
 */
export const PAYMOS_CRYPTO_ASSETS = ["USDT", "USDC", "USD1", "DAI", "XAUT"] as const;

/** All 13 mainnet networks supported for deposits (invoices and Payment Channels). */
export const PAYMOS_DEPOSIT_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "NEAR",
  "SUI",
  "PLASMA",
] as const;

/**
 * All 11 mainnet networks supported for withdrawals.
 * `NEAR` and `SUI` are deposit-only and are excluded from withdrawal routes.
 */
export const PAYMOS_WITHDRAWAL_NETWORKS = [
  "TRC20",
  "ERC20",
  "BEP20",
  "POLYGON",
  "ARBITRUM",
  "OPTIMISM",
  "BASE",
  "TON",
  "AVAX",
  "SOL",
  "PLASMA",
] as const;

/** Networks accepted for deposits that cannot be used for withdrawals. */
export const PAYMOS_DEPOSIT_ONLY_NETWORKS = ["NEAR", "SUI"] as const;

/**
 * Exact 45 ISO-4217 fiat currency codes supported for Paymos invoice pricing.
 */
export const PAYMOS_FIAT_CURRENCIES = [
  "USD",
  "EUR",
  "GBP",
  "CHF",
  "CAD",
  "AUD",
  "NZD",
  "JPY",
  "PLN",
  "CZK",
  "DKK",
  "SEK",
  "NOK",
  "HUF",
  "RUB",
  "UAH",
  "GEL",
  "CNY",
  "HKD",
  "KRW",
  "INR",
  "IDR",
  "MYR",
  "PHP",
  "THB",
  "VND",
  "PKR",
  "SGD",
  "BRL",
  "MXN",
  "ARS",
  "CLP",
  "TRY",
  "AED",
  "ILS",
  "NGN",
  "ZAR",
  "BDT",
  "BHD",
  "BMD",
  "KWD",
  "LKR",
  "MMK",
  "SAR",
  "TWD",
] as const;

/** All 50 supported invoice pricing currencies (45 fiat currencies + 5 crypto assets). */
export const PAYMOS_CURRENCIES = [
  ...PAYMOS_FIAT_CURRENCIES,
  ...PAYMOS_CRYPTO_ASSETS,
] as const;

/** Canonical Paymos invoice statuses (9). */
export const PAYMOS_INVOICE_STATUSES = [
  "awaiting_client",
  "awaiting_payment",
  "confirming",
  "underpaid_waiting",
  "paid",
  "paid_over",
  "underpaid",
  "expired",
  "cancelled",
] as const;

/** Invoice webhook event types (9). */
export const PAYMOS_INVOICE_WEBHOOK_EVENTS = [
  "invoice.awaiting_payment",
  "invoice.confirming",
  "invoice.underpaid_waiting",
  "invoice.paid",
  "invoice.paid_over",
  "invoice.underpaid",
  "invoice.expired",
  "invoice.cancelled",
  "invoice.paid_late",
] as const;

/** Withdrawal webhook event types (6 — also emitted for invoice refunds with `data.type === "refund"`). */
export const PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS = [
  "withdrawal.created",
  "withdrawal.processing",
  "withdrawal.completed",
  "withdrawal.failed",
  "withdrawal.cancelled",
  "withdrawal.completion_rewound",
] as const;

/** Payment channel deposit webhook event types (3). */
export const PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS = [
  "payment_channel.deposit.confirming",
  "payment_channel.deposit.reorged",
  "payment_channel.deposit.confirmed",
] as const;

/** All 18 canonical Paymos webhook event types. */
export const PAYMOS_WEBHOOK_EVENTS = [
  ...PAYMOS_INVOICE_WEBHOOK_EVENTS,
  ...PAYMOS_WITHDRAWAL_WEBHOOK_EVENTS,
  ...PAYMOS_PAYMENT_CHANNEL_WEBHOOK_EVENTS,
] as const;

export type PaymosStablecoin = (typeof PAYMOS_STABLECOINS)[number];
export type PaymosGoldBackedAsset = (typeof PAYMOS_GOLD_BACKED_ASSETS)[number];
export type PaymosCryptoAsset = (typeof PAYMOS_CRYPTO_ASSETS)[number];
export type PaymosDepositNetwork = (typeof PAYMOS_DEPOSIT_NETWORKS)[number];
export type PaymosWithdrawalNetwork = (typeof PAYMOS_WITHDRAWAL_NETWORKS)[number];
export type PaymosDepositOnlyNetwork = (typeof PAYMOS_DEPOSIT_ONLY_NETWORKS)[number];
export type PaymosFiatCurrency = (typeof PAYMOS_FIAT_CURRENCIES)[number];
export type PaymosCurrency = (typeof PAYMOS_CURRENCIES)[number];
export type PaymosInvoiceStatus = (typeof PAYMOS_INVOICE_STATUSES)[number];
export type PaymosWebhookEventType = (typeof PAYMOS_WEBHOOK_EVENTS)[number];

const STABLECOIN_SET: ReadonlySet<string> = new Set(PAYMOS_STABLECOINS);
const CRYPTO_ASSET_SET: ReadonlySet<string> = new Set(PAYMOS_CRYPTO_ASSETS);
const FIAT_CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_FIAT_CURRENCIES);
const CURRENCY_SET: ReadonlySet<string> = new Set(PAYMOS_CURRENCIES);
const DEPOSIT_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_NETWORKS);
const WITHDRAWAL_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_WITHDRAWAL_NETWORKS);
const DEPOSIT_ONLY_NETWORK_SET: ReadonlySet<string> = new Set(PAYMOS_DEPOSIT_ONLY_NETWORKS);
const INVOICE_STATUS_SET: ReadonlySet<string> = new Set(PAYMOS_INVOICE_STATUSES);

export const PAYMOS_WEBHOOK_EVENT_SET: ReadonlySet<string> = new Set(PAYMOS_WEBHOOK_EVENTS);

export function isPaymosStablecoin(value: string): value is PaymosStablecoin {
  return STABLECOIN_SET.has(value);
}

export function isPaymosCryptoAsset(value: string): value is PaymosCryptoAsset {
  return CRYPTO_ASSET_SET.has(value);
}

export function isPaymosFiatCurrency(value: string): value is PaymosFiatCurrency {
  return FIAT_CURRENCY_SET.has(value);
}

export function isPaymosSupportedCurrency(value: string): value is PaymosCurrency {
  return CURRENCY_SET.has(value);
}

export function isPaymosDepositNetwork(value: string): value is PaymosDepositNetwork {
  return DEPOSIT_NETWORK_SET.has(value);
}

export function isPaymosWithdrawalNetwork(value: string): value is PaymosWithdrawalNetwork {
  return WITHDRAWAL_NETWORK_SET.has(value);
}

export function isPaymosDepositOnlyNetwork(value: string): value is PaymosDepositOnlyNetwork {
  return DEPOSIT_ONLY_NETWORK_SET.has(value);
}

export function isPaymosInvoiceStatus(value: string): value is PaymosInvoiceStatus {
  return INVOICE_STATUS_SET.has(value);
}

export function isPaymosWebhookEvent(value: string): value is PaymosWebhookEventType {
  return PAYMOS_WEBHOOK_EVENT_SET.has(value);
}
