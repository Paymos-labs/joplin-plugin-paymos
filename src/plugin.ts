import {
  PaymosClient,
  fetchPaymosServerTime,
  normalizeApiBaseUrl,
  normalizeCurrency,
  validatePaymentApiKey,
  type PaymosInvoiceWire,
} from "./client.js";
import {
  DEFAULT_WEBHOOK_TOLERANCE_SECONDS,
  MAX_SAFE_UNIX_SECONDS,
  PAYMOS_API_BASE_URL,
  PAYMOS_CURRENCIES,
  PAYMOS_WEBHOOK_SIGNATURE_HEADER,
} from "./constants.js";
import {
  buildCreateInvoiceDialogHtml,
  buildResultDialogHtml,
  buildVerifyWebhookDialogHtml,
} from "./dialogs.js";
import { redactSecrets, scrubControlChars } from "./errors.js";
import {
  MenuItemLocation,
  SettingItemType,
  ToolbarButtonLocation,
  type JoplinApi,
} from "./joplin-types.js";
import {
  extractInvoiceIdsFromNote,
  formatInvoiceMarkdownBlock,
  updateNoteInvoiceStatuses,
} from "./markdown.js";
import { verifyAndInspectPaymosWebhook } from "./webhooks.js";

const MAX_UI_MESSAGE_LENGTH = 1_000;
const MAX_ROTATION_SECRETS = 8;

export const PAYMOS_SETTINGS_SECTION = "paymos" as const;

export const PAYMOS_SETTING_KEYS = {
  apiKey: "apiKey",
  apiSecret: "apiSecret",
  webhookSecret: "webhookSecret",
  projectId: "projectId",
  defaultCurrency: "defaultCurrency",
  apiBaseUrl: "apiBaseUrl",
} as const;

export const PAYMOS_COMMANDS = {
  createInvoice: "paymos.createInvoice",
  refreshNoteInvoices: "paymos.refreshNoteInvoices",
  verifyWebhookOffline: "paymos.verifyWebhookOffline",
  checkServerTime: "paymos.checkServerTime",
} as const;

export interface PaymosPluginRuntimeOptions {
  readonly fetch?: typeof globalThis.fetch | undefined;
  readonly clock?: (() => number) | undefined;
  readonly generateOrderId?: ((noteId: string, nowMs: number) => string) | undefined;
  readonly allowExternalPublicHttpsCheckout?: boolean | undefined;
}

interface PaymosSettingsSnapshot {
  readonly apiKey: string;
  readonly apiSecret: string;
  readonly webhookSecret: string;
  readonly projectId: string;
  readonly defaultCurrency: string;
  readonly apiBaseUrl: string;
}

function asStringSetting(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function buildDefaultOrderId(noteId: string, nowMs: number): string {
  const cleanNotePrefix = noteId.replace(/[^A-Za-z0-9]/g, "").slice(0, 12) || "note";
  let suffix = "";
  const cryptoApi = (globalThis as { readonly crypto?: { readonly randomUUID?: () => string } })
    .crypto;
  if (cryptoApi && typeof cryptoApi.randomUUID === "function") {
    suffix = cryptoApi.randomUUID().replace(/-/g, "").slice(0, 8);
  } else {
    suffix = Math.floor(nowMs % 1_000_000)
      .toString(36)
      .padStart(4, "0");
  }
  return `joplin-${cleanNotePrefix}-${Math.floor(nowMs / 1000)}-${suffix}`;
}

export function formatUnixSecondsIso(seconds: number): string {
  if (!Number.isSafeInteger(seconds) || Math.abs(seconds) > MAX_SAFE_UNIX_SECONDS) {
    return "out-of-range";
  }
  const date = new Date(seconds * 1000);
  return Number.isNaN(date.getTime()) ? "invalid-date" : date.toISOString();
}

function splitSecretTokens(raw: string): string[] {
  return raw
    .split(/[\r\n,\s]+/)
    .map((token) => token.trim())
    .filter((token) => token.length > 0);
}

function resolveWebhookSecretsInput(
  primaryOverride: string,
  secondaryOverride: string,
  savedSetting: string,
): string | readonly string[] {
  const primaryTokens = splitSecretTokens(primaryOverride || savedSetting);
  const secondaryTokens = splitSecretTokens(secondaryOverride);
  const seen = new Set<string>();
  const combined: string[] = [];

  for (const token of [...primaryTokens, ...secondaryTokens]) {
    if (!seen.has(token)) {
      seen.add(token);
      combined.push(token);
      if (combined.length >= MAX_ROTATION_SECRETS) {
        break;
      }
    }
  }

  if (combined.length === 0) return "";
  if (combined.length === 1) return combined[0]!;
  return combined;
}

function truncateUiText(text: string): string {
  if (text.length <= MAX_UI_MESSAGE_LENGTH) return text;
  return `${text.slice(0, MAX_UI_MESSAGE_LENGTH - 3)}...`;
}

function formatSafeErrorMessage(err: unknown, secrets: readonly string[]): string {
  const raw = err instanceof Error ? err.message : String(err);
  return truncateUiText(scrubControlChars(redactSecrets(raw, secrets)));
}

async function showBoundedMessageBox(
  joplin: JoplinApi,
  message: string,
  secrets: readonly string[] = [],
): Promise<void> {
  const safe = truncateUiText(scrubControlChars(redactSecrets(message, secrets)));
  await joplin.views.dialogs.showMessageBox(safe);
}

async function fetchFreshNoteBody(
  joplin: JoplinApi,
  noteId: string,
  fallbackBody: string,
): Promise<string> {
  if (typeof joplin.data?.get === "function") {
    const fresh = await joplin.data.get(["notes", noteId], { fields: ["id", "body"] });
    if (
      fresh !== null &&
      typeof fresh === "object" &&
      typeof (fresh as { readonly body?: unknown }).body === "string"
    ) {
      return (fresh as { readonly body: string }).body;
    }
  }
  return fallbackBody;
}

async function readSettings(joplin: JoplinApi): Promise<PaymosSettingsSnapshot> {
  const [apiKey, apiSecret, webhookSecret, projectId, defaultCurrency, apiBaseUrl] =
    await Promise.all([
      joplin.settings.value(PAYMOS_SETTING_KEYS.apiKey),
      joplin.settings.value(PAYMOS_SETTING_KEYS.apiSecret),
      joplin.settings.value(PAYMOS_SETTING_KEYS.webhookSecret),
      joplin.settings.value(PAYMOS_SETTING_KEYS.projectId),
      joplin.settings.value(PAYMOS_SETTING_KEYS.defaultCurrency),
      joplin.settings.value(PAYMOS_SETTING_KEYS.apiBaseUrl),
    ]);

  return {
    apiKey: asStringSetting(apiKey),
    apiSecret: asStringSetting(apiSecret),
    webhookSecret: asStringSetting(webhookSecret),
    projectId: asStringSetting(projectId),
    defaultCurrency: asStringSetting(defaultCurrency) || "USD",
    apiBaseUrl: asStringSetting(apiBaseUrl) || PAYMOS_API_BASE_URL,
  };
}

function collectSecrets(settings: PaymosSettingsSnapshot, extra: readonly string[] = []): string[] {
  const list: string[] = [];
  if (settings.apiKey) list.push(settings.apiKey);
  if (settings.apiSecret) list.push(settings.apiSecret);
  if (settings.webhookSecret) {
    list.push(...splitSecretTokens(settings.webhookSecret));
  }
  for (const item of extra) {
    list.push(...splitSecretTokens(item));
  }
  return list;
}

function buildCurrencySettingOptions(): Record<string, string> {
  const map: Record<string, string> = {};
  for (const code of PAYMOS_CURRENCIES) {
    map[code] = code;
  }
  return map;
}

/**
 * Registers the Paymos Crypto Payments plugin on a Joplin host API instance.
 * Cleanly testable with a mock `JoplinApi` and injected `fetch`/`clock`.
 */
export function registerPaymosPlugin(
  joplin: JoplinApi,
  runtime: PaymosPluginRuntimeOptions = {},
): void {
  const clock = runtime.clock ?? Date.now;
  const generateOrderId = runtime.generateOrderId ?? buildDefaultOrderId;
  const dialogHandles = new Map<string, string>();

  async function getDialogHandle(dialogId: string): Promise<string> {
    const existing = dialogHandles.get(dialogId);
    if (existing !== undefined) return existing;
    const handle = await joplin.views.dialogs.create(dialogId);
    dialogHandles.set(dialogId, handle);
    return handle;
  }

  async function showResultDialog(dialogId: string, html: string): Promise<void> {
    const handle = await getDialogHandle(dialogId);
    await joplin.views.dialogs.setHtml(handle, html);
    await joplin.views.dialogs.setButtons(handle, [{ id: "ok", title: "Close" }]);
    await joplin.views.dialogs.open(handle);
  }

  joplin.plugins.register({
    onStart: async () => {
      await joplin.settings.registerSection(PAYMOS_SETTINGS_SECTION, {
        label: "Paymos",
        iconName: "fas fa-coins",
        description:
          "Configure Paymos Payment API credentials (pk_live_* / pk_test_*), offline webhook verification secret, default currency, and API origin.",
      });

      await joplin.settings.registerSettings({
        [PAYMOS_SETTING_KEYS.apiKey]: {
          value: "",
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          secure: true,
          label: "Paymos Payment API Key",
          description:
            "Payment API key (pk_live_* for production or pk_test_* for Sandbox). Payout keys (rk_*) are not accepted.",
        },
        [PAYMOS_SETTING_KEYS.apiSecret]: {
          value: "",
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          secure: true,
          label: "Paymos API Signing Secret",
          description:
            "HMAC-SHA256 signing secret (sk_live_* or sk_test_*) matching your Payment API key environment.",
        },
        [PAYMOS_SETTING_KEYS.webhookSecret]: {
          value: "",
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          secure: true,
          label: "Paymos Webhook Secret (Optional)",
          description:
            "Optional whsec_* signing secret(s) (comma-separated for rotation) used for 100% offline X-Webhook-Signature verification.",
        },
        [PAYMOS_SETTING_KEYS.projectId]: {
          value: "",
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          label: "Default Project ID",
          description: "Default Paymos project identifier (prj_...) prefilled when creating invoices.",
        },
        [PAYMOS_SETTING_KEYS.defaultCurrency]: {
          value: "USD",
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          isEnum: true,
          options: buildCurrencySettingOptions(),
          label: "Default Invoice Currency",
          description:
            "Default currency for new invoices (45 ISO-4217 fiat currencies, 4 stablecoins, or gold-backed XAUT).",
        },
        [PAYMOS_SETTING_KEYS.apiBaseUrl]: {
          value: PAYMOS_API_BASE_URL,
          type: SettingItemType.String,
          section: PAYMOS_SETTINGS_SECTION,
          public: true,
          advanced: true,
          label: "Paymos API Base URL",
          description:
            "Canonical Paymos API origin (default https://api.paymos.io). Must be a public HTTPS root origin.",
        },
      });

      // 1. Create Invoice
      await joplin.commands.register({
        name: PAYMOS_COMMANDS.createInvoice,
        label: "Paymos: Create Crypto Invoice",
        iconName: "fas fa-file-invoice-dollar",
        execute: async () => {
          const settings = await readSettings(joplin);
          const secrets = collectSecrets(settings);

          try {
            const note = await joplin.workspace.selectedNote();
            if (!note || typeof note.id !== "string" || note.id.trim() === "") {
              await showBoundedMessageBox(
                joplin,
                "Please open or select a Joplin note before creating a Paymos invoice.",
              );
              return;
            }

            const { env } = validatePaymentApiKey(settings.apiKey);
            const normalizedCurrency = normalizeCurrency(settings.defaultCurrency);
            const client = new PaymosClient({
              apiKey: settings.apiKey,
              apiSecret: settings.apiSecret,
              baseUrl: settings.apiBaseUrl,
              fetch: runtime.fetch,
              clock,
            });

            const dialogHandle = await getDialogHandle("paymos.createInvoiceDialog");
            await joplin.views.dialogs.setHtml(
              dialogHandle,
              buildCreateInvoiceDialogHtml({
                defaultCurrency: normalizedCurrency,
                defaultProjectId: settings.projectId,
                isTestMode: env === "test",
              }),
            );
            await joplin.views.dialogs.setButtons(dialogHandle, [
              { id: "ok", title: "Create Invoice" },
              { id: "cancel", title: "Cancel" },
            ]);

            const result = await joplin.views.dialogs.open(dialogHandle);
            if (result.id !== "ok") {
              return;
            }

            const form = result.formData?.paymosInvoice ?? {};
            const amount = (form.amount ?? "").trim();
            const currency = (form.currency ?? normalizedCurrency).trim();
            const network = (form.network ?? "").trim() || undefined;
            const projectId = (form.projectId ?? settings.projectId).trim();
            const title = (form.title ?? "").trim() || undefined;
            const externalOrderId =
              (form.externalOrderId ?? "").trim() || generateOrderId(note.id, clock());

            const invoice = await client.createInvoice({
              projectId,
              amount,
              currency,
              network,
              externalOrderId,
              title,
            });

            const markdownBlock = formatInvoiceMarkdownBlock(invoice, {
              title,
              allowExternalPublicHttps: runtime.allowExternalPublicHttpsCheckout,
              secrets,
            });

            // Re-fetch the latest note body immediately before writing so edits made while
            // the modal or API call was in flight are never overwritten.
            const latestBody = await fetchFreshNoteBody(
              joplin,
              note.id,
              typeof note.body === "string" ? note.body : "",
            );
            const nextBody =
              latestBody.trimEnd().length === 0
                ? `${markdownBlock}\n`
                : `${latestBody.trimEnd()}\n\n${markdownBlock}\n`;

            await joplin.data.put(["notes", note.id], null, { body: nextBody });
          } catch (err) {
            await showBoundedMessageBox(
              joplin,
              `Paymos invoice error: ${formatSafeErrorMessage(err, secrets)}`,
              secrets,
            );
          }
        },
      });

      // 2. Refresh Invoice Statuses in Active Note
      await joplin.commands.register({
        name: PAYMOS_COMMANDS.refreshNoteInvoices,
        label: "Paymos: Refresh Invoice Statuses in Note",
        iconName: "fas fa-sync-alt",
        execute: async () => {
          const settings = await readSettings(joplin);
          const secrets = collectSecrets(settings);

          try {
            const note = await joplin.workspace.selectedNote();
            if (!note || typeof note.id !== "string" || note.id.trim() === "") {
              await showBoundedMessageBox(
                joplin,
                "Please open or select a Joplin note containing Paymos invoice markers.",
              );
              return;
            }

            const initialBody = await fetchFreshNoteBody(
              joplin,
              note.id,
              typeof note.body === "string" ? note.body : "",
            );
            const invoiceIds = extractInvoiceIdsFromNote(initialBody);
            if (invoiceIds.length === 0) {
              await showBoundedMessageBox(
                joplin,
                "No Paymos invoice markers (<!-- paymos:invoice:inv_... -->) were found in the active note.",
              );
              return;
            }

            const client = new PaymosClient({
              apiKey: settings.apiKey,
              apiSecret: settings.apiSecret,
              baseUrl: settings.apiBaseUrl,
              fetch: runtime.fetch,
              clock,
            });

            const refreshed: PaymosInvoiceWire[] = [];
            const failures: string[] = [];

            for (const invoiceId of invoiceIds) {
              try {
                const invoice = await client.getInvoice(invoiceId);
                refreshed.push(invoice);
              } catch (err) {
                failures.push(`${invoiceId}: ${formatSafeErrorMessage(err, secrets)}`);
              }
            }

            if (refreshed.length > 0) {
              // Re-fetch latest note body after network I/O so concurrent edits are preserved.
              const latestBody = await fetchFreshNoteBody(joplin, note.id, initialBody);
              const nextBody = updateNoteInvoiceStatuses(latestBody, refreshed, {
                allowExternalPublicHttps: runtime.allowExternalPublicHttpsCheckout,
                secrets,
              });
              await joplin.data.put(["notes", note.id], null, { body: nextBody });
            }

            const summaryMsg =
              failures.length === 0
                ? `Updated ${refreshed.length} Paymos invoice(s) in the active note.`
                : `Updated ${refreshed.length} of ${invoiceIds.length} Paymos invoice(s). Failed: ${failures.join("; ")}`;

            await showBoundedMessageBox(joplin, summaryMsg, secrets);
          } catch (err) {
            await showBoundedMessageBox(
              joplin,
              `Paymos status refresh error: ${formatSafeErrorMessage(err, secrets)}`,
              secrets,
            );
          }
        },
      });

      // 3. Offline Webhook Verification
      await joplin.commands.register({
        name: PAYMOS_COMMANDS.verifyWebhookOffline,
        label: "Paymos: Verify Webhook Signature (Offline)",
        iconName: "fas fa-shield-alt",
        execute: async () => {
          const settings = await readSettings(joplin);
          const extraSecrets: string[] = [];

          try {
            const dialogHandle = await getDialogHandle("paymos.verifyWebhookDialog");
            await joplin.views.dialogs.setHtml(
              dialogHandle,
              buildVerifyWebhookDialogHtml(settings.webhookSecret.length > 0),
            );
            await joplin.views.dialogs.setButtons(dialogHandle, [
              { id: "ok", title: "Verify Offline" },
              { id: "cancel", title: "Cancel" },
            ]);

            const result = await joplin.views.dialogs.open(dialogHandle);
            if (result.id !== "ok") {
              return;
            }

            const form = result.formData?.paymosWebhook ?? {};
            const signatureHeader = (form.signatureHeader ?? "").trim();
            const rawBody = form.rawBody ?? "";
            const secretOverride = (form.secretOverride ?? "").trim();
            const secondarySecretOverride = (form.secondarySecretOverride ?? "").trim();
            const toleranceRaw = (form.toleranceSeconds ?? "").trim();

            if (secretOverride) extraSecrets.push(secretOverride);
            if (secondarySecretOverride) extraSecrets.push(secondarySecretOverride);

            const secretsToRedact = collectSecrets(settings, extraSecrets);
            const activeSecret = resolveWebhookSecretsInput(
              secretOverride,
              secondarySecretOverride,
              settings.webhookSecret,
            );
            const toleranceSeconds =
              toleranceRaw === ""
                ? DEFAULT_WEBHOOK_TOLERANCE_SECONDS
                : /^\d+$/.test(toleranceRaw)
                  ? Number(toleranceRaw)
                  : -1;

            const inspection = await verifyAndInspectPaymosWebhook({
              secret: activeSecret,
              signatureHeader,
              rawBody,
              nowSeconds: Math.floor(clock() / 1000),
              toleranceSeconds,
            });

            if (inspection.ok) {
              const html = buildResultDialogHtml({
                title: "Webhook Verification Result",
                ok: true,
                statusLabel: "VALID SIGNATURE",
                rows: [
                  { label: "Event ID", value: inspection.eventId },
                  {
                    label: "Event Type",
                    value: inspection.knownEventType
                      ? inspection.eventType
                      : `${inspection.eventType} (unrecognized event type)`,
                  },
                  { label: "Schema Version", value: String(inspection.version) },
                  {
                    label: "Header Timestamp",
                    value: `${inspection.verification.timestamp} (${formatUnixSecondsIso(inspection.verification.timestamp)})`,
                  },
                  { label: "Clock Skew", value: `${inspection.verification.skewSeconds}s` },
                  {
                    label: "Matched Signature",
                    value: `v1 #${inspection.verification.matchedIndex + 1} of ${inspection.verification.signatureCount} (secret #${inspection.verification.matchedSecretIndex + 1})`,
                  },
                ],
                note: `Verified offline against ${PAYMOS_WEBHOOK_SIGNATURE_HEADER} using constant-time Web Crypto HMAC-SHA256.`,
                secrets: secretsToRedact,
              });
              await showResultDialog("paymos.resultDialog", html);
            } else {
              const html = buildResultDialogHtml({
                title: "Webhook Verification Result",
                ok: false,
                statusLabel: "VERIFICATION FAILED",
                rows: [
                  { label: "Stage", value: inspection.stage },
                  { label: "Reason", value: inspection.reason },
                  { label: "Detail", value: inspection.message },
                ],
                note: "Verification ran 100% offline. Confirm raw JSON body bytes, X-Webhook-Signature header, replay window, and whsec_* secret.",
                secrets: secretsToRedact,
              });
              await showResultDialog("paymos.resultDialog", html);
            }
          } catch (err) {
            const secrets = collectSecrets(settings, extraSecrets);
            await showBoundedMessageBox(
              joplin,
              `Paymos webhook verification error: ${formatSafeErrorMessage(err, secrets)}`,
              secrets,
            );
          }
        },
      });

      // 4. Check Server Time
      await joplin.commands.register({
        name: PAYMOS_COMMANDS.checkServerTime,
        label: "Paymos: Check API Server Time",
        iconName: "fas fa-clock",
        execute: async () => {
          const settings = await readSettings(joplin);
          const secrets = collectSecrets(settings);

          try {
            const baseUrl = normalizeApiBaseUrl(settings.apiBaseUrl);
            const result = await fetchPaymosServerTime({
              baseUrl,
              fetch: runtime.fetch,
              clock,
            });
            const absSkew = Math.abs(result.skewSeconds);
            const skewHealthy = absSkew <= 60;
            const html = buildResultDialogHtml({
              title: "Paymos API Server Time",
              ok: skewHealthy,
              statusLabel: skewHealthy ? "CONNECTED & SYNCED" : "CLOCK SKEW WARNING",
              rows: [
                { label: "API Origin", value: baseUrl },
                {
                  label: "Server Time",
                  value: `${result.serverTime} (${formatUnixSecondsIso(result.serverTime)})`,
                },
                {
                  label: "Local Time",
                  value: `${result.localTime} (${formatUnixSecondsIso(result.localTime)})`,
                },
                {
                  label: "Clock Skew",
                  value: `${result.skewSeconds >= 0 ? "+" : ""}${result.skewSeconds}s`,
                },
              ],
              note: skewHealthy
                ? "Local clock is within recommended HMAC-SHA256 signing skew bounds."
                : "Clock skew exceeds 60 seconds. Synchronize your system clock via NTP to avoid HMAC timestamp rejections.",
              secrets,
            });
            await showResultDialog("paymos.resultDialog", html);
          } catch (err) {
            await showBoundedMessageBox(
              joplin,
              `Paymos server time error: ${formatSafeErrorMessage(err, secrets)}`,
              secrets,
            );
          }
        },
      });

      await joplin.views.menus.create(
        "paymos.toolsMenu",
        "Paymos",
        [
          { commandName: PAYMOS_COMMANDS.createInvoice },
          { commandName: PAYMOS_COMMANDS.refreshNoteInvoices },
          { commandName: PAYMOS_COMMANDS.verifyWebhookOffline },
          { commandName: PAYMOS_COMMANDS.checkServerTime },
        ],
        MenuItemLocation.Tools,
      );

      await joplin.views.toolbarButtons.create(
        "paymos.createInvoiceToolbarButton",
        PAYMOS_COMMANDS.createInvoice,
        ToolbarButtonLocation.EditorToolbar,
      );
    },
  });
}
