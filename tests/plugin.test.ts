import { describe, expect, it, vi } from "vitest";
import {
  MenuItemLocation,
  SettingItemType,
  ToolbarButtonLocation,
  type JoplinApi,
  type JoplinCommand,
  type JoplinDialogResult,
  type JoplinMenuItem,
  type JoplinNote,
  type JoplinSettingItem,
  type JoplinSettingSection,
} from "../src/joplin-types.js";
import {
  PAYMOS_COMMANDS,
  PAYMOS_SETTINGS_SECTION,
  PAYMOS_SETTING_KEYS,
  registerPaymosPlugin,
} from "../src/plugin.js";
import { signPaymosWebhook } from "../src/webhooks.js";

const SAMPLE_NOTE_ID = "a1b2c3d4e5f60718293a4b5c6d7e8f90";
const REFRESH_NOTE_ID = "0f1e2d3c4b5a69788796a5b4c3d2e1f0";

interface MockJoplinHarness {
  readonly api: JoplinApi;
  readonly sections: Map<string, JoplinSettingSection>;
  readonly settingDefs: Map<string, JoplinSettingItem>;
  readonly settingValues: Map<string, unknown>;
  readonly commands: Map<string, JoplinCommand>;
  readonly menus: Array<{
    id: string;
    label: string;
    items: readonly JoplinMenuItem[];
    location?: string | undefined;
  }>;
  readonly toolbarButtons: Array<{ id: string; commandName: string; location: string }>;
  readonly createdDialogIds: string[];
  readonly dialogHtmlHistory: Array<{ handle: string; html: string }>;
  readonly messageBoxes: string[];
  activeNote: JoplinNote | null;
  dialogResponder: (handle: string, html: string) => JoplinDialogResult;
  start(): Promise<void>;
}

function createMockJoplinHarness(): MockJoplinHarness {
  let onStartFn: (() => Promise<void>) | null = null;
  const sections = new Map<string, JoplinSettingSection>();
  const settingDefs = new Map<string, JoplinSettingItem>();
  const settingValues = new Map<string, unknown>();
  const commands = new Map<string, JoplinCommand>();
  const menus: MockJoplinHarness["menus"] = [];
  const toolbarButtons: MockJoplinHarness["toolbarButtons"] = [];
  const createdDialogIds: string[] = [];
  const dialogHtmlMap = new Map<string, string>();
  const dialogHtmlHistory: Array<{ handle: string; html: string }> = [];
  const messageBoxes: string[] = [];

  const harness: MockJoplinHarness = {
    sections,
    settingDefs,
    settingValues,
    commands,
    menus,
    toolbarButtons,
    createdDialogIds,
    dialogHtmlHistory,
    messageBoxes,
    activeNote: {
      id: SAMPLE_NOTE_ID,
      title: "Client Project",
      body: "# Client Project\n\nDeliverables ready.",
    },
    dialogResponder: () => ({ id: "ok" }),
    async start() {
      if (!onStartFn) throw new Error("joplin.plugins.register was not called");
      await onStartFn();
    },
    api: {
      plugins: {
        register(plugin) {
          onStartFn = plugin.onStart;
        },
      },
      settings: {
        async registerSection(name, section) {
          sections.set(name, section);
        },
        async registerSettings(settings) {
          for (const [k, def] of Object.entries(settings)) {
            settingDefs.set(k, def);
            if (!settingValues.has(k)) {
              settingValues.set(k, def.value);
            }
          }
        },
        async value(key) {
          return settingValues.get(key);
        },
      },
      commands: {
        async register(command) {
          commands.set(command.name, command);
        },
        async execute(name, ...args) {
          const cmd = commands.get(name);
          if (!cmd) throw new Error(`Unknown command: ${name}`);
          return cmd.execute(...args);
        },
      },
      views: {
        dialogs: {
          async create(id) {
            if (createdDialogIds.includes(id)) {
              throw new Error(`Duplicate dialog id: ${id}`);
            }
            createdDialogIds.push(id);
            return `handle:${id}`;
          },
          async setHtml(handle, html) {
            dialogHtmlMap.set(handle, html);
            dialogHtmlHistory.push({ handle, html });
          },
          async setButtons() {
            return;
          },
          async open(handle) {
            return harness.dialogResponder(handle, dialogHtmlMap.get(handle) ?? "");
          },
          async showMessageBox(message) {
            messageBoxes.push(message);
            return 0;
          },
        },
        menus: {
          async create(id, label, items, location) {
            menus.push({ id, label, items, location });
          },
        },
        toolbarButtons: {
          async create(id, commandName, location) {
            toolbarButtons.push({ id, commandName, location });
          },
        },
      },
      workspace: {
        async selectedNote() {
          // Return a snapshot copy just like Joplin's IPC bridge
          return harness.activeNote ? { ...harness.activeNote } : null;
        },
      },
      data: {
        async get(path) {
          if (path[0] === "notes" && harness.activeNote && path[1] === harness.activeNote.id) {
            return { ...harness.activeNote };
          }
          return null;
        },
        async put(path, _query, body) {
          if (
            path[0] === "notes" &&
            harness.activeNote &&
            path[1] === harness.activeNote.id &&
            typeof body.body === "string"
          ) {
            harness.activeNote = { ...harness.activeNote, body: body.body };
          }
          return harness.activeNote;
        },
      },
    },
  };

  return harness;
}

describe("Joplin plugin lifecycle, settings, commands, and workflows", () => {
  it("registers secure settings, 4 commands, Tools menu, and Editor toolbar button", async () => {
    const harness = createMockJoplinHarness();
    registerPaymosPlugin(harness.api);
    await harness.start();

    expect(harness.sections.has(PAYMOS_SETTINGS_SECTION)).toBe(true);
    expect(harness.settingDefs.get(PAYMOS_SETTING_KEYS.apiKey)).toMatchObject({
      type: SettingItemType.String,
      secure: true,
      public: true,
      section: "paymos",
    });
    expect(harness.settingDefs.get(PAYMOS_SETTING_KEYS.apiSecret)).toMatchObject({
      type: SettingItemType.String,
      secure: true,
      public: true,
      section: "paymos",
    });
    expect(harness.settingDefs.get(PAYMOS_SETTING_KEYS.webhookSecret)).toMatchObject({
      type: SettingItemType.String,
      secure: true,
      public: true,
      section: "paymos",
    });
    expect(harness.settingDefs.get(PAYMOS_SETTING_KEYS.defaultCurrency)?.value).toBe("USD");
    expect(harness.settingDefs.get(PAYMOS_SETTING_KEYS.apiBaseUrl)?.value).toBe(
      "https://api.paymos.io",
    );

    expect([...harness.commands.keys()]).toEqual([
      PAYMOS_COMMANDS.createInvoice,
      PAYMOS_COMMANDS.refreshNoteInvoices,
      PAYMOS_COMMANDS.verifyWebhookOffline,
      PAYMOS_COMMANDS.checkServerTime,
    ]);

    expect(harness.menus).toHaveLength(1);
    expect(harness.menus[0]?.location).toBe(MenuItemLocation.Tools);
    expect(harness.menus[0]?.items).toHaveLength(4);

    expect(harness.toolbarButtons).toHaveLength(1);
    expect(harness.toolbarButtons[0]).toMatchObject({
      commandName: PAYMOS_COMMANDS.createInvoice,
      location: ToolbarButtonLocation.EditorToolbar,
    });
  });

  it("creates signed invoice, preserves concurrent note edits via data.get (M-1), and reuses dialog handle", async () => {
    const harness = createMockJoplinHarness();
    harness.settingValues.set("apiKey", "pk_test_joplin_key");
    harness.settingValues.set("apiSecret", "sk_test_joplin_secret");
    harness.settingValues.set("projectId", "prj_demo_1");
    harness.settingValues.set("defaultCurrency", "USD");

    const fetchMock = vi.fn(async (url: string | URL | Request, init?: RequestInit) => {
      expect(String(url)).toBe("https://api.paymos.io/v1/invoices");
      expect(init?.method).toBe("POST");
      expect(init?.redirect).toBe("manual");
      const headers = new Headers(init?.headers);
      expect(headers.get("Authorization")).toMatch(/^HMAC-SHA256 pk_test_joplin_key:[A-Za-z0-9+/=]+$/);
      expect(headers.get("X-Request-Timestamp")).toBe("1700000000");

      // Simulate user editing the note while the invoice API request is in flight!
      harness.activeNote = {
        ...harness.activeNote!,
        body: `${harness.activeNote!.body}\n\nCONCURRENT_USER_EDIT_PRESERVED`,
      };

      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      expect(body.project_id).toBe("prj_demo_1");
      expect(body.amount).toBe("47.00");
      expect(body.currency).toBe("USD");
      expect(body.external_order_id).toBe("ORD-2026-01");

      return new Response(
        JSON.stringify({
          invoice_id: "inv_joplin_001",
          project_id: "prj_demo_1",
          status: "awaiting_client",
          is_final: false,
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_joplin_001",
          order: {
            external_id: "ORD-2026-01",
            amount: "47.00",
            currency: "USD",
            products: [{ title: "Milestone <script>x</script>", quantity: 1, unit_amount: "47.00" }],
          },
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    });

    harness.dialogResponder = () => ({
      id: "ok",
      formData: {
        paymosInvoice: {
          amount: "47.00",
          currency: "USD",
          network: "",
          projectId: "prj_demo_1",
          title: "Milestone <script>x</script>",
          externalOrderId: "ORD-2026-01",
        },
      },
    });

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.createInvoice);
    expect(harness.activeNote?.body).toContain("CONCURRENT_USER_EDIT_PRESERVED");
    expect(harness.activeNote?.body).toContain("<!-- paymos:invoice:inv_joplin_001 -->");
    expect(harness.activeNote?.body).toContain(
      "[Pay 47.00 USD via Paymos](https://pay.paymos.io/i/inv_joplin_001)",
    );
    expect(harness.activeNote?.body).not.toContain("<script>");

    // Second invocation reuses the same dialog handle instead of calling dialogs.create twice
    harness.dialogResponder = () => ({ id: "cancel" });
    await harness.api.commands.execute(PAYMOS_COMMANDS.createInvoice);
    expect(harness.createdDialogIds.filter((id) => id === "paymos.createInvoiceDialog")).toHaveLength(1);
  });

  it("handles missing active note and rejects payout keys (rk_*) before network I/O", async () => {
    const harness = createMockJoplinHarness();
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    registerPaymosPlugin(harness.api, { fetch: fetchMock as typeof globalThis.fetch });
    await harness.start();

    harness.activeNote = null;
    await harness.api.commands.execute(PAYMOS_COMMANDS.createInvoice);
    expect(harness.messageBoxes[0]).toMatch(/open or select a Joplin note/i);

    harness.activeNote = { id: SAMPLE_NOTE_ID, body: "" };
    harness.settingValues.set("apiKey", "rk_live_payout_not_allowed");
    harness.settingValues.set("apiSecret", "sk_live_some_secret");
    await harness.api.commands.execute(PAYMOS_COMMANDS.createInvoice);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(harness.messageBoxes[1]).toMatch(/Payout API keys/i);
    expect(harness.messageBoxes[1]).not.toContain("rk_live_payout_not_allowed");
  });

  it("supports crypto-priced USDT invoice on canonical TRC20 network", async () => {
    const harness = createMockJoplinHarness();
    harness.settingValues.set("apiKey", "pk_live_prod_key");
    harness.settingValues.set("apiSecret", "sk_live_prod_secret");
    harness.settingValues.set("projectId", "prj_live_1");

    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
      expect(body.currency).toBe("USDT");
      expect(body.network).toBe("TRC20");
      expect(String(body.external_order_id)).toMatch(/^joplin-/);
      return new Response(
        JSON.stringify({
          invoice_id: "inv_trc20_1",
          status: "awaiting_payment",
          is_test: false,
          payment_url: "https://pay.paymos.io/i/inv_trc20_1",
          order: { amount: "125.50", currency: "USDT", network: "TRC20" },
        }),
        { status: 201 },
      );
    });

    harness.dialogResponder = () => ({
      id: "ok",
      formData: {
        paymosInvoice: {
          amount: "125.50",
          currency: "USDT",
          network: "TRC20",
          projectId: "prj_live_1",
          title: "",
          externalOrderId: "",
        },
      },
    });

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.createInvoice);
    expect(harness.activeNote?.body).toContain("125.50 USDT");
    expect(harness.activeNote?.body).toContain("(TRC20)");
  });

  it("refreshes note invoices in place, preserves concurrent edits (M-1), redacts secrets, and bounds messageBox length (M-7)", async () => {
    const harness = createMockJoplinHarness();
    harness.settingValues.set("apiKey", "pk_test_key");
    harness.settingValues.set("apiSecret", "sk_test_topsecret_abc");
    harness.activeNote = {
      id: REFRESH_NOTE_ID,
      body: [
        "<!-- paymos:invoice:inv_ref_1 -->",
        "**Paymos Invoice** (`inv_ref_1`) — **25.00 USDT** — Status: `awaiting_payment`",
        "[Pay 25.00 USDT via Paymos](https://pay.paymos.io/i/inv_ref_1)",
        "<!-- /paymos:invoice:inv_ref_1 -->",
      ].join("\n"),
    };

    const fetchMock = vi.fn(async (url: string | URL | Request) => {
      expect(String(url)).toBe("https://api.paymos.io/v1/invoices/inv_ref_1");
      // Simulate concurrent user edit while GET /v1/invoices/inv_ref_1 is in flight
      harness.activeNote = {
        ...harness.activeNote!,
        body: `${harness.activeNote!.body}\n\nEDIT_DURING_REFRESH`,
      };
      return new Response(
        JSON.stringify({
          invoice_id: "inv_ref_1",
          status: "paid",
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_ref_1",
          order: { amount: "25.00", currency: "USDT", network: "TRC20" },
        }),
        { status: 200 },
      );
    });

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.refreshNoteInvoices);
    expect(harness.activeNote?.body).toContain("EDIT_DURING_REFRESH");
    expect(harness.activeNote?.body).toContain("Status: `paid`");
    expect(harness.activeNote?.body).toContain("### Paymos Invoice Statuses");
    expect(harness.messageBoxes[0]).toContain("Updated 1 Paymos invoice(s)");

    // Huge API error echoing secret -> must be redacted AND bounded to <= 1000 chars (M-7)
    fetchMock.mockImplementationOnce(async () => {
      return new Response(
        JSON.stringify({
          detail: `Auth rejected sk_test_topsecret_abc ${"X".repeat(5_000)}`,
        }),
        { status: 401 },
      );
    });
    await harness.api.commands.execute(PAYMOS_COMMANDS.refreshNoteInvoices);
    const errBox = harness.messageBoxes[1]!;
    expect(errBox).not.toContain("sk_test_topsecret_abc");
    expect(errBox).toContain("[REDACTED]");
    expect(errBox.length).toBeLessThanOrEqual(1_000);
    expect(errBox.endsWith("...")).toBe(true);
  });

  it("reports gracefully when no Paymos markers exist in the active note", async () => {
    const harness = createMockJoplinHarness();
    const fetchMock = vi.fn(async () => new Response("{}", { status: 200 }));
    registerPaymosPlugin(harness.api, { fetch: fetchMock as typeof globalThis.fetch });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.refreshNoteInvoices);
    expect(fetchMock).not.toHaveBeenCalled();
    expect(harness.messageBoxes[0]).toMatch(/No Paymos invoice markers/i);
  });

  it("verifies Paymos webhook completely offline with comma-separated and secondarySecretOverride rotation (M-2)", async () => {
    const harness = createMockJoplinHarness();
    const body =
      '{"event_id":"evt_rot_ui","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const signed = await signPaymosWebhook({
      secret: "whsec_primary_old",
      secondarySecret: "whsec_secondary_new",
      timestamp: 1700000000,
      rawBody: body,
    });

    const fetchMock = vi.fn(async () => {
      throw new Error("Network must NEVER be invoked for offline webhook verification");
    });

    harness.dialogResponder = (handle) => {
      if (handle === "handle:paymos.verifyWebhookDialog") {
        return {
          id: "ok",
          formData: {
            paymosWebhook: {
              signatureHeader: signed.header,
              rawBody: body,
              secretOverride: "whsec_unrelated_1",
              secondarySecretOverride: "whsec_secondary_new",
              toleranceSeconds: "300",
            },
          },
        };
      }
      return { id: "ok" };
    };

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.verifyWebhookOffline);
    expect(fetchMock).not.toHaveBeenCalled();

    const resultHtml = harness.dialogHtmlHistory.at(-1)?.html;
    expect(resultHtml).toContain("VALID SIGNATURE");
    expect(resultHtml).toContain("evt_rot_ui");
    expect(resultHtml).not.toContain("whsec_secondary_new");
    expect(resultHtml).not.toContain("whsec_unrelated_1");

    // Also test comma-separated saved webhookSecret setting
    harness.settingValues.set("webhookSecret", "whsec_other_a, whsec_primary_old");
    harness.dialogResponder = (handle) => {
      if (handle === "handle:paymos.verifyWebhookDialog") {
        return {
          id: "ok",
          formData: {
            paymosWebhook: {
              signatureHeader: signed.header,
              rawBody: body,
              secretOverride: "",
              secondarySecretOverride: "",
              toleranceSeconds: "300",
            },
          },
        };
      }
      return { id: "ok" };
    };
    await harness.api.commands.execute(PAYMOS_COMMANDS.verifyWebhookOffline);
    expect(harness.dialogHtmlHistory.at(-1)?.html).toContain("VALID SIGNATURE");
  });

  it("displays redacted failure dialog for tampered offline webhook", async () => {
    const harness = createMockJoplinHarness();
    const fetchMock = vi.fn(async () => {
      throw new Error("Network forbidden");
    });

    harness.dialogResponder = (handle) => {
      if (handle === "handle:paymos.verifyWebhookDialog") {
        return {
          id: "ok",
          formData: {
            paymosWebhook: {
              signatureHeader: "t=1700000000,v1=" + "0".repeat(64),
              rawBody: '{"event_id":"evt_bad"}',
              secretOverride: "whsec_secret_override_999",
              secondarySecretOverride: "whsec_secret_secondary_888",
              toleranceSeconds: "300",
            },
          },
        };
      }
      return { id: "ok" };
    };

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.verifyWebhookOffline);
    expect(fetchMock).not.toHaveBeenCalled();

    const resultHtml = harness.dialogHtmlHistory.at(-1)?.html;
    expect(resultHtml).toContain("VERIFICATION FAILED");
    expect(resultHtml).toContain("signature_mismatch");
    expect(resultHtml).not.toContain("whsec_secret_override_999");
    expect(resultHtml).not.toContain("whsec_secret_secondary_888");
  });

  it("checks API server time unauthenticated, warns on >60s skew, and blocks SSRF apiBaseUrl", async () => {
    const harness = createMockJoplinHarness();
    const fetchMock = vi.fn(async (url: string | URL | Request) => {
      expect(String(url)).toBe("https://api.paymos.io/v1/time");
      return new Response(JSON.stringify({ server_time: 1700000005 }), { status: 200 });
    });

    registerPaymosPlugin(harness.api, {
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });
    await harness.start();

    await harness.api.commands.execute(PAYMOS_COMMANDS.checkServerTime);
    expect(fetchMock).toHaveBeenCalledTimes(1);
    const syncedHtml = harness.dialogHtmlHistory.at(-1)?.html;
    expect(syncedHtml).toContain("CONNECTED &amp; SYNCED");
    expect(syncedHtml).toContain("1700000005");

    fetchMock.mockImplementationOnce(
      async () => new Response(JSON.stringify({ server_time: 1700000250 }), { status: 200 }),
    );
    await harness.api.commands.execute(PAYMOS_COMMANDS.checkServerTime);
    expect(harness.dialogHtmlHistory.at(-1)?.html).toContain("CLOCK SKEW WARNING");

    harness.settingValues.set("apiBaseUrl", "http://169.254.169.254");
    await harness.api.commands.execute(PAYMOS_COMMANDS.checkServerTime);
    expect(fetchMock).toHaveBeenCalledTimes(2);
    expect(harness.messageBoxes[0]).toMatch(/public https:\/\//i);
  });
});
