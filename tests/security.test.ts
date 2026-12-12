import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import {
  PaymosClient,
  createNodeHttpsFetch,
  fetchPaymosServerTime,
  isValidApiBaseUrl,
  normalizeApiBaseUrl,
  normalizeCurrency,
  normalizeOptionalDepositNetwork,
  validatePaymentApiKey,
  validatePaymentApiSecret,
  validatePositiveDecimalAmount,
  validateProjectId,
  type NodeHttpsClientRequestLike,
  type NodeHttpsIncomingMessageLike,
  type NodeHttpsModuleLike,
  type NodeHttpsRequestOptions,
} from "../src/client.js";
import { PAYMOS_USER_AGENT } from "../src/constants.js";
import {
  PaymosApiError,
  PaymosConfigurationError,
  PaymosError,
  parseProblemDetails,
  redactSecrets,
  scrubControlChars,
} from "../src/errors.js";
import { formatUnixSecondsIso } from "../src/plugin.js";
import {
  parsePaymosWebhookSignatureHeader,
  signPaymosWebhook,
  verifyAndInspectPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../src/webhooks.js";

function createMockNodeHttps(
  handler: (
    options: NodeHttpsRequestOptions,
    req: EventEmitter & NodeHttpsClientRequestLike,
    callback: (res: NodeHttpsIncomingMessageLike) => void,
  ) => void,
): {
  readonly module: NodeHttpsModuleLike;
  readonly calls: NodeHttpsRequestOptions[];
} {
  const calls: NodeHttpsRequestOptions[] = [];
  const module: NodeHttpsModuleLike = {
    request(options, callback) {
      calls.push(options);
      const emitter = new EventEmitter();
      const req = Object.assign(emitter, {
        destroyed: false,
        written: [] as Uint8Array[],
        write(chunk: Uint8Array) {
          this.written.push(chunk);
          return true;
        },
        end() {
          queueMicrotask(() => handler(options, req, callback));
          return this;
        },
        destroy(err?: Error) {
          this.destroyed = true;
          if (err) {
            queueMicrotask(() => emitter.emit("error", err));
          }
          return this;
        },
      });
      return req;
    },
  };
  return { module, calls };
}

describe("Wave 16-18 linear secret redactor, control scrubbing & safe problem parsing", () => {
  it("redacts Paymos prefixes, Authorization tokens, and explicit secrets across encodings", () => {
    const secret = "sk_live_SuperSecret/99+Key=";
    const samples = [
      "Authorization: HMAC-SHA256 pk_live_abc123:dGVzdHNpZw==",
      `key=pk_test_123456 secret=${secret} wh=whsec_rotate99 payout=rk_live_98765`,
      `json="${secret.replace("/", "\\/")}"`,
      "unicode=\\u0073\\u006b_live_SuperSecret/99+Key=",
      "nested=\\u005cu0073k_live_SuperSecret/99+Key=",
      "hex=\\x73\\x6b_live_SuperSecret/99+Key=",
      `url=${encodeURIComponent(secret)}`,
    ];

    for (const sample of samples) {
      const redacted = redactSecrets(sample, [secret]);
      expect(redacted).not.toContain("SuperSecret");
      expect(redacted).not.toContain("pk_live_abc123");
      expect(redacted).not.toContain("pk_test_123456");
      expect(redacted).not.toContain("whsec_rotate99");
      expect(redacted).not.toContain("rk_live_98765");
      expect(redacted).not.toContain("dGVzdHNpZw==");
      expect(redacted).toContain("[REDACTED]");
    }
  });

  it("preserves benign identifiers like foo_whsec_bar", () => {
    expect(redactSecrets("label foo_whsec_bar stays intact")).toBe(
      "label foo_whsec_bar stays intact",
    );
  });

  it("avoids Turkish 'İ' (U+0130) index drift when redacting", () => {
    const turkish = "İİİ prefix sk_live_secret_value_123 suffix";
    expect(redactSecrets(turkish, ["sk_live_secret_value_123"])).toBe(
      "İİİ prefix [REDACTED] suffix",
    );
  });

  it("handles lone UTF-16 surrogates without throwing URIError", () => {
    const loneSurrogate = "bad\uD800pair sk_test_lone999 end";
    expect(redactSecrets(loneSurrogate, ["sk_test_lone999", "lone\uD800sec"])).toBe(
      "bad\uD800pair [REDACTED] end",
    );
  });

  it("runs in strictly linear time without ReDoS on adversarial inputs", () => {
    const adversarial = `${"\\".repeat(25_000)}${"%".repeat(25_000)}pk_live_end123`;
    const start = Date.now();
    const out = redactSecrets(adversarial);
    expect(out).not.toContain("pk_live_end123");
    expect(Date.now() - start).toBeLessThan(1_000);
  });

  it("scrubs C0, DEL, C1, and Unicode line/paragraph separators", () => {
    const dirty = "line1\u0000\u001b[31m\u007f\u0085\u009b\u2028\u2029line2";
    const cleaned = scrubControlChars(dirty);
    expect(cleaned).not.toMatch(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/);
    expect(cleaned).toContain("line1");
    expect(cleaned).toContain("line2");
  });

  it("rejects __proto__ and deeply nested JSON in parseProblemDetails (M-7)", () => {
    expect(
      parseProblemDetails('{"status":400,"detail":"bad","__proto__":{"polluted":true}}'),
    ).toBeNull();
    const deepProblem = `${'{"a":'.repeat(70)}1${"}".repeat(70)}`;
    expect(parseProblemDetails(deepProblem)).toBeNull();
    expect(parseProblemDetails('{"status":409,"code":"conflict","detail":"Conflict."}')).toEqual({
      status: 409,
      code: "conflict",
      detail: "Conflict.",
    });
  });
});

describe("Strict HTTPS anti-SSRF apiBaseUrl & input validation", () => {
  it("accepts canonical public HTTPS root origins", () => {
    expect(isValidApiBaseUrl("https://api.paymos.io")).toBe(true);
    expect(isValidApiBaseUrl("https://api.paymos.io/")).toBe(true);
    expect(normalizeApiBaseUrl("https://api.paymos.io/")).toBe("https://api.paymos.io");
    expect(normalizeApiBaseUrl("https://api.paymos.io:443/")).toBe("https://api.paymos.io");
    expect(normalizeApiBaseUrl("https://api.paymos.io:8443")).toBe("https://api.paymos.io:8443");
    expect(normalizeApiBaseUrl("")).toBe("https://api.paymos.io");
  });

  it("rejects cleartext HTTP and loopback SSRF targets", () => {
    for (const url of [
      "http://api.paymos.io",
      "http://localhost:8080",
      "https://localhost",
      "https://sub.localhost",
      "https://127.0.0.1",
      "https://[::1]",
      "https://0177.0.0.1",
      "https://0x7f.0.0.1",
      "https://2130706433",
    ]) {
      expect(isValidApiBaseUrl(url), url).toBe(false);
      expect(() => normalizeApiBaseUrl(url)).toThrow(PaymosConfigurationError);
    }
  });

  it("rejects RFC1918, CGNAT, cloud metadata, special IPv6, internal suffixes, userinfo, and paths", () => {
    for (const url of [
      "https://10.0.0.1",
      "https://172.16.0.5",
      "https://192.168.1.10",
      "https://100.64.0.1",
      "https://169.254.169.254",
      "https://[::ffff:127.0.0.1]",
      "https://[64:ff9b::127.0.0.1]",
      "https://[fc00::1]",
      "https://[fe80::1]",
      "https://[2001:db8::1]",
      "https://metadata.google.internal",
      "https://printer.local",
      "https://db.internal",
      "https://router.home.arpa",
      "https://intranet",
      "https://api.paymos.io.",
      "https://user:pass@api.paymos.io",
      "https://api.paymos.io/v1",
      "https://api.paymos.io?foo=bar",
      "https://api.paymos.io#frag",
      "https://api.paymos.io:0",
      "https://api.paymos.io:0443",
      "https://api.paymos.io:65536",
      "https://api.paymos.io\\@evil.example",
      "javascript:alert(1)",
    ]) {
      expect(isValidApiBaseUrl(url), url).toBe(false);
      expect(() => normalizeApiBaseUrl(url)).toThrow(PaymosConfigurationError);
    }
  });

  it("enforces Payment-only keys (pk_*), matching sk_* environment, and invoice input formats", () => {
    expect(validatePaymentApiKey("pk_live_abc123")).toEqual({
      apiKey: "pk_live_abc123",
      env: "live",
    });
    expect(validatePaymentApiKey("pk_test_abc123")).toEqual({
      apiKey: "pk_test_abc123",
      env: "test",
    });
    expect(() => validatePaymentApiKey("rk_live_payout123")).toThrow(PaymosConfigurationError);
    expect(() => validatePaymentApiKey("rk_test_payout123")).toThrow(PaymosConfigurationError);
    expect(() => validatePaymentApiKey("sk_live_wrong")).toThrow(PaymosConfigurationError);
    expect(() => validatePaymentApiKey("pk_test_bad:colon")).toThrow(PaymosConfigurationError);

    expect(validatePaymentApiSecret("sk_test_ok123", "test")).toBe("sk_test_ok123");
    expect(() => validatePaymentApiSecret("rs_test_wrong", "test")).toThrow(
      PaymosConfigurationError,
    );
    expect(() => validatePaymentApiSecret("sk_live_mismatch", "test")).toThrow(
      PaymosConfigurationError,
    );
    expect(() => validatePaymentApiSecret("whsec_wrong", "live")).toThrow(
      PaymosConfigurationError,
    );

    expect(validateProjectId("prj_abc_123")).toBe("prj_abc_123");
    expect(() => validateProjectId("inv_wrong")).toThrow(PaymosConfigurationError);
    expect(validatePositiveDecimalAmount("47.00")).toBe("47.00");
    expect(() => validatePositiveDecimalAmount("0.00")).toThrow(PaymosConfigurationError);
    expect(() => validatePositiveDecimalAmount("-10.00")).toThrow(PaymosConfigurationError);
    expect(normalizeCurrency("xaut")).toBe("XAUT");
    expect(() => normalizeCurrency("BTC")).toThrow(PaymosConfigurationError);
    expect(normalizeOptionalDepositNetwork("trc20")).toBe("TRC20");
    expect(() => normalizeOptionalDepositNetwork("tron")).toThrow(/TRC20/);
  });

  it("rejects deposit network paired with fiat currency and counts Unicode scalars for title (L-3)", async () => {
    const fetchMock = vi.fn(
      async () =>
        new Response(
          JSON.stringify({ invoice_id: "inv_emoji_ok", status: "awaiting_client" }),
          { status: 201 },
        ),
    );
    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock as typeof globalThis.fetch,
    });

    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        network: "TRC20",
        externalOrderId: "ord-fiat-net",
      }),
    ).rejects.toThrow(/crypto-priced invoices/i);
    expect(fetchMock).not.toHaveBeenCalled();

    // 200 emoji = 400 UTF-16 code units but 200 Unicode scalars -> allowed
    const twoHundredEmoji = "🚀".repeat(200);
    const ok = await client.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "ord-emoji-200",
      title: twoHundredEmoji,
    });
    expect(ok.invoice_id).toBe("inv_emoji_ok");

    // 201 Unicode scalars -> rejected
    await expect(
      client.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-emoji-201",
        title: "🚀".repeat(201),
      }),
    ).rejects.toThrow(/at most 200/i);
  });
});

describe("Node https.request CORS-free Electron transport adapter (C-1)", () => {
  it("sends TLS 1.2+ https.request with exact User-Agent and handles 200 JSON responses", async () => {
    const mock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 200,
        headers: { "content-type": "application/json" },
        destroy: vi.fn(),
        resume: vi.fn(),
      });
      cb(res);
      queueMicrotask(() => {
        res.emit("data", Buffer.from('{"invoice_id":"inv_node_1","status":"paid"}'));
        res.emit("end");
      });
    });

    const nodeFetch = createNodeHttpsFetch(mock.module);
    const client = new PaymosClient({
      apiKey: "pk_test_node",
      apiSecret: "sk_test_node",
      fetch: nodeFetch,
      clock: () => 1_700_000_000_000,
    });

    const inv = await client.getInvoice("inv_node_1");
    expect(inv.status).toBe("paid");
    expect(mock.calls).toHaveLength(1);
    expect(mock.calls[0]).toMatchObject({
      protocol: "https:",
      hostname: "api.paymos.io",
      path: "/v1/invoices/inv_node_1",
      method: "GET",
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
    });
    expect(mock.calls[0]?.headers["user-agent"]).toBe(PAYMOS_USER_AGENT);
    expect(mock.calls[0]?.headers["Accept-Encoding"]).toBe("identity");
    expect(mock.calls[0]?.headers.authorization).toMatch(/^HMAC-SHA256 pk_test_node:/);
  });

  it("handles unsupported statuses (undefined, 101), non-Latin1 headers, sync req.end throw, post-header abort, and premature close (M-R2-2)", async () => {
    // 1. statusCode: undefined
    const resDestroy1 = vi.fn();
    const undefStatusMock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: undefined,
        headers: {},
        destroy: resDestroy1,
        resume: vi.fn(),
      });
      cb(res);
    });
    await expect(
      createNodeHttpsFetch(undefStatusMock.module)("https://api.paymos.io/v1/time"),
    ).rejects.toThrow(/unsupported HTTP status/i);
    expect(resDestroy1).toHaveBeenCalled();

    // 2. statusCode: 101
    const resDestroy2 = vi.fn();
    const status101Mock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 101,
        headers: {},
        destroy: resDestroy2,
        resume: vi.fn(),
      });
      cb(res);
    });
    await expect(
      createNodeHttpsFetch(status101Mock.module)("https://api.paymos.io/v1/time"),
    ).rejects.toThrow(/unsupported HTTP status/i);
    expect(resDestroy2).toHaveBeenCalled();

    // 3. Non-Latin1 response header throws inside Headers construction -> caught cleanly in callback try/catch
    const resDestroy3 = vi.fn();
    const nonLatin1Mock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 200,
        headers: { "x-bad-header": "тест\u2603" },
        destroy: resDestroy3,
        resume: vi.fn(),
      });
      cb(res);
    });
    await expect(
      createNodeHttpsFetch(nonLatin1Mock.module)("https://api.paymos.io/v1/time"),
    ).rejects.toThrow(TypeError);
    expect(resDestroy3).toHaveBeenCalled();

    // 4. Synchronous throw in req.end() cleans up AbortSignal and destroys req
    const syncDestroy = vi.fn();
    const syncThrowModule: NodeHttpsModuleLike = {
      request() {
        const req = Object.assign(new EventEmitter(), {
          write: () => true,
          end() {
            throw new Error("sync write/end failure");
          },
          destroy: syncDestroy,
        });
        return req;
      },
    };
    const syncAbort = new AbortController();
    await expect(
      createNodeHttpsFetch(syncThrowModule)("https://api.paymos.io/v1/time", {
        signal: syncAbort.signal,
      }),
    ).rejects.toThrow(/sync write\/end failure/);
    expect(syncDestroy).toHaveBeenCalled();

    // 5. Post-header abort fails an active body stream cleanly
    const resDestroy5 = vi.fn();
    let streamRes5: (EventEmitter & NodeHttpsIncomingMessageLike) | null = null;
    const postHeaderAbortMock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 200,
        headers: { "content-type": "application/json" },
        destroy: resDestroy5,
        resume: vi.fn(),
      });
      streamRes5 = res;
      cb(res);
    });
    const abortCtrl = new AbortController();
    const resp5 = await createNodeHttpsFetch(postHeaderAbortMock.module)(
      "https://api.paymos.io/v1/time",
      { signal: abortCtrl.signal },
    );
    expect(streamRes5).not.toBeNull();
    const readPromise5 = resp5.text();
    abortCtrl.abort();
    await expect(readPromise5).rejects.toThrow(/aborted/i);
    expect(resDestroy5).toHaveBeenCalled();

    // 6. Premature res 'close' before 'end' fails active stream cleanly
    const prematureCloseMock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 200,
        headers: { "content-type": "application/json" },
        destroy: vi.fn(),
        resume: vi.fn(),
      });
      cb(res);
      queueMicrotask(() => {
        res.emit("data", Buffer.from('{"partial":'));
        res.emit("close");
      });
    });
    const resp6 = await createNodeHttpsFetch(prematureCloseMock.module)(
      "https://api.paymos.io/v1/time",
    );
    await expect(resp6.text()).rejects.toThrow(/closed prematurely/i);
  });

  it("refuses HTTP 3xx redirects fail-closed and destroys socket in Node https transport", async () => {
    const resDestroy = vi.fn();
    const mock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 302,
        headers: { location: "https://evil.example/redirect" },
        destroy: resDestroy,
        resume: vi.fn(),
      });
      cb(res);
    });

    const client = new PaymosClient({
      apiKey: "pk_test_node",
      apiSecret: "sk_test_node",
      fetch: createNodeHttpsFetch(mock.module),
    });

    await expect(client.getInvoice("inv_redir")).rejects.toThrow(/redirects are disabled/i);
    expect(resDestroy).toHaveBeenCalled();
  });

  it("enforces streaming maxResponseBytes overflow and aborts stalled timeouts in Node https transport", async () => {
    const resDestroy = vi.fn();
    const overflowMock = createMockNodeHttps((_opts, _req, cb) => {
      const res = Object.assign(new EventEmitter(), {
        statusCode: 200,
        headers: { "content-type": "application/json" },
        destroy: resDestroy,
        resume: vi.fn(),
      });
      cb(res);
      queueMicrotask(() => {
        res.emit("data", Buffer.alloc(1_024, 0x61));
      });
    });

    const overflowClient = new PaymosClient({
      apiKey: "pk_test_node",
      apiSecret: "sk_test_node",
      maxResponseBytes: 256,
      fetch: createNodeHttpsFetch(overflowMock.module, { maxResponseBytes: 256 }),
    });
    await expect(overflowClient.getInvoice("inv_big")).rejects.toThrow(
      /exceeds the maximum allowed size/i,
    );
    expect(resDestroy).toHaveBeenCalled();

    let destroyedOnTimeout = false;
    const stallMock = createMockNodeHttps((_opts, req) => {
      const origDestroy = req.destroy.bind(req);
      req.destroy = (err?: Error) => {
        destroyedOnTimeout = true;
        return origDestroy(err);
      };
    });

    await expect(
      fetchPaymosServerTime({
        baseUrl: "https://api.paymos.io",
        timeoutMs: 1_000,
        fetch: createNodeHttpsFetch(stallMock.module),
      }),
    ).rejects.toThrow(PaymosError);
    expect(destroyedOnTimeout).toBe(true);

    // Rejects non-HTTPS URL passed directly to Node HTTPS transport
    const directFetch = createNodeHttpsFetch(stallMock.module);
    await expect(directFetch("http://api.paymos.io/v1/time")).rejects.toThrow(
      PaymosConfigurationError,
    );
  });
});

describe("PaymosClient transport hardening, invoice ID validation & retry matrix", () => {
  it("refuses HTTP 3xx redirects fail-closed and sends redirect:'manual'", async () => {
    const fetchMock = vi.fn(async (_url: string | URL | Request, init?: RequestInit) => {
      expect(init?.redirect).toBe("manual");
      return new Response("", {
        status: 302,
        headers: { Location: "https://evil.example/steal" },
      });
    });

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: fetchMock as typeof globalThis.fetch,
      clock: () => 1_700_000_000_000,
    });

    await expect(client.getInvoice("inv_123")).rejects.toThrow(/redirects are disabled/i);
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it("validates returned invoice_id and rejects mismatched IDs on getInvoice (M-4)", async () => {
    const badIdFetch = vi.fn(
      async () => new Response('{"invoice_id":"evil_not_inv","status":"paid"}', { status: 200 }),
    );
    const client1 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: badIdFetch as typeof globalThis.fetch,
    });
    await expect(
      client1.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-1",
      }),
    ).rejects.toThrow(/invalid invoice_id/i);

    const mismatchFetch = vi.fn(
      async () => new Response('{"invoice_id":"inv_other_999","status":"paid"}', { status: 200 }),
    );
    const client2 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: mismatchFetch as typeof globalThis.fetch,
    });
    await expect(client2.getInvoice("inv_expected_123")).rejects.toThrow(/mismatched invoice_id/i);

    // Rejects leading/trailing whitespace in returned invoice_id (L-R2-1)
    const wsFetch = vi.fn(
      async () => new Response('{"invoice_id":" inv_ws_1 ","status":"paid"}', { status: 200 }),
    );
    const client3 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: wsFetch as typeof globalThis.fetch,
    });
    await expect(
      client3.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-ws",
      }),
    ).rejects.toThrow(/invalid invoice_id/i);
    await expect(client3.getInvoice("inv_ws_1")).rejects.toThrow(/mismatched invoice_id/i);
  });

  it("enforces Content-Length and streaming maxResponseBytes cap", async () => {
    const declaredBigFetch = vi.fn(
      async () => new Response("ok", { status: 200, headers: { "Content-Length": "9999" } }),
    );
    const client1 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxResponseBytes: 512,
      fetch: declaredBigFetch as typeof globalThis.fetch,
    });
    await expect(client1.getInvoice("inv_123")).rejects.toThrow(/exceeds the maximum allowed size/i);

    const stream = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(2_048).fill(0x61));
        controller.close();
      },
    });
    const streamFetch = vi.fn(async () => new Response(stream, { status: 200 }));
    const client2 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      maxResponseBytes: 512,
      fetch: streamFetch as typeof globalThis.fetch,
    });
    await expect(client2.getInvoice("inv_123")).rejects.toThrow(/exceeds the maximum allowed size/i);
  });

  it("rejects prototype-polluting keys, excessive JSON nesting depth, and out-of-range server_time (M-6)", async () => {
    const protoFetch = vi.fn(
      async () =>
        new Response('{"invoice_id":"inv_1","status":"paid","__proto__":{"polluted":true}}', {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
    );

    const client1 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: protoFetch as typeof globalThis.fetch,
    });
    await expect(client1.getInvoice("inv_1")).rejects.toThrow(/prototype-polluting/i);

    const deepJson = `${'{"a":'.repeat(70)}1${"}".repeat(70)}`;
    const deepFetch = vi.fn(async () => new Response(deepJson, { status: 200 }));
    const client2 = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: deepFetch as typeof globalThis.fetch,
    });
    await expect(client2.getInvoice("inv_1")).rejects.toThrow(/nesting depth/i);

    const hugeTimeFetch = vi.fn(
      async () => new Response(JSON.stringify({ server_time: Number.MAX_SAFE_INTEGER }), { status: 200 }),
    );
    await expect(
      fetchPaymosServerTime({ fetch: hugeTimeFetch as typeof globalThis.fetch }),
    ).rejects.toThrow(/valid server_time/i);
    expect(formatUnixSecondsIso(Number.MAX_SAFE_INTEGER)).toBe("out-of-range");
  });

  it("retries GET on 503, retries POST on 429 (L-4), never retries POST on 500, and redacts secrets", async () => {
    let getCalls = 0;
    const getFetch = vi.fn(async () => {
      getCalls += 1;
      if (getCalls === 1) {
        return new Response("busy", { status: 503, headers: { "Retry-After": "1" } });
      }
      return new Response('{"invoice_id":"inv_retry","status":"paid"}', { status: 200 });
    });
    const sleepCalls: number[] = [];

    const client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: getFetch as typeof globalThis.fetch,
      sleep: async (ms) => {
        sleepCalls.push(ms);
      },
    });
    const inv = await client.getInvoice("inv_retry");
    expect(inv.status).toBe("paid");
    expect(getCalls).toBe(2);
    expect(sleepCalls).toEqual([1_000]);

    // POST retries on 429 per contract.json
    let post429Calls = 0;
    const post429Fetch = vi.fn(async () => {
      post429Calls += 1;
      if (post429Calls === 1) {
        return new Response("rate limited", { status: 429, headers: { "Retry-After": "1" } });
      }
      return new Response('{"invoice_id":"inv_429_ok","status":"awaiting_client"}', { status: 201 });
    });
    const post429Client = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      fetch: post429Fetch as typeof globalThis.fetch,
      sleep: async () => undefined,
    });
    const created = await post429Client.createInvoice({
      projectId: "prj_1",
      amount: "10.00",
      currency: "USD",
      externalOrderId: "ord-429",
    });
    expect(created.invoice_id).toBe("inv_429_ok");
    expect(post429Calls).toBe(2);

    // POST never retries on 500 and redacts error secrets
    const postFetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          status: 500,
          code: "server",
          detail: "Upstream echoed sk_test_secret_leak_999",
        }),
        { status: 500, headers: { Authorization: "HMAC-SHA256 pk_test_key:abc" } },
      );
    });
    const postClient = new PaymosClient({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret_leak_999",
      fetch: postFetch as typeof globalThis.fetch,
      sleep: async () => undefined,
    });

    try {
      await postClient.createInvoice({
        projectId: "prj_1",
        amount: "10.00",
        currency: "USD",
        externalOrderId: "ord-1",
      });
      expect.unreachable("should throw PaymosApiError");
    } catch (err) {
      expect(err).toBeInstanceOf(PaymosApiError);
      expect(postFetch).toHaveBeenCalledTimes(1);
      expect((err as PaymosApiError).message).not.toContain("sk_test_secret_leak_999");
      expect((err as PaymosApiError).headers.get("authorization")).toBe("[REDACTED]");
    }
  });
});

describe("Webhook header parsing and offline verification hardening", () => {
  it("fails closed on leading-zero t=, out-of-range t=, uppercase hex, whitespace, duplicate t=, and unknown keys", () => {
    expect(parsePaymosWebhookSignatureHeader("t=01700000000,v1=" + "a".repeat(64))).toBeNull();
    expect(
      parsePaymosWebhookSignatureHeader(`t=${Number.MAX_SAFE_INTEGER},v1=${"a".repeat(64)}`),
    ).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000,v1=" + "A".repeat(64))).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000, v1=" + "a".repeat(64))).toBeNull();
    expect(
      parsePaymosWebhookSignatureHeader("t=1700000000,t=1700000001,v1=" + "a".repeat(64)),
    ).toBeNull();
    expect(parsePaymosWebhookSignatureHeader("t=1700000000,v2=" + "a".repeat(64))).toBeNull();
  });

  it("supports dual-v1 secret rotation across multiple rotation secrets", async () => {
    const body =
      '{"event_id":"evt_rot","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    const signed = await signPaymosWebhook({
      secret: "whsec_old_secret",
      secondarySecret: "whsec_new_secret",
      timestamp: 1700000000,
      rawBody: body,
    });

    const okRot = await verifyPaymosWebhookSignature({
      secret: ["whsec_unrelated", "whsec_new_secret"],
      signatureHeader: signed.header,
      rawBody: body,
      nowSeconds: 1700000100,
      toleranceSeconds: 300,
    });
    expect(okRot.valid).toBe(true);
    if (okRot.valid) {
      expect(okRot.matchedSecretIndex).toBe(1);
      expect(okRot.matchedIndex).toBe(1);
    }
  });

  it("rejects stale replay timestamps, empty secrets, and unpaired UTF-16 surrogates (L-2)", async () => {
    const body =
      '{"event_id":"evt_stale","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1"}}';
    const signed = await signPaymosWebhook({
      secret: "whsec_old_secret",
      timestamp: 1700000000,
      rawBody: body,
    });

    const stale = await verifyPaymosWebhookSignature({
      secret: "whsec_old_secret",
      signatureHeader: signed.header,
      rawBody: body,
      nowSeconds: 1700000500,
      toleranceSeconds: 300,
    });
    expect(stale.valid).toBe(false);
    if (!stale.valid) {
      expect(stale.reason).toBe("timestamp_skew");
    }

    const emptySec = await verifyPaymosWebhookSignature({
      secret: "",
      signatureHeader: signed.header,
      rawBody: body,
      nowSeconds: 1700000000,
    });
    expect(emptySec.valid).toBe(false);
    if (!emptySec.valid) {
      expect(emptySec.reason).toBe("empty_secret");
    }

    const loneSurrogate = await verifyPaymosWebhookSignature({
      secret: "whsec_old_secret",
      signatureHeader: signed.header,
      rawBody: '{"bad":"\uD800"}',
      nowSeconds: 1700000000,
    });
    expect(loneSurrogate.valid).toBe(false);
    if (!loneSurrogate.valid) {
      expect(loneSurrogate.reason).toBe("invalid_body");
    }
  });

  it("rejects prototype-polluting and invalid-UTF-8 payloads even when validly signed", async () => {
    const evilBody =
      '{"event_id":"evt_evil","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"__proto__":{"admin":true}}}';
    const evilSigned = await signPaymosWebhook({
      secret: "whsec_old_secret",
      timestamp: 1700000000,
      rawBody: evilBody,
    });
    const evilInspected = await verifyAndInspectPaymosWebhook({
      secret: "whsec_old_secret",
      signatureHeader: evilSigned.header,
      rawBody: evilBody,
      nowSeconds: 1700000000,
    });
    expect(evilInspected.ok).toBe(false);
    if (!evilInspected.ok) {
      expect(evilInspected.stage).toBe("payload");
      expect(evilInspected.reason).toBe("unsafe_json_payload");
    }

    const badUtf8 = new Uint8Array([0xff, 0xfe, 0xfd]);
    const badUtf8Signed = await signPaymosWebhook({
      secret: "whsec_old_secret",
      timestamp: 1700000000,
      rawBody: badUtf8,
    });
    const badUtf8Res = await verifyAndInspectPaymosWebhook({
      secret: "whsec_old_secret",
      signatureHeader: badUtf8Signed.header,
      rawBody: badUtf8,
      nowSeconds: 1700000000,
    });
    expect(badUtf8Res.ok).toBe(false);
    if (!badUtf8Res.ok) {
      expect(badUtf8Res.reason).toBe("invalid_utf8");
    }
  });
});
