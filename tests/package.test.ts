import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { describe, expect, it } from "vitest";

const __dirname = dirname(fileURLToPath(import.meta.url));
const rootDir = resolve(__dirname, "..");

interface TarEntry {
  readonly name: string;
  readonly magic: string;
  readonly size: number;
  readonly data: Buffer;
}

function parseUstarTar(buf: Buffer): TarEntry[] {
  expect(buf.byteLength % 512).toBe(0);
  expect(buf.byteLength).toBeGreaterThanOrEqual(1024);

  const entries: TarEntry[] = [];
  let offset = 0;

  while (offset + 512 <= buf.byteLength) {
    const header = buf.subarray(offset, offset + 512);
    if (header.every((b) => b === 0)) {
      break;
    }

    const name = header.subarray(0, 100).toString("ascii").replace(/\0+$/, "");
    const sizeOctal = header.subarray(124, 136).toString("ascii").replace(/\0.*$/, "").trim();
    const size = Number.parseInt(sizeOctal, 8);
    const magic = header.subarray(257, 263).toString("ascii");

    const storedChecksumOctal = header
      .subarray(148, 156)
      .toString("ascii")
      .replace(/[\0 ]+$/, "")
      .trim();
    const storedChecksum = Number.parseInt(storedChecksumOctal, 8);
    let computedChecksum = 0;
    for (let i = 0; i < 512; i += 1) {
      computedChecksum += i >= 148 && i < 156 ? 0x20 : header[i]!;
    }
    expect(computedChecksum).toBe(storedChecksum);

    offset += 512;
    const data = buf.subarray(offset, offset + size);
    entries.push({ name, magic, size, data });
    offset += Math.ceil(size / 512) * 512;
  }

  return entries;
}

describe("Joplin plugin packaging & publish contract", () => {
  it("matches Joplin plugin repository package.json contract", () => {
    const pkg = JSON.parse(readFileSync(join(rootDir, "package.json"), "utf8")) as Record<
      string,
      unknown
    >;
    expect(pkg.name).toBe("joplin-plugin-paymos");
    expect(pkg.version).toMatch(/^\d+\.\d+\.\d+$/);
    expect(pkg.license).toBe("MIT");
    expect(pkg.author).toBe("Paymos Labs <alex@paymos.io>");
    expect(pkg.homepage).toBe("https://paymos.io/docs/overview");
    expect(pkg.keywords).toEqual(expect.arrayContaining(["joplin-plugin", "paymos"]));
    expect(pkg.files).toEqual(
      expect.arrayContaining(["publish", "README.md", "LICENSE", "SECURITY.md"]),
    );
    expect(pkg.dependencies).toEqual({});
  });

  it("stores icons/paymos-48.png at repo root matching manifest.icons['48'] and .jpl bytes (H-2, L-4)", () => {
    const jplPath = join(rootDir, "publish", "io.paymos.joplin.jpl");
    const jsonPath = join(rootDir, "publish", "io.paymos.joplin.json");
    const srcManifest = JSON.parse(
      readFileSync(join(rootDir, "src", "manifest.json"), "utf8"),
    ) as Record<string, unknown>;
    const publishManifest = JSON.parse(readFileSync(jsonPath, "utf8")) as Record<string, unknown>;
    const jplBytes = readFileSync(jplPath);

    const actualHash = `sha256:${createHash("sha256").update(jplBytes).digest("hex")}`;
    expect(publishManifest._publish_hash).toBe(actualHash);

    const { _publish_hash: _ignored, ...rest } = publishManifest;
    expect(rest).toEqual(srcManifest);
    expect(publishManifest.id).toBe("io.paymos.joplin");
    expect(publishManifest.app_min_version).toBe("2.8");
    expect(publishManifest.platforms).toEqual(["desktop"]);

    // Verify repo-root icon path matches manifest.icons["48"] for joplinapp.org/plugins GitHub raw resolution
    const iconRelPath = (srcManifest.icons as Record<string, string>)["48"]!;
    expect(iconRelPath).toBe("icons/paymos-48.png");
    const repoIconPath = join(rootDir, iconRelPath);
    expect(existsSync(repoIconPath)).toBe(true);
    const repoIconBytes = readFileSync(repoIconPath);

    const entries = parseUstarTar(jplBytes);
    expect(entries.map((e) => e.name)).toEqual(["manifest.json", "index.js", "icons/paymos-48.png"]);

    for (const entry of entries) {
      expect(entry.magic).toBe("ustar\0");
    }

    const packedManifest = JSON.parse(entries[0]!.data.toString("utf8")) as Record<string, unknown>;
    expect(packedManifest).toEqual(srcManifest);

    // Verify PNG header, exact 48x48 dimensions, and byte equality with repo root icon
    const iconBuf = entries[2]!.data;
    expect(iconBuf.equals(repoIconBytes)).toBe(true);
    expect(
      iconBuf.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])),
    ).toBe(true);
    expect(iconBuf.readUInt32BE(16)).toBe(48);
    expect(iconBuf.readUInt32BE(20)).toBe(48);
  });

  it("is readable by system tar (-tf) with exact expected archive entries", () => {
    const jplPath = join(rootDir, "publish", "io.paymos.joplin.jpl");
    const out = execFileSync("tar", ["-tf", jplPath], { encoding: "utf8" });
    const lines = out
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    expect(lines).toEqual(["manifest.json", "index.js", "icons/paymos-48.png"]);
  });

  it("bundles index.js permitting only built-in require('https') and executes cleanly in sandboxed Joplin webview context (C-1)", async () => {
    const jplBytes = readFileSync(join(rootDir, "publish", "io.paymos.joplin.jpl"));
    const entries = parseUstarTar(jplBytes);
    const indexJs = entries.find((e) => e.name === "index.js")!.data.toString("utf8");

    const requireMatches = [
      ...indexJs.matchAll(/\b(?:__)?require\s*\(\s*(['"`])([^'"`]+)\1\s*\)/g),
    ].map((m) => m[2]);
    expect(requireMatches.length).toBeGreaterThan(0);
    for (const spec of requireMatches) {
      expect(spec).toBe("https");
    }
    const withoutShim = indexJs.replace(/var __require =[\s\S]*?throw Error\([^\n]+\n\s*\}\);/, "");
    expect(withoutShim).not.toMatch(/\b(?:__)?require\s*\(\s*(?!['"`])/);

    let registeredOnStart: (() => Promise<void>) | null = null;
    const registeredCommands: string[] = [];
    const registeredSections: string[] = [];

    const mockJoplin = {
      plugins: {
        register(plugin: { onStart: () => Promise<void> }) {
          registeredOnStart = plugin.onStart;
        },
      },
      settings: {
        async registerSection(name: string) {
          registeredSections.push(name);
        },
        async registerSettings() {
          return;
        },
        async value() {
          return "";
        },
      },
      commands: {
        async register(cmd: { name: string }) {
          registeredCommands.push(cmd.name);
        },
        async execute() {
          return;
        },
      },
      views: {
        dialogs: {
          async create(id: string) {
            return id;
          },
          async setHtml() {
            return;
          },
          async setButtons() {
            return;
          },
          async open() {
            return { id: "cancel" };
          },
          async showMessageBox() {
            return 0;
          },
        },
        menus: {
          async create() {
            return;
          },
        },
        toolbarButtons: {
          async create() {
            return;
          },
        },
      },
      workspace: {
        async selectedNote() {
          return null;
        },
      },
      data: {
        async get() {
          return null;
        },
        async put() {
          return;
        },
      },
    };

    const sandbox: Record<string, unknown> = {
      joplin: mockJoplin,
      crypto: globalThis.crypto,
      URL: globalThis.URL,
      URLSearchParams: globalThis.URLSearchParams,
      Headers: globalThis.Headers,
      TextEncoder: globalThis.TextEncoder,
      TextDecoder: globalThis.TextDecoder,
      AbortController: globalThis.AbortController,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
      fetch: globalThis.fetch,
    };
    sandbox.globalThis = sandbox;

    vm.runInNewContext(indexJs, sandbox, { filename: "index.js" });
    expect(registeredOnStart).toBeTypeOf("function");
    await registeredOnStart!();
    expect(registeredSections).toEqual(["paymos"]);
    expect(registeredCommands).toEqual([
      "paymos.createInvoice",
      "paymos.refreshNoteInvoices",
      "paymos.verifyWebhookOffline",
      "paymos.checkServerTime",
    ]);
  });

  it("activates built-in require('https') inside compiled .jpl bundle when running in Joplin Desktop Electron context (C-1)", async () => {
    const { EventEmitter } = await import("node:events");
    const jplBytes = readFileSync(join(rootDir, "publish", "io.paymos.joplin.jpl"));
    const entries = parseUstarTar(jplBytes);
    const indexJs = entries.find((e) => e.name === "index.js")!.data.toString("utf8");

    let registeredOnStart: (() => Promise<void>) | null = null;
    const registeredCommands = new Map<string, () => Promise<unknown>>();
    let lastDialogHtml = "";
    const httpsRequests: Array<Record<string, unknown>> = [];

    const mockHttps = {
      request(opts: Record<string, unknown>, cb: (res: unknown) => void) {
        httpsRequests.push(opts);
        const req = Object.assign(new EventEmitter(), {
          write() {
            return true;
          },
          end() {
            queueMicrotask(() => {
              const res = Object.assign(new EventEmitter(), {
                statusCode: 200,
                headers: { "content-type": "application/json" },
                destroy() {},
                resume() {},
              });
              cb(res);
              queueMicrotask(() => {
                res.emit("data", Buffer.from(JSON.stringify({ server_time: 1700000000 })));
                res.emit("end");
              });
            });
            return this;
          },
          destroy() {
            return this;
          },
        });
        return req;
      },
    };

    const mockJoplin = {
      plugins: {
        register(plugin: { onStart: () => Promise<void> }) {
          registeredOnStart = plugin.onStart;
        },
      },
      settings: {
        async registerSection() {},
        async registerSettings() {},
        async value(key: string) {
          return key === "apiBaseUrl" ? "https://api.paymos.io" : "";
        },
      },
      commands: {
        async register(cmd: { name: string; execute: () => Promise<unknown> }) {
          registeredCommands.set(cmd.name, cmd.execute);
        },
        async execute(name: string) {
          return registeredCommands.get(name)?.();
        },
      },
      views: {
        dialogs: {
          async create(id: string) {
            return id;
          },
          async setHtml(_h: string, html: string) {
            lastDialogHtml = html;
          },
          async setButtons() {},
          async open() {
            return { id: "ok" };
          },
          async showMessageBox() {
            return 0;
          },
        },
        menus: { async create() {} },
        toolbarButtons: { async create() {} },
      },
      workspace: { async selectedNote() { return null; } },
      data: { async get() { return null; }, async put() {} },
    };

    const sandbox: Record<string, unknown> = {
      joplin: mockJoplin,
      process: { versions: { node: "20.18.0" } },
      require(id: string) {
        if (id === "https") return mockHttps;
        throw new Error(`Unexpected require(${id})`);
      },
      fetch() {
        throw new Error("window.fetch must NOT be called when Node https is available!");
      },
      Response: globalThis.Response,
      ReadableStream: globalThis.ReadableStream,
      crypto: globalThis.crypto,
      URL: globalThis.URL,
      URLSearchParams: globalThis.URLSearchParams,
      Headers: globalThis.Headers,
      TextEncoder: globalThis.TextEncoder,
      TextDecoder: globalThis.TextDecoder,
      AbortController: globalThis.AbortController,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
    };
    sandbox.globalThis = sandbox;

    vm.runInNewContext(indexJs, sandbox, { filename: "index.js" });
    await registeredOnStart!();
    await registeredCommands.get("paymos.checkServerTime")!();

    expect(httpsRequests).toHaveLength(1);
    expect(httpsRequests[0]).toMatchObject({
      protocol: "https:",
      hostname: "api.paymos.io",
      path: "/v1/time",
      minVersion: "TLSv1.2",
      rejectUnauthorized: true,
    });
    expect(lastDialogHtml).toContain("1700000000");
  });

  it("executes createInvoice in a pure-browser vm sandbox with a WebIDL-strict fetch receiver (M-R2-1)", async () => {
    const jplBytes = readFileSync(join(rootDir, "publish", "io.paymos.joplin.jpl"));
    const entries = parseUstarTar(jplBytes);
    const indexJs = entries.find((e) => e.name === "index.js")!.data.toString("utf8");

    let registeredOnStart: (() => Promise<void>) | null = null;
    const registeredCommands = new Map<string, () => Promise<unknown>>();
    let noteBody = "# Browser Sandbox Note";
    const noteId = "11223344556677889900aabbccddeeff";
    let fetchCalls = 0;

    const mockJoplin = {
      plugins: {
        register(plugin: { onStart: () => Promise<void> }) {
          registeredOnStart = plugin.onStart;
        },
      },
      settings: {
        async registerSection() {},
        async registerSettings() {},
        async value(key: string) {
          switch (key) {
            case "apiKey":
              return "pk_test_webidl";
            case "apiSecret":
              return "sk_test_webidl";
            case "projectId":
              return "prj_webidl";
            case "defaultCurrency":
              return "USD";
            case "apiBaseUrl":
              return "https://api.paymos.io";
            default:
              return "";
          }
        },
      },
      commands: {
        async register(cmd: { name: string; execute: () => Promise<unknown> }) {
          registeredCommands.set(cmd.name, cmd.execute);
        },
        async execute(name: string) {
          return registeredCommands.get(name)?.();
        },
      },
      views: {
        dialogs: {
          async create(id: string) {
            return id;
          },
          async setHtml() {},
          async setButtons() {},
          async open() {
            return {
              id: "ok",
              formData: {
                paymosInvoice: {
                  amount: "25.00",
                  currency: "USD",
                  network: "",
                  projectId: "prj_webidl",
                  title: "Browser Test",
                  externalOrderId: "ord-webidl-1",
                },
              },
            };
          },
          async showMessageBox(msg: string) {
            throw new Error(`Unexpected error messageBox: ${msg}`);
          },
        },
        menus: { async create() {} },
        toolbarButtons: { async create() {} },
      },
      workspace: {
        async selectedNote() {
          return { id: noteId, body: noteBody };
        },
      },
      data: {
        async get() {
          return { id: noteId, body: noteBody };
        },
        async put(_path: readonly string[], _q: unknown, body: { body?: string }) {
          if (typeof body.body === "string") noteBody = body.body;
        },
      },
    };

    const sandbox: Record<string, unknown> = {
      joplin: mockJoplin,
      Response: globalThis.Response,
      ReadableStream: globalThis.ReadableStream,
      crypto: globalThis.crypto,
      URL: globalThis.URL,
      URLSearchParams: globalThis.URLSearchParams,
      Headers: globalThis.Headers,
      TextEncoder: globalThis.TextEncoder,
      TextDecoder: globalThis.TextDecoder,
      AbortController: globalThis.AbortController,
      setTimeout: globalThis.setTimeout,
      clearTimeout: globalThis.clearTimeout,
    };
    const ctx = vm.createContext(sandbox);
    const vmGlobal: unknown = vm.runInContext("globalThis", ctx);

    // WebIDL-strict fetch that throws TypeError("Illegal invocation") if bound to PaymosClient
    sandbox.fetch = async function strictWebIdlFetch(
      this: unknown,
      url: string | URL | Request,
    ): Promise<Response> {
      if (this !== undefined && this !== vmGlobal && this !== sandbox) {
        throw new TypeError("Illegal invocation");
      }
      fetchCalls += 1;
      expect(String(url)).toBe("https://api.paymos.io/v1/invoices");
      return new Response(
        JSON.stringify({
          invoice_id: "inv_webidl_1",
          status: "awaiting_client",
          is_test: true,
          payment_url: "https://pay.paymos.io/i/inv_webidl_1",
          order: { amount: "25.00", currency: "USD" },
        }),
        { status: 201, headers: { "Content-Type": "application/json" } },
      );
    };

    vm.runInContext(indexJs, ctx, { filename: "index.js" });
    await registeredOnStart!();
    await registeredCommands.get("paymos.createInvoice")!();

    expect(fetchCalls).toBe(1);
    expect(noteBody).toContain("<!-- paymos:invoice:inv_webidl_1 -->");
    expect(noteBody).toContain("https://pay.paymos.io/i/inv_webidl_1");
  });
});
