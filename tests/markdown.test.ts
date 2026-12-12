import { describe, expect, it } from "vitest";
import type { PaymosInvoiceWire } from "../src/client.js";
import {
  buildCreateInvoiceDialogHtml,
  buildResultDialogHtml,
  buildVerifyWebhookDialogHtml,
} from "../src/dialogs.js";
import {
  MAX_NOTE_INVOICES_PER_REFRESH,
  STATUS_SUMMARY_END,
  STATUS_SUMMARY_START,
  escapeHtml,
  escapeMarkdownTableCell,
  escapeMarkdownText,
  extractInvoiceIdsFromNote,
  formatInvoiceMarkdownBlock,
  formatMarkdownCodeSpan,
  sanitizeInvoiceStatus,
  updateNoteInvoiceStatuses,
  validateSafePaymentUrl,
} from "../src/markdown.js";

describe("HTML dialog escaping, bidi stripping & rotation UX", () => {
  it("escapes HTML special characters", () => {
    const raw = `<img src=x onerror="alert('xss')" data-x=\`1\`>&`;
    expect(escapeHtml(raw)).toBe(
      "&lt;img src=x onerror=&quot;alert(&#39;xss&#39;)&quot; data-x=&#96;1&#96;&gt;&amp;",
    );
  });

  it("escapes untrusted projectId, strips bidi overrides (L-1), and lists canonical currencies/networks", () => {
    const html = buildCreateInvoiceDialogHtml({
      defaultCurrency: "USD",
      defaultProjectId: 'prj_1\u202E" autofocus onfocus="alert(1)',
      isTestMode: true,
    });
    expect(html).not.toContain('autofocus onfocus="alert(1)"');
    expect(html).not.toContain("\u202E");
    expect(html).toContain("&quot; autofocus onfocus=&quot;alert(1)");
    expect(html).toContain("Gold-Backed Asset (1)");
    expect(html).toContain('value="XAUT"');
    expect(html).toContain('value="TRC20"');
    expect(html).toContain('value="PLASMA"');
    expect(html).not.toContain("<script");
  });

  it("includes secondarySecretOverride input (M-2) and strips bidi + redacts secrets in result dialogs (L-1)", () => {
    const whHtml = buildVerifyWebhookDialogHtml(true);
    expect(whHtml).toContain('form name="paymosWebhook"');
    expect(whHtml).toContain('name="secondarySecretOverride"');
    expect(whHtml).not.toContain("<script");

    const resHtml = buildResultDialogHtml({
      title: "<b>Result\u202E</b>",
      ok: false,
      statusLabel: "FAIL <img src=x onerror=alert(1)>",
      rows: [{ label: "Secret\u2066", value: "leaked whsec_top_secret_123" }],
      note: "sk_live_hidden_999",
      secrets: ["whsec_top_secret_123", "sk_live_hidden_999"],
    });
    expect(resHtml).not.toContain("<b>Result");
    expect(resHtml).not.toContain("<img");
    expect(resHtml).not.toContain("\u202E");
    expect(resHtml).not.toContain("\u2066");
    expect(resHtml).not.toContain("whsec_top_secret_123");
    expect(resHtml).not.toContain("sk_live_hidden_999");
    expect(resHtml).toContain("[REDACTED]");
  });
});

describe("Payment URL validation & CommonMark / linkify injection defense", () => {
  it("validates hosted Paymos checkout URLs and blocks XSS, Markdown breakout, percent-encoded hosts (M-3), SSRF, and phishing", () => {
    expect(validateSafePaymentUrl("https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX")).toBe(
      "https://pay.paymos.io/i/inv_74BPZFhr9qy9Uz2fbRkdJX",
    );
    expect(validateSafePaymentUrl("https://paymos.io/docs/overview")).toBe(
      "https://paymos.io/docs/overview",
    );

    const maliciousUrls = [
      "javascript:alert(1)",
      "data:text/html,<script>alert(1)</script>",
      "http://pay.paymos.io/i/inv_1",
      "https://evil.example/i/inv_1",
      "https://pay.paymos.io.evil.example/i/inv_1",
      "https://pay%2epaymos.io/i/inv_1",
      "https://paymos%2eio/i/inv_1",
      "https://01.01.01.01/i/inv_1",
      "https://pay.paymos.io@evil.example/i/inv_1",
      "https://pay.paymos.io/i/inv_1)[evil](https://evil.example)",
      "https://pay.paymos.io/i/inv_1<script>",
      'https://pay.paymos.io/i/inv_1" onclick="alert(1)',
      "https://pay.paymos.io/i/inv_1\nmalicious",
      "https://127.0.0.1/i/inv_1",
      "https://169.254.169.254/latest/meta-data",
      "https://localhost/i/inv_1",
    ];

    for (const bad of maliciousUrls) {
      expect(validateSafePaymentUrl(bad), `expected null for ${bad}`).toBeNull();
    }
    expect(
      validateSafePaymentUrl("https://01.01.01.01/i/inv_1", { allowExternalPublicHttps: true }),
    ).toBeNull();
  });

  it("neutralizes CommonMark backtick code-span breakout and markdown-it linkify triggers (H-3)", () => {
    // Status tokens are strictly restricted to safe [a-z0-9_], neutralizing backtick breakouts.
    expect(sanitizeInvoiceStatus("paid")).toBe("paid");
    expect(sanitizeInvoiceStatus("paid` [phish](https://evil.example) `")).toBe("unknown");
    expect(sanitizeInvoiceStatus("confirming|injected\nrow")).toBe("unknown");

    // CommonMark §6.1 code-span fencing
    expect(formatMarkdownCodeSpan("plain")).toBe("`plain`");
    expect(formatMarkdownCodeSpan("a`b")).toBe("``a`b``");
    expect(formatMarkdownCodeSpan("`edge`")).toBe("`` `edge` ``");

    // Linkify-it neutralization (schemes, www., bare TLDs, IDN/Unicode domains, mailto:, emails) while preserving decimals
    expect(escapeMarkdownText("47.00")).toBe("47.00");
    const phishText = escapeMarkdownText(
      "Visit https://evil.example/claim or www.evil.com or evil.io or café.com or paymos.рф or www.123.рф or mailto:phish@evil.com",
    );
    expect(phishText).not.toMatch(/https:\/\//);
    expect(phishText).not.toMatch(/www\.evil/);
    expect(phishText).not.toMatch(/evil\.io/);
    expect(phishText).not.toContain("café.com");
    expect(phishText).not.toContain("paymos.рф");
    expect(phishText).not.toContain("123.рф");
    expect(phishText).toContain("café\\.com");
    expect(phishText).toContain("paymos\\.рф");
    expect(phishText).toContain("123\\.рф");
    expect(phishText).not.toMatch(/mailto:/);
    expect(phishText).not.toMatch(/[^\\]@/);
  });

  it("neutralizes XSS, linkify phishing, bidi overrides, and omits fabricated '0 USD' when amount absent (H-3, L-5)", () => {
    const invoice: PaymosInvoiceWire = {
      invoice_id: "inv_xss_1",
      status: "paid` [phish](https://evil.example) `",
      is_test: true,
      payment_url: "https://pay.paymos.io/i/inv_xss_1",
      order: {
        amount: "47.00",
        currency: "USD",
        products: [
          {
            title:
              "Consulting <script>alert(1)</script> [click](https://evil.example) | \u202Esk_test_leak999",
            quantity: 1,
            unit_amount: "47.00",
          },
        ],
      },
    };

    const block = formatInvoiceMarkdownBlock(invoice, { secrets: ["sk_test_leak999"] });
    expect(block).toContain("<!-- paymos:invoice:inv_xss_1 -->");
    expect(block).toContain("<!-- /paymos:invoice:inv_xss_1 -->");
    expect(block).toContain("Status: `unknown`");
    expect(block).toContain("[Pay 47.00 USD via Paymos](https://pay.paymos.io/i/inv_xss_1)");
    expect(block).not.toContain("<script>");
    expect(block).not.toContain("sk_test_leak999");
    expect(block).not.toContain("\u202E");
    expect(block).not.toContain("https://evil.example");

    // Absent amount & currency -> must NOT fabricate "0 USD" (L-5)
    const noAmountInvoice: PaymosInvoiceWire = {
      invoice_id: "inv_no_amt",
      status: "awaiting_client",
      payment_url: "https://pay.paymos.io/i/inv_no_amt",
    };
    const noAmountBlock = formatInvoiceMarkdownBlock(noAmountInvoice);
    expect(noAmountBlock).not.toContain("0 USD");
    expect(noAmountBlock).toContain("[Pay via Paymos](https://pay.paymos.io/i/inv_no_amt)");
  });

  it("refuses to render an invoice block with an unsafe payment_url", () => {
    const evilInvoice: PaymosInvoiceWire = {
      invoice_id: "inv_bad_url",
      status: "awaiting_client",
      payment_url: "javascript:alert(document.cookie)",
      order: { amount: "10.00", currency: "USD" },
    };
    expect(() => formatInvoiceMarkdownBlock(evilInvoice)).toThrow(/unsafe payment_url/i);
  });

  it("never deletes user note content after unclosed invoice or status-summary markers (H-1)", () => {
    const inv1: PaymosInvoiceWire = {
      invoice_id: "inv_unclosed_1",
      status: "paid",
      is_test: false,
      payment_url: "https://pay.paymos.io/i/inv_unclosed_1",
      order: { amount: "47.00", currency: "USD" },
    };

    const noteWithUnclosedMarkers = [
      "<!-- paymos:invoice:inv_unclosed_1 -->",
      "CRITICAL USER NOTES THAT MUST NEVER BE DELETED",
      "<!-- /paymos:invoice:inv_mismatched_999 -->",
      "PRESERVED AFTER MISMATCHED CLOSE",
      "<!-- /paymos:invoice:inv_unclosed_1 -->",
      "<!-- paymos:invoice:inv_unclosed_1 -->",
      "old stale body",
      "<!-- /paymos:invoice:inv_unclosed_1 -->",
      "",
      STATUS_SUMMARY_START,
      "MORE CRITICAL USER NOTES BETWEEN UNCLOSED SUMMARY AND REAL SUMMARY",
      STATUS_SUMMARY_START,
      "old table",
      STATUS_SUMMARY_END,
    ].join("\n");

    const updated = updateNoteInvoiceStatuses(noteWithUnclosedMarkers, [inv1]);
    expect(updated).toContain("CRITICAL USER NOTES THAT MUST NEVER BE DELETED");
    expect(updated).toContain("PRESERVED AFTER MISMATCHED CLOSE");
    expect(updated).toContain("MORE CRITICAL USER NOTES BETWEEN UNCLOSED SUMMARY AND REAL SUMMARY");
    expect(updated).not.toContain("old stale body");
    expect(updated).not.toContain("old table");
    expect(updated).toContain("Status: `paid`");
  });

  it("updates duplicate invoice blocks, flexible-whitespace markers (M-5), skips invalid IDs (M-4), and caps extraction", () => {
    const markers = Array.from(
      { length: MAX_NOTE_INVOICES_PER_REFRESH + 15 },
      (_, idx) => `<!-- paymos:invoice:inv_cap_${idx} -->`,
    );
    markers.unshift("<!-- paymos:invoice:inv_cap_0 -->");
    const ids = extractInvoiceIdsFromNote(markers.join("\n"));
    expect(ids).toHaveLength(MAX_NOTE_INVOICES_PER_REFRESH);

    const invDup: PaymosInvoiceWire = {
      invoice_id: "inv_dup_1",
      status: "paid",
      is_test: false,
      payment_url: "https://pay.paymos.io/i/inv_dup_1",
      order: { amount: "100.00", currency: "USDT", network: "TRC20" },
    };
    const invalidInv: PaymosInvoiceWire = {
      invoice_id: "not_an_invoice_id",
      status: "paid",
      payment_url: "https://pay.paymos.io/i/not_an_invoice_id",
    };

    const noteBody = [
      "# Billing",
      "<!--   paymos:invoice:inv_dup_1  -->",
      "old block 1",
      "<!--  /paymos:invoice:inv_dup_1   -->",
      "Middle user text",
      "<!-- paymos:invoice:inv_dup_1 -->",
      "old block 2",
      "<!-- /paymos:invoice:inv_dup_1 -->",
    ].join("\n");

    const refreshed = updateNoteInvoiceStatuses(noteBody, [invDup, invalidInv]);
    expect(refreshed).not.toContain("old block 1");
    expect(refreshed).not.toContain("old block 2");
    expect(refreshed).toContain("Middle user text");
    expect(refreshed.split("Status: `paid`")).toHaveLength(3); // both blocks updated!
    expect(refreshed).toContain("| `inv_dup_1` | 100.00 USDT | TRC20 | `paid` | Live |");
    expect(refreshed).not.toContain("not_an_invoice_id");
    expect(escapeMarkdownTableCell("a | b\nc")).toBe("a \\| b c");
  });
});
