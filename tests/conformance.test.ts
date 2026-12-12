import { describe, expect, it } from "vitest";
import {
  PAYMOS_API_BASE_URL,
  PAYMOS_CRYPTO_ASSETS,
  PAYMOS_CURRENCIES,
  PAYMOS_DEPOSIT_NETWORKS,
  PAYMOS_DEPOSIT_ONLY_NETWORKS,
  PAYMOS_FIAT_CURRENCIES,
  PAYMOS_GOLD_BACKED_ASSETS,
  PAYMOS_INVOICE_STATUSES,
  PAYMOS_STABLECOINS,
  PAYMOS_TIMESTAMP_HEADER,
  PAYMOS_WEBHOOK_EVENTS,
  PAYMOS_WITHDRAWAL_NETWORKS,
  isPaymosDepositNetwork,
  isPaymosStablecoin,
  isPaymosWithdrawalNetwork,
} from "../src/constants.js";
import {
  buildCanonicalQuery,
  computeBodyHash,
  encodePathSegment,
  rfc3986Encode,
  signPaymosRequest,
} from "../src/signing.js";
import {
  signPaymosWebhook,
  signPaymosWebhookPayload,
  verifyAndInspectPaymosWebhook,
  verifyPaymosWebhookSignature,
} from "../src/webhooks.js";

describe("Paymos canonical product constants", () => {
  it("pins 4 stablecoins and 1 separate gold-backed XAUT asset", () => {
    expect(PAYMOS_API_BASE_URL).toBe("https://api.paymos.io");
    expect(PAYMOS_STABLECOINS).toEqual(["USDT", "USDC", "USD1", "DAI"]);
    expect(PAYMOS_GOLD_BACKED_ASSETS).toEqual(["XAUT"]);
    expect(PAYMOS_CRYPTO_ASSETS).toEqual(["USDT", "USDC", "USD1", "DAI", "XAUT"]);
    const goldAsset = "XAUT"; // never classified as a stablecoin
    expect(isPaymosStablecoin(goldAsset)).toBe(false);
    expect(isPaymosStablecoin("USDT")).toBe(true);
  });

  it("pins 13 mainnet deposit networks (TRC20 for Tron) and 11 withdrawal networks (NEAR/SUI deposit-only)", () => {
    expect(PAYMOS_DEPOSIT_NETWORKS).toEqual([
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
    ]);
    expect(PAYMOS_DEPOSIT_NETWORKS).toHaveLength(13);
    expect(isPaymosDepositNetwork("TRC20")).toBe(true);
    expect(isPaymosDepositNetwork("tron")).toBe(false);
    expect(isPaymosDepositNetwork("TRON")).toBe(false);

    expect(PAYMOS_WITHDRAWAL_NETWORKS).toHaveLength(11);
    expect(PAYMOS_DEPOSIT_ONLY_NETWORKS).toEqual(["NEAR", "SUI"]);
    expect(isPaymosWithdrawalNetwork("NEAR")).toBe(false);
    expect(isPaymosWithdrawalNetwork("SUI")).toBe(false);
    expect(isPaymosWithdrawalNetwork("TRC20")).toBe(true);
  });

  it("pins 45 ISO-4217 fiat currencies, 50 total currencies, 9 invoice statuses, and 18 webhook events", () => {
    expect(PAYMOS_FIAT_CURRENCIES).toHaveLength(45);
    expect(PAYMOS_CURRENCIES).toHaveLength(50);
    expect(PAYMOS_INVOICE_STATUSES).toHaveLength(9);
    expect(PAYMOS_WEBHOOK_EVENTS).toHaveLength(18);
  });
});

describe("SDK conformance request signing vectors (contract.json)", () => {
  it("matches canonical post_signing vector", async () => {
    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "POST",
      path: "/v1/invoices",
      query: "",
      body: '{"amount":"10.00"}',
    });

    expect(result.bodyHash).toBe(
      "e9eb495accbce2a0e95bbe079b9f9e42ccae20371c1516e3ed3036d2a787cf53",
    );
    expect(result.signature).toBe("AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=");
    expect(result.authorization).toBe(
      "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
    );
    expect(result.headers).toEqual({
      Authorization: "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=",
      [PAYMOS_TIMESTAMP_HEADER]: "1700000000",
    });
  });

  it("matches canonical post_empty_body_signing vector (empty body hash is '', never sha256(''))", async () => {
    expect(await computeBodyHash("")).toBe("");
    expect(await computeBodyHash(undefined)).toBe("");
    expect(await computeBodyHash(new Uint8Array(0))).toBe("");

    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: 1700000000,
      method: "POST",
      path: "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel",
      query: "",
      body: "",
    });

    expect(result.bodyHash).toBe("");
    expect(result.signature).toBe("3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=");
    expect(result.authorization).toBe(
      "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=",
    );
  });

  it("matches canonical get_query_signing vector with RFC 3986 sorted query", async () => {
    const canonicalQuery = buildCanonicalQuery({
      status: ["paid_over", "paid"],
      project_id: "prj/a",
      limit: 50,
    });
    expect(canonicalQuery).toBe("?limit=50&project_id=prj%2Fa&status=paid&status=paid_over");

    const result = await signPaymosRequest({
      apiKey: "pk_test_key",
      apiSecret: "sk_test_secret",
      timestamp: "1700000000",
      method: "GET",
      path: "/v1/invoices",
      query: canonicalQuery,
      body: "",
    });

    expect(result.signature).toBe("O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=");
  });

  it("encodes RFC 3986 reserved chars (!'()*) and supports URLSearchParams sorting", () => {
    expect(rfc3986Encode("a!b'c(d)e*f")).toBe("a%21b%27c%28d%29e%2Af");
    expect(() => rfc3986Encode("bad\uD800surrogate")).toThrow(TypeError);

    const usp = new URLSearchParams();
    usp.append("status", "paid_over");
    usp.append("status", "paid");
    usp.append("limit", "25");
    expect(buildCanonicalQuery(usp)).toBe("?limit=25&status=paid&status=paid_over");
  });

  it("rejects path traversal, leading-zero timestamps, and unpaired UTF-16 surrogates in body", async () => {
    expect(() => encodePathSegment("../admin")).toThrow(TypeError);
    expect(() => encodePathSegment("inv_1/cancel")).toThrow(TypeError);
    expect(() => encodePathSegment("inv_%2e%2e")).toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "01700000000",
        method: "GET",
        path: "/v1/invoices",
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "GET",
        path: "/v1/invoices/../secrets",
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      signPaymosRequest({
        apiKey: "pk_test_key",
        apiSecret: "sk_test_secret",
        timestamp: "1700000000",
        method: "POST",
        path: "/v1/invoices",
        body: '{"bad":"\uD800"}',
      }),
    ).rejects.toThrow(/invalid UTF-8/i);
    await expect(
      signPaymosWebhookPayload("whsec_test_secret", 1700000000, '{"bad":"\uD800"}'),
    ).rejects.toThrow(/invalid UTF-8/i);
  });
});

describe("SDK conformance webhook vectors (contract.json)", () => {
  it("verifies canonical dual-v1 webhook vector", async () => {
    const rawBody =
      '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}';
    const expectedSig = "8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b";
    const header = `t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff,v1=${expectedSig}`;

    const signed = await signPaymosWebhook({
      secret: "whsec_test_secret",
      timestamp: 1700000000,
      rawBody,
    });
    expect(signed.signature).toBe(expectedSig);

    const verified = await verifyPaymosWebhookSignature({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });

    expect(verified.valid).toBe(true);
    if (verified.valid) {
      expect(verified.matchedSignature).toBe(expectedSig);
      expect(verified.matchedIndex).toBe(1);
      expect(verified.signatureCount).toBe(2);
      expect(verified.skewSeconds).toBe(0);
    }

    const inspected = await verifyAndInspectPaymosWebhook({
      secret: "whsec_test_secret",
      signatureHeader: header,
      rawBody,
      nowSeconds: 1700000000,
      toleranceSeconds: 300,
    });
    expect(inspected.ok).toBe(true);
    if (inspected.ok) {
      expect(inspected.eventId).toBe("evt_123");
      expect(inspected.eventType).toBe("invoice.paid");
      expect(inspected.knownEventType).toBe(true);
      expect(inspected.version).toBe(1);
    }
  });

  const tonVectors = [
    {
      name: "invoice_raw",
      header:
        "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
      rawBody:
        '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    },
    {
      name: "withdrawal_raw",
      header:
        "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
      rawBody:
        '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
      name: "refund_raw",
      header:
        "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
      rawBody:
        '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
    },
    {
      name: "channel_deposit_raw",
      header:
        "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
      rawBody:
        '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
      name: "invoice_friendly",
      header:
        "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
      rawBody:
        '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    },
    {
      name: "withdrawal_friendly",
      header:
        "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
      rawBody:
        '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
      name: "refund_friendly",
      header:
        "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
      rawBody:
        '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
    },
    {
      name: "channel_deposit_friendly",
      header:
        "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
      rawBody:
        '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
      name: "invoice_v1",
      header:
        "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
      rawBody:
        '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
    },
    {
      name: "withdrawal_v1",
      header:
        "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
      rawBody:
        '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
      name: "refund_v1",
      header:
        "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
      rawBody:
        '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
      name: "channel_deposit_v1",
      header:
        "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
      rawBody:
        '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
    },
    {
      name: "invoice_v2",
      header:
        "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
      rawBody:
        '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
    },
    {
      name: "withdrawal_v2",
      header:
        "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
      rawBody:
        '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
      name: "refund_v2",
      header:
        "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
      rawBody:
        '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
    {
      name: "channel_deposit_v2",
      header:
        "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
      rawBody:
        '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
    },
  ];

  for (const vec of tonVectors) {
    it(`verifies TON webhook vector: ${vec.name}`, async () => {
      const result = await verifyAndInspectPaymosWebhook({
        secret: "whsec_sdk_fixture",
        signatureHeader: vec.header,
        rawBody: vec.rawBody,
        nowSeconds: 1700000000,
        toleranceSeconds: 300,
      });
      expect(result.ok).toBe(true);
      if (result.ok) {
        expect(result.knownEventType).toBe(true);
      }
    });
  }
});
