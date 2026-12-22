"use strict";

const { test } = require("node:test");
const assert = require("node:assert");
const {
  parseArgs,
  emailDomain,
  editDistance,
  compareDomains,
  analyzeInvoice,
  verdictFor,
} = require("../bin/invoice-scam-check.js");

test("emailDomain handles plain, angled and bare-domain input", () => {
  assert.strictEqual(emailDomain("billing@Vendor.COM"), "vendor.com");
  assert.strictEqual(emailDomain("Acme Billing <ap@acme.com>"), "acme.com");
  assert.strictEqual(emailDomain("vendor.com"), "vendor.com");
  assert.strictEqual(emailDomain("not an address"), null);
});

test("parseArgs reads flags and positionals", () => {
  const o = parseArgs(["--from", "a@b.com", "--domain", "b.com", "--bank-change", "--amount", "$12,500"]);
  assert.strictEqual(o.from, "a@b.com");
  assert.strictEqual(o.domain, "b.com");
  assert.strictEqual(o.bankChange, true);
  assert.strictEqual(o.amount, 12500);
  const p = parseArgs(["a@b.com", "b.com", "--json"]);
  assert.strictEqual(p.from, "a@b.com");
  assert.strictEqual(p.domain, "b.com");
  assert.strictEqual(p.json, true);
});

test("editDistance counts swaps as one edit", () => {
  assert.strictEqual(editDistance("vendor", "vendor"), 0);
  assert.strictEqual(editDistance("vnedo r".replace(" ", ""), "vendor"), 1);
  assert.strictEqual(editDistance("amazn", "amazon"), 1);
});

test("compareDomains: exact and subdomain", () => {
  assert.strictEqual(compareDomains("vendor.com", "vendor.com").relation, "exact");
  assert.strictEqual(compareDomains("billing.vendor.com", "vendor.com").relation, "subdomain");
});

test("compareDomains catches lookalikes", () => {
  // Visual tricks
  assert.strictEqual(compareDomains("amaz0n.com", "amazon.com").relation, "lookalike");
  assert.strictEqual(compareDomains("arnazon.com", "amazon.com").relation, "lookalike"); // rn -> m
  assert.strictEqual(compareDomains("paypa1.com", "paypal.com").relation, "lookalike");
  // Extra words tacked on
  assert.strictEqual(compareDomains("vendor-billing.com", "vendor.com").relation, "lookalike");
  assert.strictEqual(compareDomains("secure-vendor.com", "vendor.com").relation, "lookalike");
  assert.strictEqual(compareDomains("amaz0n-billing.com", "amazon.com").relation, "lookalike");
  // Same name, different TLD
  assert.strictEqual(compareDomains("vendor.co", "vendor.com").relation, "lookalike");
  assert.strictEqual(compareDomains("vendor.net", "vendor.com").relation, "lookalike");
  // Misspellings / swapped letters
  assert.strictEqual(compareDomains("vnedo r.com".replace(" ", ""), "vendor.com").relation, "lookalike");
  assert.strictEqual(compareDomains("vendro.com", "vendor.com").relation, "lookalike");
  assert.strictEqual(compareDomains("amazn.com", "amazon.com").relation, "lookalike");
  // Vendor name embedded in a longer domain
  assert.strictEqual(compareDomains("vendorpayments-secure.com", "vendor.com").relation, "lookalike");
});

test("compareDomains: unrelated domain is 'different', not lookalike", () => {
  assert.strictEqual(compareDomains("quickbooks.intuit.com", "vendor.com").relation, "different");
  assert.strictEqual(compareDomains("bill.com", "vendor.com").relation, "different");
});

test("analyzeInvoice flags free-mail sender claiming to be a company", () => {
  const r = analyzeInvoice({ from: "acme.billing@gmail.com", domain: "acmesupply.com" });
  assert.ok(r.flags.some((f) => f.level === "high" && /free-mail/.test(f.text)));
  assert.ok(r.risk >= 35);
});

test("analyzeInvoice flags reply-to mismatch and interception", () => {
  const r = analyzeInvoice({
    from: "ap@vendor.com", domain: "vendor.com", replyTo: "ap@vendor-billing.com",
  });
  assert.ok(r.flags.some((f) => f.level === "high" && /lookalike/.test(f.text)));
  const r2 = analyzeInvoice({
    from: "ap@vendor.com", domain: "vendor.com", replyTo: "someone@gmail.com",
  });
  assert.ok(r2.flags.some((f) => f.level === "high" && /free-mail/.test(f.text)));
});

test("bank-change alone is never a clean result", () => {
  const r = analyzeInvoice({ from: "ap@vendor.com", domain: "vendor.com", bankChange: true });
  assert.ok(r.risk >= 35);
  assert.notStrictEqual(verdictFor(r.risk).level, "NO RED FLAGS FOUND");
});

test("clean invoice: exact domain, no flags, verdict still says verify by phone", () => {
  const r = analyzeInvoice({ from: "invoices@vendor.com", domain: "vendor.com" });
  assert.strictEqual(r.flags.length, 0);
  const v = verdictFor(r.risk);
  assert.strictEqual(v.level, "NO RED FLAGS FOUND");
  assert.match(v.text, /still verify bank details by phone before paying/);
});

test("verdict NEVER calls an invoice safe, at any risk level", () => {
  for (const risk of [0, 5, 14, 15, 34, 35, 59, 60, 100, 200]) {
    const v = verdictFor(risk);
    assert.ok(!/\bsafe\b/i.test(v.text), `verdict at risk ${risk} must not say "safe": ${v.text}`);
    assert.ok(!/\bsafe\b/i.test(v.level), `verdict level at risk ${risk} must not say "safe"`);
  }
});

test("full analysis output never declares an invoice safe", () => {
  const scenarios = [
    { from: "invoices@vendor.com", domain: "vendor.com" },
    { from: "billing@amaz0n-billing.com", domain: "amazon.com", bankChange: true, urgent: true },
    { from: "x@gmail.com", domain: "vendor.com", replyTo: "y@yahoo.com" },
    { from: "ap@vendor.co", domain: "vendor.com", amount: 50000 },
  ];
  for (const s of scenarios) {
    const r = analyzeInvoice(s);
    const v = verdictFor(r.risk);
    const everything = [v.level, v.text, ...r.flags.map((f) => f.text), ...r.goods].join("\n");
    assert.ok(!/\bsafe\b/i.test(everything), `output must not contain "safe":\n${everything}`);
  }
});
