#!/usr/bin/env node
"use strict";

/**
 * invoice-scam-check
 *
 * Is this invoice real? Checks the red flags in an invoice email —
 * lookalike sender domains, reply-to tricks, free-mail senders
 * claiming to be a company, "new bank details" pressure — and grades
 * whether the sender's domain can be spoofed, using public DNS only.
 * No passwords, no logins, no signup.
 *
 * This tool NEVER declares an invoice safe. The best result is
 * "no red flags found — still verify bank details by phone."
 *
 * Full free scan + guided fixes: https://domainlaurel.com
 */

const dns = require("node:dns").promises;

const FREE_MAIL_DOMAINS = new Set([
  "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com",
  "outlook.com", "hotmail.com", "live.com", "msn.com", "icloud.com",
  "me.com", "mac.com", "aol.com", "proton.me", "protonmail.com",
  "gmx.com", "gmx.net", "mail.com", "yandex.com", "zoho.com",
  "tutanota.com", "fastmail.com", "hey.com",
]);

// Words scammers tack onto a real vendor's name to register a lookalike.
const LOOKALIKE_WORDS = [
  "billing", "invoices", "invoice", "payments", "payment", "pay",
  "accounts", "accounting", "finance", "secure", "support", "admin",
  "official", "global", "group", "inc", "llc", "corp", "company",
  "services", "solutions", "online", "mail", "remit", "ap", "ar",
];

const COMMON_DKIM_SELECTORS = [
  "default", "google", "selector1", "selector2", "k1", "k2", "k3",
  "s1", "s2", "mail", "dkim", "smtp", "mandrill", "zoho",
  "protonmail", "protonmail2", "protonmail3", "fm1", "fm2", "fm3",
  "key1", "key2", "everlytickey1", "everlytickey2", "mxvault",
  "pic", "dkim1", "dkim2", "a1", "a2",
];

/* ---------------- input parsing ---------------- */

function cleanDomain(input) {
  if (!input) return null;
  let d = String(input).trim().toLowerCase();
  d = d.replace(/^https?:\/\//, "");
  d = d.split("/")[0].split("?")[0].split("#")[0];
  if (d.includes("@")) d = d.split("@").pop();
  d = d.replace(/:\d+$/, "").replace(/\.$/, "").replace(/^www\./, "");
  d = d.replace(/^[<("']+|[>)"',;]+$/g, "");
  if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$/.test(d)) {
    return null;
  }
  return d;
}

function emailDomain(input) {
  if (!input) return null;
  const s = String(input).trim().toLowerCase();
  // Accept "Name <user@domain.com>" as copied from a mail client.
  const angled = s.match(/<([^>]+)>/);
  const addr = angled ? angled[1] : s;
  if (!addr.includes("@")) return cleanDomain(addr);
  return cleanDomain(addr.split("@").pop());
}

function parseArgs(argv) {
  const opts = {
    from: null, replyTo: null, domain: null,
    bankChange: false, urgent: false, amount: null,
    json: false, noDns: false, help: false,
  };
  const positional = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--help" || a === "-h") opts.help = true;
    else if (a === "--json") opts.json = true;
    else if (a === "--no-dns") opts.noDns = true;
    else if (a === "--bank-change") opts.bankChange = true;
    else if (a === "--urgent") opts.urgent = true;
    else if (a === "--from") opts.from = next();
    else if (a.startsWith("--from=")) opts.from = a.slice(7);
    else if (a === "--reply-to") opts.replyTo = next();
    else if (a.startsWith("--reply-to=")) opts.replyTo = a.slice(11);
    else if (a === "--domain" || a === "--vendor") opts.domain = next();
    else if (a.startsWith("--domain=")) opts.domain = a.slice(9);
    else if (a.startsWith("--vendor=")) opts.domain = a.slice(9);
    else if (a === "--amount") opts.amount = next();
    else if (a.startsWith("--amount=")) opts.amount = a.slice(9);
    else if (!a.startsWith("--")) positional.push(a);
  }
  if (!opts.from && positional.length > 0) opts.from = positional[0];
  if (!opts.domain && positional.length > 1) opts.domain = positional[1];
  if (opts.amount != null) {
    const n = Number(String(opts.amount).replace(/[$,]/g, ""));
    opts.amount = Number.isFinite(n) && n > 0 ? n : null;
  }
  return opts;
}

/* ---------------- lookalike detection ---------------- */

function editDistance(a, b) {
  const m = a.length, n = b.length;
  if (Math.abs(m - n) > 3) return 99;
  const dp = Array.from({ length: m + 1 }, (_, i) => [i, ...Array(n).fill(0)]);
  for (let j = 0; j <= n; j++) dp[0][j] = j;
  for (let i = 1; i <= m; i++) {
    for (let j = 1; j <= n; j++) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + cost);
      // Adjacent-letter swap counts as one edit ("vnedo r" style tricks).
      if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) {
        dp[i][j] = Math.min(dp[i][j], dp[i - 2][j - 2] + 1);
      }
    }
  }
  return dp[m][n];
}

// Collapse classic visual tricks: rn->m, vv->w, 0->o, 1->l, etc.
function visualFold(s) {
  return s
    .replace(/rn/g, "m")
    .replace(/vv/g, "w")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/5/g, "s")
    .replace(/8/g, "b")
    .replace(/-/g, "");
}

function splitDomain(domain) {
  const parts = domain.split(".");
  // Good enough for vendor domains: last label is the TLD, the label
  // before it is the name that matters. (co.uk-style domains: the
  // name is still the label before the public suffix in most cases
  // that matter here; exact-match checks run before this is used.)
  const tld = parts[parts.length - 1];
  const name = parts.length >= 2 ? parts[parts.length - 2] : parts[0];
  return { name, tld, parts };
}

/**
 * Compare the sender's domain against the vendor domain the invoice
 * claims to be from. Returns { relation, detail } where relation is
 * one of: exact | subdomain | lookalike | different | unknown.
 */
function compareDomains(senderDomain, vendorDomain) {
  if (!senderDomain || !vendorDomain) return { relation: "unknown", detail: null };
  if (senderDomain === vendorDomain) {
    return { relation: "exact", detail: `Sender domain matches the vendor domain (${vendorDomain}).` };
  }
  if (senderDomain.endsWith("." + vendorDomain)) {
    return {
      relation: "subdomain",
      detail: `Sender is on a subdomain of the vendor (${senderDomain}). Plausible for a billing system, but confirm the vendor actually sends invoices from there.`,
    };
  }

  const s = splitDomain(senderDomain);
  const v = splitDomain(vendorDomain);
  const sFold = visualFold(s.name);
  const vFold = visualFold(v.name);

  // Same name, different ending: vendor.co vs vendor.com
  if (s.name === v.name && s.tld !== v.tld) {
    return {
      relation: "lookalike",
      detail: `Sender domain ${senderDomain} copies the vendor's name but ends in .${s.tld} instead of .${v.tld}. Classic lookalike registration.`,
    };
  }
  // Visual trick: amaz0n, arnazon (rn for m), paypa1
  if (sFold === vFold && s.name !== v.name) {
    return {
      relation: "lookalike",
      detail: `Sender domain ${senderDomain} is a visual copy of ${vendorDomain} (look-alike letters swapped in). At a glance it reads the same — that's the point.`,
    };
  }
  // Vendor name plus tacked-on words: vendor-billing.com, secure-vendor.com
  // (also combined with visual tricks: amaz0n-billing.com)
  const stripped = LOOKALIKE_WORDS.reduce(
    (acc, w) => acc.replace(new RegExp(`(^|-)${w}(-|$)`, "g"), "-"),
    s.name
  ).replace(/^-+|-+$/g, "");
  if ((stripped === v.name || visualFold(stripped) === vFold) && s.name !== v.name) {
    return {
      relation: "lookalike",
      detail: `Sender domain ${senderDomain} is the vendor's name with extra words tacked on${visualFold(stripped) === vFold && stripped !== v.name ? " and look-alike letters swapped in" : ""}. Real vendors rarely bill from a separate lookalike domain — scammers register these by the dozen.`,
    };
  }
  if (sFold.includes(vFold) || vFold.includes(sFold)) {
    const embeddedAtStart = sFold.startsWith(vFold) && vFold.length >= 4;
    if (embeddedAtStart || (Math.abs(s.name.length - v.name.length) <= 12 && v.name.length >= 4)) {
      return {
        relation: "lookalike",
        detail: `Sender domain ${senderDomain} contains the vendor's name ("${v.name}") inside a longer domain. That's a lookalike pattern, not the vendor's real domain (${vendorDomain}).`,
      };
    }
  }
  // Near-miss spelling: one or two edits away (incl. swapped letters)
  const dist = editDistance(sFold, vFold);
  const threshold = vFold.length <= 5 ? 1 : 2;
  if (dist > 0 && dist <= threshold) {
    return {
      relation: "lookalike",
      detail: `Sender domain ${senderDomain} is ${dist} letter${dist === 1 ? "" : "s"} away from the vendor's real domain (${vendorDomain}) — misspelled on purpose so your eye slides past it.`,
    };
  }
  return {
    relation: "different",
    detail: `Sender domain ${senderDomain} is not the vendor's domain (${vendorDomain}) and doesn't obviously imitate it. It could be a billing service the vendor uses — or a stranger. Verify through a channel you already trust.`,
  };
}

/* ---------------- DNS grade (public records only) ---------------- */

function withTimeout(promise, ms) {
  return Promise.race([
    promise,
    new Promise((_, reject) =>
      setTimeout(() => reject(new Error("DNS lookup timed out")), ms)
    ),
  ]);
}

/**
 * DNS-over-HTTPS fallback (Cloudflare). Some networks/proxies refuse
 * TXT and MX lookups over plain DNS; DoH still reads the same public
 * records. Native DNS is always tried first.
 */
async function dohQuery(name, type) {
  const url = `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(name)}&type=${type}`;
  const res = await withTimeout(
    fetch(url, { headers: { accept: "application/dns-json" } }),
    8000
  );
  if (!res.ok) throw new Error(`DNS-over-HTTPS returned ${res.status}`);
  const body = await res.json();
  if (body.Status === 3) return []; // NXDOMAIN — name does not exist
  if (body.Status !== 0) throw new Error(`DNS status ${body.Status} for ${name}`);
  return (body.Answer || []).filter((a) => a.type === (type === "TXT" ? 16 : 15));
}

function parseDohTxt(data) {
  const chunks = [...data.matchAll(/"([^"]*)"/g)].map((m) => m[1]);
  return chunks.length ? chunks.join("") : data;
}

async function txtRecords(name) {
  try {
    const records = await withTimeout(dns.resolveTxt(name), 8000);
    return records.map((chunks) => chunks.join(""));
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    const answers = await dohQuery(name, "TXT");
    return answers.map((a) => parseDohTxt(a.data));
  }
}

async function mxRecords(domain) {
  try {
    const records = await withTimeout(dns.resolveMx(domain), 8000);
    return records.sort((a, b) => a.priority - b.priority);
  } catch (err) {
    if (["ENOTFOUND", "ENODATA", "NXDOMAIN"].includes(err.code)) return [];
    const answers = await dohQuery(domain, "MX");
    return answers
      .map((a) => {
        const [priority, exchange] = a.data.split(/\s+/);
        return { priority: parseInt(priority, 10), exchange: (exchange || "").replace(/\.$/, "") };
      })
      .sort((a, b) => a.priority - b.priority);
  }
}

function checkSpf(txts) {
  const spf = txts.filter((t) => /^v=spf1(\s|$)/i.test(t.trim()));
  const result = { found: spf.length > 0, records: spf, score: 0, notes: [] };
  if (spf.length === 0) {
    result.notes.push("No SPF record — nothing says which servers may send for this domain.");
    return result;
  }
  if (spf.length > 1) {
    result.notes.push(`Found ${spf.length} SPF records. Only one is allowed — mail servers may ignore all of them.`);
    result.score = 5;
    return result;
  }
  const record = spf[0];
  if (/-all\b/i.test(record)) {
    result.score = 30;
    result.notes.push("SPF ends in -all (hard fail): unlisted senders are rejected.");
  } else if (/~all\b/i.test(record)) {
    result.score = 24;
    result.notes.push("SPF ends in ~all (soft fail): unlisted senders are flagged, usually still delivered.");
  } else if (/\?all\b/i.test(record)) {
    result.score = 10;
    result.notes.push("SPF ends in ?all (neutral): barely protects anything.");
  } else if (/\+all\b/i.test(record)) {
    result.score = 0;
    result.notes.push("SPF ends in +all: ANY server may send as this domain.");
  } else {
    result.score = 12;
    result.notes.push("SPF has no clear ending (-all / ~all).");
  }
  return result;
}

function checkDmarc(txts) {
  const dmarc = txts.filter((t) => /^v=DMARC1(\s|;|$)/i.test(t.trim()));
  const result = { found: dmarc.length > 0, records: dmarc, policy: null, score: 0, notes: [] };
  if (dmarc.length === 0) {
    result.notes.push("No DMARC record — receivers get no instruction to block fakes from this domain.");
    return result;
  }
  const tags = {};
  for (const part of dmarc[0].split(";")) {
    const [k, v] = part.split("=").map((s) => (s || "").trim().toLowerCase());
    if (k) tags[k] = v;
  }
  result.policy = tags.p || null;
  const pct = tags.pct ? parseInt(tags.pct, 10) : 100;
  if (tags.p === "reject") {
    result.score = 40;
    result.notes.push("DMARC p=reject: fakes that fail checks are blocked outright.");
  } else if (tags.p === "quarantine") {
    result.score = 32;
    result.notes.push("DMARC p=quarantine: fakes go to spam/junk.");
  } else if (tags.p === "none") {
    result.score = 15;
    result.notes.push("DMARC p=none (monitor only): fakes still get delivered.");
  } else {
    result.score = 5;
    result.notes.push("DMARC record has no clear policy (p=).");
  }
  if (!Number.isNaN(pct) && pct < 100) {
    result.score = Math.round(result.score * (pct / 100));
    result.notes.push(`DMARC only applies to ${pct}% of mail (pct=${pct}).`);
  }
  return result;
}

async function checkDkim(domain) {
  try {
    const probe = `dl-probe-${Math.random().toString(36).slice(2, 10)}`;
    const probeTxts = await txtRecords(`${probe}._domainkey.${domain}`);
    if (probeTxts.some((t) => /v=DKIM1|k=rsa|p=[A-Za-z0-9+/=]{40,}/i.test(t))) {
      return {
        found: false, selectors: [], score: 0,
        notes: ["Wildcard DNS — DKIM selectors can't be verified from outside."],
      };
    }
  } catch {
    /* probe failed — fall through */
  }
  const checks = COMMON_DKIM_SELECTORS.map(async (selector) => {
    let txts;
    try {
      txts = await txtRecords(`${selector}._domainkey.${domain}`);
    } catch {
      return null;
    }
    const hit = txts.find((t) => /v=DKIM1|k=rsa|p=[A-Za-z0-9+/=]{40,}/i.test(t));
    return hit ? { selector, record: hit } : null;
  });
  const found = (await Promise.all(checks)).filter(Boolean);
  const result = { found: found.length > 0, selectors: found, score: 0, notes: [] };
  if (found.length > 0) {
    result.score = 20;
    result.notes.push(`DKIM signing found (selector${found.length > 1 ? "s" : ""}: ${found.map((f) => f.selector).join(", ")}).`);
  } else {
    result.notes.push("No DKIM key under common selector names (may exist under a custom selector).");
  }
  return result;
}

function gradeFor(score) {
  if (score >= 90) return "A";
  if (score >= 80) return "B";
  if (score >= 65) return "C";
  if (score >= 50) return "D";
  return "F";
}

async function checkDomainDns(domain) {
  const [rootTxt, dmarcTxt, mx, dkim] = await Promise.all([
    txtRecords(domain),
    txtRecords(`_dmarc.${domain}`),
    mxRecords(domain),
    checkDkim(domain),
  ]);
  const spf = checkSpf(rootTxt);
  const dmarc = checkDmarc(dmarcTxt);
  const nullMx = mx.length === 1 && (mx[0].exchange === "." || mx[0].exchange === "");
  const mxResult = {
    found: mx.length > 0,
    nullMx,
    records: mx,
    score: mx.length > 0 ? 10 : 0,
    notes: [
      nullMx
        ? "Null MX: this domain declares it receives NO email at all."
        : mx.length > 0
          ? `Mail servers (MX): ${mx.map((m) => m.exchange).join(", ")}.`
          : "No MX records — this domain doesn't appear to receive email.",
    ],
  };
  const score = spf.score + dmarc.score + dkim.score + mxResult.score;
  return {
    domain, grade: gradeFor(score), score,
    checks: { dmarc, spf, dkim, mx: mxResult },
    anyRecords: rootTxt.length > 0 || dmarcTxt.length > 0 || mx.length > 0 || dkim.found,
  };
}

/* ---------------- invoice analysis ---------------- */

/**
 * Pure analysis (no DNS) so it can be unit-tested offline.
 * input: { from, replyTo, domain, bankChange, urgent, amount }
 * Returns { senderDomain, vendorDomain, replyToDomain, flags, goods, risk }
 * flags: [{ level: "high"|"medium"|"low", text }]
 */
function analyzeInvoice(input) {
  const senderDomain = emailDomain(input.from);
  const vendorDomain = input.domain ? cleanDomain(input.domain) : null;
  const replyToDomain = input.replyTo ? emailDomain(input.replyTo) : null;
  const flags = [];
  const goods = [];
  let risk = 0;
  const flag = (level, points, text) => { flags.push({ level, text }); risk += points; };

  if (!senderDomain) {
    flag("high", 40, "Couldn't read a sender domain from the From address. If the address looks garbled or hidden, treat the invoice as untrusted until you verify it another way.");
    return { senderDomain, vendorDomain, replyToDomain, flags, goods, risk };
  }

  const senderIsFreeMail = FREE_MAIL_DOMAINS.has(senderDomain);
  if (senderIsFreeMail && vendorDomain) {
    flag("high", 35, `Sender is a free-mail address (${senderDomain}) claiming to bill for ${vendorDomain}. Real companies send invoices from their own domain — anyone can register a free mailbox with a company-sounding name in two minutes.`);
  } else if (senderIsFreeMail) {
    flag("medium", 15, `Sender is a free-mail address (${senderDomain}). Fine for a sole trader you know personally; a red flag if this claims to be an established company.`);
  }

  if (vendorDomain && !senderIsFreeMail) {
    const cmp = compareDomains(senderDomain, vendorDomain);
    if (cmp.relation === "exact") goods.push(cmp.detail);
    else if (cmp.relation === "subdomain") flag("low", 5, cmp.detail);
    else if (cmp.relation === "lookalike") flag("high", 45, cmp.detail);
    else if (cmp.relation === "different") flag("medium", 20, cmp.detail);
  } else if (!vendorDomain) {
    flag("low", 0, "No vendor domain given (--domain). Pass the vendor's real website domain and this tool can spot lookalike senders — the #1 invoice-scam trick.");
  }

  if (replyToDomain && replyToDomain !== senderDomain) {
    if (FREE_MAIL_DOMAINS.has(replyToDomain)) {
      flag("high", 35, `Replies go to a free-mail address (${replyToDomain}), not back to the sender's domain (${senderDomain}). That way your "is this real?" question lands with the scammer, who answers "yes."`);
    } else if (vendorDomain && compareDomains(replyToDomain, vendorDomain).relation === "lookalike") {
      flag("high", 40, `Replies go to ${replyToDomain} — a lookalike of the vendor's domain (${vendorDomain}), not the sender's domain (${senderDomain}). Classic interception setup.`);
    } else {
      flag("medium", 20, `Reply-To domain (${replyToDomain}) doesn't match the sender domain (${senderDomain}). Sometimes legit (ticketing systems), often how scammers intercept your questions.`);
    }
  } else if (replyToDomain) {
    goods.push("Reply-To matches the sender domain.");
  }

  if (input.bankChange) {
    flag("high", 40, "The email asks you to change bank / wire details. This is THE invoice scam — it's how businesses lose five and six figures. Never act on bank changes from email alone, even if everything else looks perfect. Call the vendor on a number you already had (not one in this email) and confirm out loud.");
  }
  if (input.urgent) {
    flag("medium", 15, "Urgency/pressure language (\"pay today\", \"account will be suspended\", \"keep this confidential\"). Pressure is a tool to stop you checking. Real vendors survive a one-day verification delay.");
  }
  if (input.amount != null && input.amount >= 5000) {
    flag("low", 5, `Amount is $${input.amount.toLocaleString("en-US")} — big enough that a two-minute phone verification is cheap insurance, whatever this check says.`);
  }

  return { senderDomain, vendorDomain, replyToDomain, flags, goods, risk };
}

function addDnsFlags(analysis, dnsReport) {
  const { flags, goods } = analysis;
  let risk = analysis.risk;
  const flag = (level, points, text) => { flags.push({ level, text }); risk += points; };
  const { dmarc, mx } = dnsReport.checks;

  if (!dnsReport.anyRecords) {
    flag("high", 35, `Sender domain ${dnsReport.domain} publishes no email records at all (no SPF, DMARC, DKIM or MX). Brand-new or throwaway domains look exactly like this.`);
  } else {
    if (!dmarc.found || dmarc.policy === "none") {
      flag("medium", 15, `Sender domain ${dnsReport.domain} grades ${dnsReport.grade} (${dnsReport.score}/100) for spoofing protection: ${dmarc.found ? "DMARC is monitor-only (p=none)" : "no DMARC record"}. Anyone can send email pretending to be this domain and receivers won't block it — so even a matching From address proves little.`);
    } else if (dmarc.policy === "reject") {
      goods.push(`Sender domain ${dnsReport.domain} grades ${dnsReport.grade} (${dnsReport.score}/100); DMARC p=reject means fakes from this exact domain get blocked. (Lookalike domains are a separate trick — checked above.)`);
    } else {
      goods.push(`Sender domain ${dnsReport.domain} grades ${dnsReport.grade} (${dnsReport.score}/100) for spoofing protection.`);
    }
    if (mx.nullMx) {
      flag("high", 30, `Sender domain ${dnsReport.domain} declares it receives no email (null MX), yet it's sending you an invoice. Domains set up only to send look like this.`);
    } else if (!mx.found) {
      flag("medium", 15, `Sender domain ${dnsReport.domain} has no mail servers (MX) — it doesn't receive email. Send-only domains are a scammer staple; real vendors can be emailed back.`);
    }
  }
  return { ...analysis, flags, goods, risk, dns: dnsReport };
}

/**
 * Verdict wording is deliberate: this tool never calls an invoice
 * safe. The cleanest result still ends with phone verification.
 */
function verdictFor(risk) {
  if (risk >= 60) {
    return {
      level: "HIGH RISK",
      text: "HIGH RISK — do not pay. Multiple strong scam signals. Contact the vendor through a number/address you already had before this email arrived, and ask if they sent it.",
    };
  }
  if (risk >= 35) {
    return {
      level: "SUSPICIOUS",
      text: "SUSPICIOUS — don't pay yet. Real red flags here. Verify with the vendor out-of-band (phone number from a past invoice or their website, never from this email).",
    };
  }
  if (risk >= 15) {
    return {
      level: "CAUTION",
      text: "CAUTION — some red flags. Verify the invoice and especially the bank details by phone before paying.",
    };
  }
  return {
    level: "NO RED FLAGS FOUND",
    text: "No red flags found — still verify bank details by phone before paying. No tool can prove an invoice is real; a compromised vendor mailbox sends perfect-looking fakes.",
  };
}

/* ---------------- reporting ---------------- */

function printReport(r) {
  const line = "─".repeat(64);
  console.log(line);
  console.log("  Is this invoice real?");
  console.log(`  From domain: ${r.senderDomain || "(unreadable)"}` +
    (r.vendorDomain ? `   Vendor domain: ${r.vendorDomain}` : "") +
    (r.replyToDomain ? `   Reply-To domain: ${r.replyToDomain}` : ""));
  console.log(line);
  console.log(`\n  VERDICT: ${r.verdict.text}`);

  if (r.flags.length) {
    console.log("\n  Red flags:");
    for (const f of r.flags) {
      const mark = f.level === "high" ? "✗✗" : f.level === "medium" ? "✗" : "⚠";
      console.log(`  ${mark} ${f.text}`);
    }
  }
  if (r.goods.length) {
    console.log("\n  Good signs (not proof):");
    for (const g of r.goods) console.log(`  ✓ ${g}`);
  }
  if (r.dns) {
    const c = r.dns.checks;
    console.log(`\n  Sender-domain spoofing grade: ${r.dns.grade} (${r.dns.score}/100) — ${r.dns.domain}`);
    for (const [title, check] of [["DMARC", c.dmarc], ["SPF", c.spf], ["DKIM", c.dkim], ["MX", c.mx]]) {
      for (const note of check.notes) console.log(`    ${title}: ${note}`);
    }
  }

  console.log(`\n${line}`);
  console.log("  Before you pay ANY invoice with new bank details:");
  console.log("  call the vendor on a number you already had. Every time.");
  console.log("  Check invoices in your browser (free):");
  console.log("    https://domainlaurel.com/invoice-scam-checker");
  console.log("  Grade your own domain's spoofing protection (free):");
  console.log("    https://domainlaurel.com");
  console.log("  We fix it for you:  https://domainlaurel.com/done-for-you");
  console.log(line);
}

function usage() {
  console.log(`invoice-scam-check — is this invoice real?

Usage:
  npx invoice-scam-check --from <sender-email> --domain <vendor-domain> [flags]
  node bin/invoice-scam-check.js billing@vendor.com vendor.com

Flags:
  --from <email>       Sender address from the invoice email (or 1st positional)
  --domain <domain>    The vendor's REAL domain (or 2nd positional)
  --reply-to <email>   Reply-To address, if the email has one
  --bank-change        The email asks to change bank / wire details
  --urgent             The email pressures you to pay fast / keep it quiet
  --amount <n>         Invoice amount, e.g. --amount 12500
  --json               Machine-readable output
  --no-dns             Skip the public-DNS spoofing grade of the sender domain

Examples:
  npx invoice-scam-check --from billing@acme-supply.com --domain acmesupply.com
  npx invoice-scam-check --from ap@vendor-billing.com --domain vendor.com --bank-change --urgent

This tool never declares an invoice safe. Best result: no red flags
found — still verify bank details by phone before paying.
Free browser version: https://domainlaurel.com/invoice-scam-checker`);
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  if (opts.help || !opts.from) {
    usage();
    process.exit(opts.help ? 0 : 2);
  }
  let analysis = analyzeInvoice(opts);
  if (!opts.noDns && analysis.senderDomain && !FREE_MAIL_DOMAINS.has(analysis.senderDomain)) {
    try {
      const dnsReport = await checkDomainDns(analysis.senderDomain);
      analysis = addDnsFlags(analysis, dnsReport);
    } catch (err) {
      analysis.flags.push({
        level: "low",
        text: `Couldn't complete the DNS grade for ${analysis.senderDomain} (${err.message}). That check is missing — not a pass.`,
      });
    }
  }
  const report = {
    ...analysis,
    verdict: verdictFor(analysis.risk),
    checker: "https://domainlaurel.com/invoice-scam-checker",
    fullScan: "https://domainlaurel.com",
  };
  if (opts.json) console.log(JSON.stringify(report, null, 2));
  else printReport(report);
  // Exit code: 0 = no red flags, 1 = caution/suspicious, 2 = high risk.
  // (Usage errors also exit 2.) Scripts/agents can gate on this.
  process.exit(report.risk >= 60 ? 2 : report.risk >= 15 ? 1 : 0);
}

if (require.main === module) {
  main().catch((err) => {
    console.error(`Check failed: ${err.message}`);
    process.exit(1);
  });
}

module.exports = {
  parseArgs, cleanDomain, emailDomain, editDistance, visualFold,
  compareDomains, analyzeInvoice, addDnsFlags, verdictFor,
  checkSpf, checkDmarc, gradeFor, checkDomainDns, FREE_MAIL_DOMAINS,
};
