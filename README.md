# Is this invoice real?

**Free tool. One command. Plain-English verdict.** Before you pay an
invoice — especially one with "updated bank details" — run the sender
through this. It spots the tricks scammers actually use, in seconds.

No passwords. No logins. No signup. It only reads DNS records domains
already publish to the whole internet.

```bash
npx invoice-scam-check --from billing@yourvendor.com --domain yourvendor.com
```

> Fake-invoice fraud is the quiet bank-account emptier. The email
> looks like your vendor, the invoice looks right, the bank details
> point at the scammer. By the time anyone notices, the money's gone.

**One promise up front:** this tool will never call an invoice "safe."
Nobody honestly can — a hacked vendor mailbox sends perfect fakes.
The best result you'll ever get here is *"no red flags found — still
verify bank details by phone before paying."* That's not fine print.
That's the whole point.

## What it checks

| Check | The trick it catches |
|---|---|
| **Lookalike sender domain** | `amaz0n-billing.com`, `vendor.co`, swapped letters, extra words like `-billing` — registered to fool your eye |
| **Reply-To mismatch** | Your "is this real?" reply lands with the scammer, who answers "yes" |
| **Free-mail sender** | A Gmail/Yahoo address claiming to bill for a real company |
| **Bank-change + urgency flags** | "New wire details, pay today, keep it confidential" — the classic pressure play |
| **Sender-domain spoofing grade** | SPF/DMARC/DKIM/MX from public DNS: can anyone fake email from this exact domain? |

**Verdicts:** HIGH RISK · SUSPICIOUS · CAUTION · NO RED FLAGS FOUND
(still verify by phone — always).

## Real example

Actual output, December 2026 — a lookalike domain, new bank details,
and pressure to pay fast:

```text
$ npx invoice-scam-check --from billing@amaz0n-billing.com \
    --domain amazon.com --bank-change --urgent --amount 18450
────────────────────────────────────────────────────────────────
  Is this invoice real?
  From domain: amaz0n-billing.com   Vendor domain: amazon.com
────────────────────────────────────────────────────────────────

  VERDICT: HIGH RISK — do not pay. Multiple strong scam signals.
  Contact the vendor through a number/address you already had
  before this email arrived, and ask if they sent it.

  Red flags:
  ✗✗ Sender domain amaz0n-billing.com is the vendor's name with
     extra words tacked on and look-alike letters swapped in.
     Real vendors rarely bill from a separate lookalike domain —
     scammers register these by the dozen.
  ✗✗ The email asks you to change bank / wire details. This is
     THE invoice scam — it's how businesses lose five and six
     figures. Never act on bank changes from email alone, even
     if everything else looks perfect. Call the vendor on a
     number you already had (not one in this email) and confirm
     out loud.
  ✗ Urgency/pressure language ("pay today", "account will be
     suspended", "keep this confidential"). Pressure is a tool
     to stop you checking. Real vendors survive a one-day
     verification delay.
  ⚠ Amount is $18,450 — big enough that a two-minute phone
     verification is cheap insurance, whatever this check says.
  ✗✗ Sender domain amaz0n-billing.com publishes no email records
     at all (no SPF, DMARC, DKIM or MX). Brand-new or throwaway
     domains look exactly like this.

  Sender-domain spoofing grade: F (0/100) — amaz0n-billing.com
    ...
```

And a clean one still ends the same way — verify by phone:

```text
$ npx invoice-scam-check --from invoices@domainlaurel.com --domain domainlaurel.com

  VERDICT: No red flags found — still verify bank details by
  phone before paying. No tool can prove an invoice is real; a
  compromised vendor mailbox sends perfect-looking fakes.
```

Prefer the browser? Same checker, free, no install:
**https://domainlaurel.com/invoice-scam-checker**

## Quick start

Requires [Node.js](https://nodejs.org) 18+. Zero dependencies.

```bash
# Run it without installing
npx invoice-scam-check --from billing@yourvendor.com --domain yourvendor.com

# Add what the email shows
npx invoice-scam-check --from ap@vendor-billing.com --domain vendor.com \
  --reply-to payments@vendor-billing.com --bank-change --urgent --amount 18450

# Machine-readable output for scripts and AI agents
# (exit code: 0 = no red flags, 1 = caution/suspicious, 2 = high risk)
npx invoice-scam-check --from ap@vendor.com --domain vendor.com --json

# Or clone and run
git clone https://github.com/Roy939/invoice-scam-check.git
cd invoice-scam-check
node bin/invoice-scam-check.js --from ap@vendor.com --domain vendor.com
```

Flags: `--from` sender address · `--domain` the vendor's **real**
domain (from a past invoice or their website — never from the
suspicious email) · `--reply-to` · `--bank-change` · `--urgent` ·
`--amount` · `--json` · `--no-dns`.

## For AI agents

This repo ships a [`SKILL.md`](SKILL.md) so agents (Claude and friends)
can install it as a skill: when to run it, how to read the verdict,
and the hard rule — **never declare an invoice safe; bank-detail
changes get verified by phone, out-of-band, every time.** Point your
agent at this repo and ask *"is this invoice real?"*

## What this tool doesn't do

- It can't prove an invoice is real. A compromised vendor mailbox, a
  crooked insider, or a convincing PDF from the genuine domain will
  pass every check here. That's why the verdict always ends with
  phone verification.
- It doesn't read the invoice PDF or your mailbox, and it never asks
  for a password. You give it the sender, reply-to, and vendor
  domain; it does the rest from public records.
- DKIM "not found" means "not under common selector names," not "not
  set up." The full free scan at
  [domainlaurel.com](https://domainlaurel.com) digs deeper.

## Protect your own domain too

Scammers spoof businesses whose email protection is weak — your
customers could be getting fake invoices "from you." Grade your own
domain free at **[domainlaurel.com](https://domainlaurel.com)**, and
see how 42 big brands grade:
**https://domainlaurel.com/leaderboard**

Want it fixed without thinking about it?
**[DomainLaurel Done-For-You](https://domainlaurel.com/done-for-you)** —
we make your business email un-spoofable, you do nothing. Free scan
first, paste records once (~10 minutes), we verify until you grade
A/B, watch your domain daily, and send a monthly evidence report you
can hand your cyber-insurance carrier. $149/mo per domain, no setup
fee, cancel anytime. (Evidence of controls — we're careful never to
call it certification.)

MSPs and web agencies: wholesale is 40% off list, free branded scans
for your clients. Details at [domainlaurel.com](https://domainlaurel.com).

## Why we built this

I'm Roy Thompson, founder of DomainLaurel. I scanned my own domains
and graded a **C (63)** — fake invoices from my own domain would have
landed looking legit. Fixed it same day, built the scanner, and built
this checker so accounts-payable folks have a free second opinion
before money moves. The full product — monitoring, guided fixes,
evidence reports — lives at **[domainlaurel.com](https://domainlaurel.com)**.

Run your next suspicious invoice through it. If the result looks
wrong, I want to hear that too — open an issue.

## License

MIT — use it, fork it, ship it. See [LICENSE](LICENSE).
