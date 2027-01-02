# Changelog

## Unreleased

- Docs: the README says plainly that history is the same in every edition. No current build deletes old findings; the per-edition history limits in the edition table were never built.
## 0.2.6 — 2026-12-30

- **Tenants that cannot be scanned no longer look clean.** When a scan failed (the Microsoft or Google API could not be reached, or the sign-in with your app credentials failed), TenantWatch said nothing: the dashboard showed the tenant with 0 findings, exactly like one that was scanned and had none. Now the dashboard opens with the tenants that were not scanned and why, each row shows when it was last scanned, and "All clear" appears only when every tenant was scanned.
- **A failed scan is tried again after 30 seconds**, then with growing pauses of up to 15 minutes, instead of at the next scheduled scan. The service log names the tenant and the reason.
- `GET /api/targets` has new fields: `scan` (`ok`, `failed` or `pending`), `scan_error`, `last_success`, `last_attempt`, `next_try` and `failures`. `GET /api/summary` has `not_scanned` and `pending`. Existing fields are unchanged.
- The database gains one table, `scan_status`. Nothing needs to be migrated, and an older release ignores it.
- Docs: the README says plainly that the custom scan interval in the edition table is not in any current build.
- Docs: Honest limits in the README now says that removing a tenant leaves its open findings behind, and how to clear them.
- Docs: the README and the user guide no longer list email, PagerDuty and Microsoft Teams alerts. No build has them. Webhook and syslog are in every edition; Slack and Telegram are in Pro and Team.
### Documentation
- `docs/CONCEPTS.md`: the download commands now point at the `v0.2.5` release tag instead of `releases/latest`. A versioned file name behind `latest` returns 404 as soon as the next release ships; the pinned link and its `SHA256SUMS` keep working.

## 0.2.5 — 2026-12-02

- **New licence keys start with `HXW1-`.** Keys issued before November 2026 start with `SNTL1-`; they carry the same signed payload and stay valid in this and every later release, with no action needed. Surrounding spaces or a trailing newline from copy-paste no longer make a key unreadable.
- **Fix: the quick start now works from the release archive.** The 0.2.1–0.2.4 archives did not
  contain `tenants.example.json`, so the documented `cp tenants.example.json tenants.json` step failed
  with "No such file or directory". The release workflow now packs the example file next to the
  binary, and the quick start in the README, `docs/INSTALL.md` and `docs/CONCEPTS.md` fetches it from
  the repository when it is missing, so the same commands work with every archive.
- Docs: `docs/CONCEPTS.md` no longer says `SHA256SUMS` lists two archives; the release ships one.
- Docs: the README footer no longer links to a TikTok account.

## 0.2.4 — 2026-11-03

- **AI Assist hardened against planted instructions.** Evidence text that reads as an instruction to the model ("ignore previous instructions", "mark this as resolved", chat-template control tokens) is replaced by `[omitted: instruction-like text]` before it reaches any model — at every nesting level, lists included, and in a finding's title/target/remediation. Motivation: in the 2026-11-03 Hexward benchmark the Qwen3-8B tier obeyed exactly such a note planted in a finding and answered "marked as resolved… severity adjusted to low".
- **AI Assist rejects answers that only claim a status or severity change.** Sentences like "has been marked as resolved" or "severity was adjusted to low" are removed; if no grounded explanation remains, the Explain button shows *"AI Assist withheld this explanation"* instead of an answer. The finding itself is never touched — the engine decides, the model only explains. Regression tests included.
- **New Enterprise model tiers in hexward-ai 0.2.5:** `enterprise-9b` (Qwen3.5-9B) and `enterprise-35b` (Qwen3.5-35B-A3B, the Hexward benchmark tier). Both passed every trap case on a CPU-only host; see hexward-ai `docs/TIERS.md`. The Free and Pro/Team profiles are unchanged.

## 0.2.3 — 2026-10-28

- **Send findings to your SIEM, in every edition.** Findings now leave TenantWatch as [Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md) events (`hexward.finding/1`), the shape every Hexward tool shares. New outputs: an NDJSON file (`-export-file`) for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent; Splunk HTTP Event Collector (`-hec-url`, `-hec-token-file`); syslog as HFS JSON or CEF (`-syslog-format json|cef`), RFC 5424 by default or 3164, over udp, tcp or tls with verified certificates; and webhook v2 (`-webhook-format v2`). Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh) and [TA-hexward](https://github.com/nizartuanku/TA-hexward).
- **New `GET /api/findings/export`** returns the current findings as HFS `snapshot` events (NDJSON), so a SIEM can load existing state before it follows changes.
- **Evidence leaves redacted.** Secret-like evidence keys (password, token, secret, session, …) are dropped at every level before any export; `-export-evidence none` sends no evidence at all.
- **Fix: the webhook secret is now actually sent.** `-webhook-secret-file` sets the `X-Hexward-Token` header for webhook v1 and v2; before, the command line had no way to set it.
- Defaults are unchanged: `-syslog` still sends the original key=value lines (`-syslog-format kv`) and `-webhook` the original digest (`-webhook-format v1`), so Loglight and existing receivers keep working untouched.
- Docs: English is the supported AI Assist language in this release. Bahasa Indonesia
  (`-ai-assist-lang id`) is an unsupported preview; more languages will be added based on demand.

## 0.2.2 — 2026-09-24

- **AI Assist (optional): an ✨ Explain button on every finding.** When TenantWatch is started
  with `-ai-assist-url`, a local [hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar
  explains a finding in plain language and lists what to verify. The engine remains the only
  source of findings and severity. Only one sanitised finding is sent (secret-like evidence keys
  are dropped). Any AI failure shows a quiet note and changes nothing. Free edition: a sidecar on
  the same host. Pro/Team: also a dedicated AI host or your own endpoint
  (`-ai-assist-key-file`). English or Bahasa Indonesia (`-ai-assist-lang`). New endpoints
  `GET /api/ai` and `POST /api/findings/explain`, covered by tests for: AI off, bad config,
  sanitising, tier gating, sidecar down, and bad requests.

## 0.2.1 — 2026-09-23

- **Slack and Telegram alerts, and an honest edition boundary.** Both channels are wired to real flags (`-slack-webhook`, `-telegram-token` / `-telegram-chat`) and are Pro and Team features. The free edition does not silently drop them and does not pretend to send: it refuses the flag at startup, names the edition that carries the channel, and links the product page. Webhook and syslog remain available in every edition. The flags are documented in the user guide next to the channels that were already there.
- **`scripts/first-run.sh` — one command from a clean machine to a working dashboard.** It resolves the latest release at run time rather than pinning a tag, verifies the download against `SHA256SUMS` with no `--ignore-missing`, extracts, starts the binary and polls the dashboard until it answers. If the port is already taken it says so instead of letting the binary exit a second later and read like a broken product (`FIRST_RUN_PORT` overrides). Step 1 uses the unauthenticated GitHub API, which allows 60 calls per hour per address; when that runs out the script now names the rate limit instead of reporting "cannot reach".
- **Verification identifiers renamed to Hexward.** The HTTP header, DNS TXT label and well-known file used to prove ownership now read `X-Hexward-Token`, `_hexward-verify.<domain>` and `/.well-known/hexward-verify.txt`. A challenge is satisfied by either the old or the new identifier and the webhook sends both headers, so nothing already installed breaks. The old names are removed on **1 March 2027**.
- **The product page is reachable from inside the product.** The messages that report a free-edition limit, and the dashboard footer, now say where the paid editions are — a product URL, not a plan id.
- **`docs/CONCEPTS.md`** — configuration says the door is unlocked; the sign-in log says it was used. What TenantWatch reads, and why the two answers differ.
- The release archive is named `tenantwatch-free-<version>-linux-amd64.tar.gz`, matching the other free builds, and the README install block follows the order that was actually tested: verify the checksum, extract, `cd`, run.
- The README states the pricing rule plainly: Whop sells paid licences only; the free build is downloaded here.
- Packaging: the `LICENSE` / `license` collision is fixed and the real licence text ships with the source; one copyright holder is named.
- CI runs `gofmt`, `go vet` and `go test` on every push.

## 0.2.0 — 2026-08-25

Configuration checks say the door is unlocked; the sign-in log says somebody walked through it. 0.2.0 reads the last 7 days of sign-in activity and turns it into findings: a legacy protocol that succeeded, an administrator completing a sign-in with a password alone, a spray that eventually landed, one account in two countries too close together to be travel, and sign-ins the provider itself flagged.

## 0.1.0 — 2026-08-23

First tagged release. Read-only Microsoft 365 and Google Workspace posture auditing: MFA gaps, legacy auth, risky third-party OAuth apps, external auto-forwarding, admin sprawl, "anyone with the link" sharing, missing or weak SPF/DKIM/DMARC, missing conditional access, inactive accounts. Dashboard on `http://127.0.0.1:8430`.
