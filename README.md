# TenantWatch

**Read-only security-posture auditing for Microsoft 365 and Google Workspace — self-hosted, no data leaves your network.**

Most small teams live entirely in M365 or Google Workspace and have never audited the security settings. TenantWatch connects read-only, checks the things that actually get organisations breached — accounts without MFA, over-permissioned third-party apps, mailboxes auto-forwarding to the outside, admin sprawl, "anyone with the link" sharing, spoofable email domains — and reports them as prioritised, self-resolving findings. Fix a problem and it clears itself on the next scan.

It runs on the [Hexward](https://github.com/nizartuanku) engine: a single Go binary, no telemetry, offline licensing. It only ever reads, and it only ever reads the tenants you give it credentials for.

```
tenantwatch                       # dashboard on 127.0.0.1:8430
tenantwatch -creds tenants.json   # read-only credentials for your tenants
```

Add a tenant as `m365:contoso.onmicrosoft.com` or `gws:contoso.co.id`.

![TenantWatch: unpack, run, and the first scan landing](docs/demo.gif)

*Real run, not a mock-up: one binary, the dashboard on localhost, and the findings the check engine actually produced for a demo tenant.*

## New in 0.2.0 — Sign-in Watch

Configuration checks tell you the door is unlocked. The sign-in log tells you somebody walked through it. 0.2.0 reads the last 7 days of sign-in activity and turns four patterns into findings — with no new database, no baseline to train, and no data leaving your server.

| Check | Severity | Catches |
|---|---|---|
| `tenant.signin-legacy-auth` | Critical | A legacy protocol (IMAP/POP/SMTP) **succeeded** — a door that cannot carry MFA, in daily use |
| `tenant.signin-admin-1fa` | Critical | An administrator completed a real sign-in with a password alone |
| `tenant.signin-spray` | Critical | Many failures across many accounts from one address — **and then one succeeded** |
| `tenant.signin-country-hop` | High | One account signing in from two countries too close together to be travel |
| `tenant.signin-suspicious` | High | Sign-ins the provider itself flagged as suspicious |

The difference between `tenant.legacy-auth` (High) and `tenant.signin-legacy-auth` (Critical) is the difference between a policy that permits something and a log that proves it happened.

## What else it checks

| Check | Severity | Catches |
|---|---|---|
| `tenant.admin-mfa` | High | Privileged accounts without MFA — the highest-value target |
| `tenant.user-mfa` | Medium | Standard accounts without MFA (aggregated coverage gap) |
| `tenant.legacy-auth` | High | Basic/legacy auth still enabled — bypasses MFA |
| `tenant.risky-oauth` | High/Med | Third-party apps granted broad mail/file access (org-wide consent = High) |
| `tenant.mail-forward` | High | Mailboxes auto-forwarding outside the org (BEC/exfil signal) |
| `tenant.admin-sprawl` | Medium | Too many standing administrator accounts |
| `tenant.external-sharing` | Medium | "Anyone with the link" / external file sharing |
| `tenant.email-auth` | Medium | Missing SPF / DKIM / weak DMARC (spoofable domain) |
| `tenant.no-conditional-access` | Medium | No enforced conditional-access policy (M365) |
| `tenant.inactive-user` | Low | Enabled accounts unused for 90+ days |

## Send findings to your SIEM (Wazuh, Splunk, Elastic)

Every finding TenantWatch opens or resolves can leave as one
[Hexward Finding Schema](https://github.com/nizartuanku/hexward-core/blob/main/SCHEMA.md)
event (`hexward.finding/1`), the same shape every Hexward tool emits. Write a
SIEM rule once and it covers the whole line. **Available in every edition,
Free included.**

```bash
# NDJSON file for a Wazuh agent, Splunk Universal Forwarder or Elastic Agent
tenantwatch -export-file /var/log/hexward/tenantwatch.ndjson

# Splunk HTTP Event Collector (token read from a file, never a flag)
tenantwatch -hec-url https://splunk.example:8088 -hec-token-file /etc/hexward/hec.token

# Syslog as HFS JSON or CEF, RFC 5424 by default, over udp, tcp or tls
tenantwatch -syslog wazuh.example:5514 -syslog-format json -syslog-network tcp
tenantwatch -syslog siem.example:6514 -syslog-format cef -syslog-network tls -syslog-ca-file ca.pem

# Webhook with the same events, authenticated with a shared secret
tenantwatch -webhook https://hooks.example/hexward -webhook-format v2 -webhook-secret-file secret.txt
```

Ready-made content: [hexward-wazuh](https://github.com/nizartuanku/hexward-wazuh)
(decoder and rules, tested on Wazuh 4.14.9) and
[TA-hexward](https://github.com/nizartuanku/TA-hexward) (Splunk add-on).

| Flag | Default | Meaning |
|---|---|---|
| `-export-file` | off | Append HFS NDJSON to this file |
| `-hec-url`, `-hec-token-file`, `-hec-index`, `-hec-ca-file` | off | Splunk HEC; sourcetype `hexward:finding` |
| `-syslog-format` | `kv` | `kv` (original key=value line), `json` (HFS) or `cef` |
| `-syslog-network` | `udp` | `udp`, `tcp`, or `tls` (json/cef only; certificates are always verified) |
| `-syslog-rfc` | `5424` | Header for json/cef: `5424` or `3164` |
| `-webhook-format` | `v1` | `v1` (original digest) or `v2` (HFS events) |
| `-webhook-secret-file` | off | Shared secret sent as `X-Hexward-Token` (v1 and v2) |
| `-export-evidence` | `redacted` | `redacted` drops secret-like evidence keys; `none` sends no evidence |

Live export carries changes (`opened`, `resolved`). To load what already
exists, pull a snapshot once:
`curl -s http://127.0.0.1:8430/api/findings/export`.

## AI Assist (optional)

TenantWatch can explain a finding in plain language with a small language model that runs on
your own hardware. It is off by default. Turn it on by starting a
[hexward-ai](https://github.com/nizartuanku/hexward-ai) sidecar and pointing TenantWatch at it:

```sh
tenantwatch -ai-assist-url http://127.0.0.1:8435
# or try it on the demo tenant: go run ./cmd/demo -ai-assist-url http://127.0.0.1:8435
```

Each finding then gets an **✨ Explain** button. The model writes what the finding means and
what to verify before you act. It also gets a fixed disclaimer.

- **The engine still decides.** The model receives one finding after TenantWatch has produced it.
  It cannot add, remove, re-score or close a finding. If the sidecar is off, slow or broken,
  the button shows a short note and nothing else changes.
- **What leaves the process.** One finding: its check, title, target, severity, status,
  remediation and a sanitised copy of its evidence. Keys that look like secrets (password,
  token, secret, private, credential, cookie, session, signature and similar) are dropped
  first. Nothing goes to the internet. The sidecar runs where you run it.
- **Editions.** The free edition works with a sidecar on the same host. That is the `lab`
  profile, SmolLM3-3B. Pro and Team can also use one dedicated AI host for several products,
  or your own OpenAI-compatible endpoint, through `-ai-assist-key-file`. The recommended
  profile there is `smb` (Phi-4-mini-instruct). Enterprise uses Qwen3.5 (9B, or 35B-A3B as the benchmark tier) or your own endpoint.
- **Language.** English is the supported language in this release. `-ai-assist-lang id`
  (Bahasa Indonesia) remains as an unsupported preview. More languages will be added based on
  demand.
- **Honest limit.** Small local models sometimes add general background that is not in the
  evidence. For example, they may name a well-known attack, and that background can be wrong.
  Treat the explanation as a starting point. The finding, its evidence and its fix text remain
  the record, which is why every explanation carries the "verify against raw findings" line.
- **Speed.** On a CPU-only machine an explanation takes about 15–50 seconds, depending on the
  model. Measurements are in hexward-ai's `docs/TIERS.md`.

Environment equivalents: `TENANTWATCH_AI_ASSIST_URL`, `TENANTWATCH_AI_ASSIST_KEY_FILE`,
`TENANTWATCH_AI_ASSIST_LANG`, `TENANTWATCH_AI_ASSIST_NO_THINKING=1`.

## Honest limits

TenantWatch tells you what it *couldn't* assess instead of pretending everything it didn't read is fine — those show up as `Manual review` info findings. That covers a tenant TenantWatch can read in part.

- **A tenant it cannot read at all is listed as "not scanned", with the reason**: the API cannot be reached, or the sign-in with your app credentials fails. TenantWatch tries again after 30 seconds and then at growing intervals of up to 15 minutes. After you change the credentials file, restart TenantWatch, because it reads that file at start-up. It does not send an alert for a failed scan. Releases up to 0.2.5 showed such a tenant as clean.

- **Sign-in Watch on Microsoft 365 needs Entra ID P1 or P2.** Microsoft gates `/auditLogs/signIns` behind premium licensing, and P1 ships with Microsoft 365 **Business Premium** but *not* with Business Basic or Business Standard. On a tenant without it, every sign-in check stays silent and the dashboard says exactly why. All configuration checks are unaffected.
- **Sign-in Watch on Google Workspace has two blind spots Google itself creates**: the login audit reports no country per event (so `signin-country-hop` cannot run) and no per-event authentication strength (so `signin-admin-1fa` cannot run). Both are reported as unassessed rather than dressed up. In exchange, Google publishes its own `is_suspicious` verdict, which `tenant.signin-suspicious` surfaces.
- Sign-in checks read a **7-day window** each scan and judge it as a whole — there is no stored baseline and no learning period, so the first scan is as useful as the hundredth. Very large tenants are sampled newest-first, and the dashboard says when that happened.
- **Microsoft 365**: per-mailbox external forwarding needs an Exchange mailbox read — surfaced as a manual-review note unless the permission is present.
- **Google Workspace**: OAuth token audit needs the Reports API; Drive external-sharing policy needs Drive settings; per-user IMAP/POP is a Gmail setting — surfaced as manual-review notes.
- Email authentication (SPF/DKIM/DMARC) is read from public DNS; DKIM is best-effort (selectors vary), so its absence is reported as "not detected", never as broken.
- Unlike the rest of the Hexward line, TenantWatch needs outbound access to the Microsoft Graph / Google APIs (it reads *your* tenant, read-only). Credentials and findings stay on your server.
- **Removing a tenant leaves its open findings behind in this release.** Nothing scans the tenant any more, so they cannot resolve on their own: they stay open and keep counting in the dashboard, also after a restart. The dashboard has no button for this; suppress each one through the API: take its `fingerprint` from `GET /api/findings` and send `POST /api/findings/status` with `{"fingerprint":"…","status":"suppressed"}`.

## Editions

| | Free (this repo) | Pro | Team |
|---|---|---|---|
| Tenants | 1 | 10 | unlimited |
| Scan now / custom interval | — | ✓ | ✓ |
| Channels | webhook, syslog | + Slack, Telegram | + Slack, Telegram |

The free edition is Apache-2.0 and fully functional for one tenant. **Pro and Team** (licensed builds, offline activation): **[whop.com/nizar-tuanku/tenantwatch?utm_source=github](https://whop.com/nizar-tuanku/tenantwatch?utm_source=github)** — 14-day trial.

**A custom scan interval is not available.** No current TenantWatch build, free or paid, has a setting for it: every edition scans every 12 hours. Pro and Team add **Scan now** to the dashboard. Do not buy Pro or Team for a custom interval today.

**History is the same in every edition.** No current TenantWatch build, free or paid, deletes old findings: resolved findings stay in the local database. Earlier versions of this table listed 30 days for Free, one year for Pro and unlimited history for Team; those limits were never built. Do not buy Pro or Team for longer history.

**Whop sells paid licences only.** Free: github.com/nizartuanku/tenantwatch — this repository is the free edition, Apache-2.0, no time limit; nothing on Whop is free, so try it here first.

## Install

See [docs/INSTALL.md](docs/INSTALL.md) for the read-only app-registration (M365) and service-account (Google Workspace) setup, and [docs/USER-GUIDE.md](docs/USER-GUIDE.md) for day-to-day use. Quick start:

```sh
# from a release tarball
tar xzf tenantwatch-free-0.2.6-linux-amd64.tar.gz && cd tenantwatch-0.2.6
[ -f tenants.example.json ] || curl -fsSLO https://raw.githubusercontent.com/nizartuanku/tenantwatch/main/tenants.example.json
cp tenants.example.json tenants.json   # fill in your read-only credentials
./tenantwatch -creds tenants.json
# open http://127.0.0.1:8430
```

Findings can be pushed to any webhook or to a syslog collector — point `-syslog` at [Loglight](https://github.com/nizartuanku/loglight) to correlate a tenant posture change with what your logs saw.

## Part of the Hexward line

Self-hosted security tools on one engine — TLS monitoring, attack-surface discovery, canary tokens, CVE prioritisation, firewall auditing, log correlation, DMARC, and this. See the full line and the **Hexward Suite** bundle at **[whop.com/nizar-tuanku](https://whop.com/nizar-tuanku)**.

More from Nizar Tuanku: [YouTube](https://www.youtube.com/@nizartuanku7102) · Instagram [@nizartuanku]

## License

Apache-2.0 (free edition). See [LICENSE.txt](LICENSE.txt).
