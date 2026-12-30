# Parameters

Numbers and names the scanner actually uses. How they are extracted: [methodology.md](methodology.md). How well they hold up live: [findings.md](findings.md). Environment variables for running Sphinx: [README](../README.md#configuration).

## Fetch limits

| Limit | Value |
|---|---|
| Timeout | 8s default; API accepts 2–20s |
| Body cap | 2 MB (truncated HTML is noted, not scored as a full page) |
| Redirects | 8, followed by hand; each hop re-validated |
| Schemes | `http` / `https` only |

`--tier A` is URL-string only (no network, no reputation lookups). `B` fetches HTML. `full` (default) is what the website uses.

## Verdicts

Bands are derived from the warn/block cuts the model ships with. `probably safe` is `warn / 2`, so all four live bands stay reachable.

| Verdict | Meaning |
|---|---|
| **phishing** | Score at or above the block threshold, or the link is on a blocklist (`reputation.listed`). Treat the link as hostile. |
| **suspicious** | Score at or above the warn threshold, below block. |
| **probably safe** | Live page, score below warn but not in the lowest band. |
| **legitimate** | Live page, lowest band. The model found no phishing signals — not a clearance to type a password. |
| **unreachable** | The hostname did not resolve. No live-site rating, unless the link is listed. |
| **not_probed** | Offline scan (`--tier A`). No live-site rating. Shown in the UI as **not rated**. |
| **unverified** | Shown as **can't verify**. A low band the check could not back up (see `verdict_reason`). Not a clearance. `risk` and `prediction` are null; `probability` keeps the model score. |

A failed fetch is still scored by the URL-only model, with a note that the page was not measured. A low band from it becomes `unverified`; a suspicious or phishing band is shown as-is.

## verdict_reason

Set exactly when the verdict is `unverified`, otherwise `null`. `text` is one or two plain sentences that never say the site is safe or phishing. When the failed fetch's path is kit-shaped, the text also notes that a `.html` or `.php` ending is common in phishing kits and in real sites.

| Code | Cause |
|---|---|
| `connection` | Connection reset or refused |
| `blocked` | HTTP 401, 403, 429 or 503, or an anti-bot check served with a 2xx (`cf-mitigated: challenge`, or a known interstitial title) |
| `http_error` | Any other non-2xx status |
| `timeout` | No answer in time |
| `tls` | Secure connection could not be set up |
| `not_html` | 2xx with an empty body or a non-HTML `Content-Type` |
| `other` | Any other fetch failure, including a page that could not be parsed |
| `redirected` | The pasted URL alone is at or above the URL block cut or has a kit-shaped path, is not a known shortener, and forwarded to a different registered domain |
| `new_domain` | The domain was registered under 30 days ago and the band was otherwise `legitimate` or `probably safe` |
| `listing_expired` | A stored scan whose verdict rested on a Safe Browsing listing that is now too old to show |
| `models_disagree` | Page measured; the URL string is at or above the URL block cut, the page is below warn, and the host is not a free-hosting platform. Also: the drift rescue would give a low band on a page with a password field, or on an address that is only `probably safe` |

## reputation

`null` when `SPHINX_REPUTATION=0` or the scan is offline; absent on older stored scans.

| Field | Value |
|---|---|
| `sources[]` | `{ name, label, status, detail }`. `name` is `safe_browsing`, `urlhaus` or `rdap`; `detail` is one sentence written by Sphinx, never third-party text |
| `sources[].status` | `match` (exact listing), `note` (weaker hint: URLhaus lists only the host or an offline URL; for `rdap`, a domain under 30 days old), `clear` (checked, not listed), `skipped` (no key or not applicable), `error` (timeout or failure) |
| `domain_age_days` | Integer, or `null` when unknown |
| `own_verdict` | Only when `listed`: the verdict fields Sphinx reached without the listing |
| `listed` | `true` when any source is a `match`; the verdict is then `phishing` |

`clear`, `skipped`, `error` and an old domain never lower risk. The batch CSV's last column, `blocklisted`, is `yes`, `no`, or blank when no blocklist answered.

Served cuts (page model: `reports/06_model_card.json`; link model: `models/url_model.json`). Page cuts can shift slightly when a deploy retrains with another xgboost version:

| Cut | Threshold |
|---|---|
| page model: warn | 0.315 |
| page model: block | 0.855 |
| link model: warn | 0.723 |
| link model: block | 0.932 |

The score is not calibrated. Read the gauge as a score, not as a frequency.

## Features

48 columns are measured. The page model (XGBoost, 235,795 PhiUSIIL rows, 42.8% phishing) scores 47 of them; the link model scores 19 URL columns and also learns from 2025-26 links. `IsHTTPS` is shown but scored by neither. Page-model evaluation is a **host-grouped holdout** — no hostname is shared between train and test. The label is recoded so **1 = phishing**.

**URL string (20)** — no network:

`URLLength`, `DomainLength`, `IsDomainIP`, `TLDLength`, `NoOfSubDomain`, `HasObfuscation`, `NoOfObfuscatedChar`, `ObfuscationRatio`, `NoOfLettersInURL`, `LetterRatioInURL`, `NoOfDegitsInURL`, `DegitRatioInURL`, `NoOfEqualsInURL`, `NoOfQMarkInURL`, `NoOfAmpersandInURL`, `NoOfOtherSpecialCharsInURL`, `SpacialCharRatioInURL`, `IsHTTPS`, `CharContinuationRate`, `TLDLegitimateProb`

`IsHTTPS` is the scheme bit, not a certificate check.

**HTML (28)** — measured only when a 2xx page was fetched:

`LineOfCode`, `LargestLineLength`, `HasTitle`, `DomainTitleMatchScore`, `URLTitleMatchScore`, `HasFavicon`, `Robots`, `IsResponsive`, `NoOfURLRedirect`, `NoOfSelfRedirect`, `HasDescription`, `NoOfPopup`, `NoOfiFrame`, `HasExternalFormSubmit`, `HasSocialNet`, `HasSubmitButton`, `HasHiddenFields`, `HasPasswordField`, `Bank`, `Pay`, `Crypto`, `HasCopyrightInfo`, `NoOfImage`, `NoOfCSS`, `NoOfJS`, `NoOfSelfRef`, `NoOfEmptyRef`, `NoOfExternalRef`

Dropped as identifiers or label leaks: `FILENAME`, `URL`, `Domain`, `TLD`, `Title`, `URLSimilarityIndex`, `URLCharProb`.

Scan-time substitutions (not training columns):

- SPA shells impute `NoOfExternalRef`, `NoOfSelfRef`, `NoOfEmptyRef`, `LineOfCode`.
- Minified lines above 20,000 characters are treated as unmeasured and filled with the legitimate-class median.

Free-hosting suffixes and kit-shaped paths are routing hints, not features. See [methodology.md](methodology.md).

## What a result contains

- Verdict, probability, and a one-line rationale.
- Reputation checks and domain age (`reputation`).
- Top SHAP contributors (log-odds, not percentages), flagged when a feature was not actually measured.
- Scan coverage: reachability, DNS, page download, HTTP status, redirects followed, whether the landing page was HTTPS (scheme only — no certificate is parsed), and how many of the 48 features were used.
- Model reliability: grouped-holdout accuracy / AUROC vs the live-sample figures in [findings.md](findings.md).
- Notes (redirects, truncated HTML, JavaScript shells, URL-only fallback, disagreement).
- Optional dual scores when the two estimators disagree.

## Analyst tools

| Tool | Returns |
|---|---|
| `get_signals` | Ranked SHAP list, with whether each feature was measured |
| `get_features` | Raw values for any of the 48 columns |
| `get_extraction_warnings` | What could not be measured, and what was substituted |
| `get_model_card` | Dataset, holdout vs live metrics, thresholds, documented leaks |
| `get_host_history` | Prior verdicts for the same hostname, from this caller's scan telemetry |
| `rescan_url` | A fresh scan, through the same SSRF guard, capped per conversation and by the scan rate limit |

## HTTP API

Guarded routes require `X-API-Key` when `SPHINX_API_KEY` is set. When it is unset, they accept anonymous callers only according to `SPHINX_ALLOW_ANONYMOUS` (default `loopback`; the Vercel project sets `1`).

| Method | Path | Auth | Body / query |
|---|---|---|---|
| `POST` | `/api/scan` | guarded | `{ "url", "timeout"? }` |
| `POST` | `/api/scan/jobs` | guarded | `{ "url", "timeout"? }` → 202 `{ job_id }` |
| `GET` | `/api/scan/jobs/{id}` | guarded | Status, and the full payload when `done` |
| `POST` | `/api/scan/batch` | guarded | `{ "urls": [...], "timeout"? }` (cap is `SPHINX_BATCH_MAX_URLS` clamped to the per-minute scan budget; one rate-limit slot per URL) |
| `GET` | `/api/scan/batch/{id}` | guarded | Per-URL status plus a rollup |
| `POST` | `/api/chat` | guarded | Scan already returned. Optional `X-Groq-Api-Key`. |
| `GET` | `/api/scans` | guarded | `limit` (1–200, default 50), `offset`. On the public demo, only the caller's rows |
| `GET` | `/api/scans/{id}` | guarded | Full stored payload by public id (`to_full_dict`) |
| `GET` | `/api/stats` | guarded | `days` (7 / 30 / 90) |
| `GET` | `/api/agent` | public | Whether chat needs a visitor Groq key |
| `GET` | `/api/model` | public | Feature lists, holdout + live metrics, thresholds |
| `GET` | `/api/findings` | public | 2012 research tables for the Findings tab |
| `GET` | `/api/health` | public | Liveness only. Never touches the model or DB |
| `GET` | `/api/ready` | public | Readiness: model artifact loaded, DB answers, UI built |

`/` and client-side routes (`/batch`, `/history`, `/stats`, `/findings`) serve the built React app. OpenAPI is off unless `SPHINX_ENABLE_DOCS=1`, in which case it is at `/docs`. Responses carry a content-security policy, `X-Content-Type-Options: nosniff`, and `Referrer-Policy: no-referrer`. Scan, chat, and stats responses are `Cache-Control: no-store`.
