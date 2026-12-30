# Handoff: Sphinx accuracy upgrade

Written 2026-12-12, corrected 2026-12-29 after checking each claim against the code and data.

**Status (2026-12-29):** done in PRs 11, 12 and the model PR that follows: steps 1, 2 (without PhishTank, OpenPhish or an allowlist), 3, 5 and 6, and step 4 for the link model only. Still open: retraining the page model on fresh pages. Results: [findings.md](findings.md#newer-links-december-2026).

## Trigger case

`https://jumidai.com/ch` was reported as phishing. Sphinx returned **legitimate at 7.8%**.

What happened:

1. **Page fetch failed.** The server resets the connection (plain `curl` fails the same way). Phishing kits often block scanners like this. Sphinx fell back to the URL-only model.
2. **The URL string looks clean.** It has 19 characters, no subdomain, no digits and uses HTTPS.
3. **HTTPS was the biggest single factor**, pulling the score about 1.17 toward legitimate.
4. **HTTPS bias is real but is not the root cause.** In PhiUSIIL, every HTTP URL is phishing and every legitimate URL uses HTTPS. But a URL model retrained without `IsHTTPS` still scores this link 0.097 (0.080 with it). The real fault was giving a "legitimate" verdict for a page that was never seen.

Reproduce: `phishing scan https://jumidai.com/ch --json`

Unverified: the only evidence that the URL is phishing is the user report. Sphinx never loaded the page, and no blocklist was checked.

## Steps, in order of payoff

1. **Treat "couldn't fetch the page" as a warning sign.** A reset connection, DNS that resolves but the page won't load, or anti-bot blocking should give "unknown / suspicious," never a confident safe verdict. Change the `fetch_failed` / `use_url_only` branch in `src/phishing/scanner.py` (around lines 438 and 586). Small change; it would have caught this URL.
2. **Check reputation before the model.** Look the URL up in Google Safe Browsing, PhishTank, OpenPhish and URLhaus. Check domain age through WHOIS/RDAP; phishing domains are often days or weeks old. It would not have caught this link: `jumidai.com` was registered on 2026-01-01. Add an allowlist of top sites (e.g. Tranco top 10k) to avoid false alarms. WHOIS/TLS code already exists in `src/phishing/features/infra_features.py`, but the served model doesn't use it.
3. **Remove the shortcut features from the URL model.** Drop or weaken `IsHTTPS`. Check other columns for the same 100%-one-way pattern: `TLDLegitimateProb`, `URLLength`, `NoOfSubDomain`. PhiUSIIL's legitimate URLs are mostly `https://www.<brand>.com` homepages, so the model partly learns what a homepage looks like rather than what phishing looks like.
4. **Train on fresh, realistic data.** Add recent phishing URLs from OpenPhish/PhishTank feeds, and legitimate URLs that include deep links, not just homepages. Split by time: train on older months, test on newer ones. This needs a new time-based split: `src/phishing/decay.py` only covers the 2012 UCI table, not the served model.
5. **Build a regression set out of real misses.** Put every reported mistake, starting with `jumidai.com/ch`, in a fixed test file that runs in CI. Track how many phishing URLs slip through at a fixed false-alarm rate, not just accuracy.
6. **Add a third verdict, "unsure."** When the URL and page models disagree, or there's little evidence, say "can't verify, be careful" instead of "legitimate." The goal is to never be confidently wrong.

**Suggested start:** steps 1 and 5. They're small, testable, and would have flagged the trigger case. Steps 2–4 are bigger projects.

## Data check (PhiUSIIL, `datasets/PhiUSIIL_Phishing_URL_Dataset.csv`)

In this dataset, label 1 = legitimate and label 0 = phishing.

| Slice | Phishing | Legitimate |
|---|---|---|
| HTTP | 100.0% | 0.0% |
| HTTPS | 26.9% | 73.1% |
| URL length ≤ 25 (raw URL) | 27.9% | 72.1% |

The model does not read the raw length. It uses the origin with `www.` and the path removed, because every legitimate row has `www.` and none has a path.
