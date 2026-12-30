# How well Sphinx actually scores

This is the evaluation write-up: live vs holdout numbers, what was tried and rejected, and why the served model is PhiUSIIL rather than the 2012 UCI table. How a scan is extracted: [methodology.md](methodology.md). Verdicts, features, and payload: [parameters.md](parameters.md). Install and config: [README](../README.md).

## Live vs holdout

Two XGBoost models are served. The **page model** is trained on [PhiUSIIL](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) (Prasad & Chandra, 2023): 235,795 rows, 47 of the 48 measured features, 42.8% phishing. The **link model** reads only the site address and also learns from links first seen in 2025-26 (see [Newer links](#newer-links-december-2026)). Page-model evaluation is a **host-grouped holdout** — no hostname is shared between train and test.

The model card reports **99.85% accuracy** on that holdout (99.92% before `IsHTTPS` was removed). That number is measured on the **frozen 2023 CSV columns**. It is an upper bound, not a deployment estimate. The UI reports both this figure and the live-sample figure on every scan.

`scripts/07_live_sample_eval.py` re-extracts every feature over the network, which is what Sphinx actually does:

```bash
PYTHONPATH=src python scripts/07_live_sample_eval.py --seed 7 --n-per-class 120
```

Held-out sample, seed 7, 120 unique hosts per class (tuning was done on seed 42):

| | After URL disagreement (Aug 2026) | After mirror rule + TLD prior |
|---|---|---|
| Accuracy | 0.906 | **0.967** |
| Recall | 0.750 | **0.906** |
| False-positive rate | 0.009 | **0.000** |
| Precision | 0.980 | **1.000** |

Of 240 hosts, 58 no longer resolve (54 of them phishing). That churn, not the model, is the main limit on live recall. Of those 58 unrated hosts, the eval dump still records 53 as phishing-shaped on the URL string. The remaining handful used to receive a `legitimate` string chip; current Sphinx withholds that chip, because a clean-looking origin is not evidence that a dead host is safe.

The six remaining misses are kits parked on compromised real domains (the page was not a free-hosting suffix, so the mirror rule correctly stays off) or fetches that fell back to URL-only. A path-only auxiliary signal is out of scope here. Seed 42, same size, reads 96.1% accuracy / 90.3% recall / 0.8% FPR, so the seed-7 card is not a one-draw fluke.

## After "can't verify" (December 2026)

Sphinx no longer calls a link safe when the page was not really read, and it judges the page a link lands on rather than the address that was pasted. Seed 202, 120 hosts per class, never used to choose the rules (`reports/phiusiil_live_sample_eval_seed202.json`). Rates are over links whose host resolved, with 95% intervals:

| | Result |
|---|---|
| Phishing-labelled links called safe | 4 of 67 (6.0%, 2.3–14.4%) |
| Legitimate sites flagged | 1 of 114 (0.9%, 0.2–4.8%) |
| Legitimate sites shown "can't verify" | 21 of 114 (18.4%, 12.4–26.5%) |

Read these with two cautions:

- **The labels are from 2023.** All four "called safe" links were pasted as `http://` and now redirect to `https://` pages. Two load as ordinary sites (a forum, a musician), one is a company page with a login form, and one showed no title. Nobody has rechecked the labels, so all four count as misses.
- **The sample flatters the old behaviour.** Every `http://` row in PhiUSIIL is phishing, so judging the pasted address caught those links for the wrong reason. The same rule called `http://www.wikipedia.org` suspicious and could not verify `http://github.com`.

The hosts also come from the training dataset, so this is not an independent test.

## Newer links (December 2026)

The sections above test on 2023 links from the training dataset. A test on links first seen from October 2025, from other sources, looked very different, and led to new models:

- **Link model.** Retrained on PhiUSIIL plus 5,629 phishing links and 7,254 ordinary links from 2025-26, without `IsHTTPS`. Older and newer links weigh the same.
- **Page model.** Same 2023 data, without `IsHTTPS`. Every `http://` row in PhiUSIIL is phishing, so the model flagged real http sites.

Each live page was fetched once and scored by both versions, with blocklists off. Seed 404 shares no link with the live sample used to choose between versions (`reports/recent_live_eval.json`). It is not fully independent: its links are part of the 4,419-link test below that picked the link model, though no model trained on them.

| Links first seen from October 2025 | Before | After |
|---|---|---|
| Ordinary sites flagged | 60 of 358 (16.8%) | **7 of 358 (2.0%, 0.9-4.0%)** |
| Ordinary sites shown "can't verify" | 67 (18.7%) | 80 (22.3%) |
| Phishing links flagged | 91 of 184 (49.5%) | 79 (42.9%) |
| Phishing links called safe | 5 (2.7%) | 7 (3.8%, 1.9-7.6%) |
| Phishing links shown "can't verify" | 88 (47.8%) | 98 (53.3%) |

A third sample (seed 505), drawn after the last scanner fix, had 305 more ordinary sites: 33 were flagged before (10.8%) and 9 after (3.0%), with "can't verify" going from 74 to 76. On its 69 links labelled phishing in 2023, links called safe rose from 5 to 8. The three new ones now forward to an Adobe "missing" page, an AWS product page and a domain-sale page.

Fewer real sites are flagged. The cost is that more phishing links are shown as "can't verify" instead of flagged. The rise in links called safe (5 to 7) is within noise.

On address alone, trained on links before October 2025 and tested on 4,419 later ones from other domains:

| Candidate | AUC | Caught at 1% false alarms |
|---|---|---|
| Old link model | 0.712 | 4% |
| Without `IsHTTPS`, 2023 data only | 0.759 | 23% |
| **Without `IsHTTPS`, plus newer links (served)** | **0.815** | **36%** |
| Also path, brand and word features | 0.889 | 49% |
| Logistic regression on character n-grams | 0.938 | 57% |
| Average of the last two | 0.939 | 57% |

The last three score best but were **rejected**. At the same cut, on 50 well-known real pages, they flagged 2, 8 and 6, including `login.microsoftonline.com` and `accounts.google.com/signin`. The chosen one flagged none. After its final refit on all newer links it puts one over the block cut (`docs.github.io`) and one over the warn cut (`login.microsoftonline.com`). In live scans of the same 50 pages, which also read the page, wrong warnings fell from 5 to 1 (`docs.github.io`). The rejected models could be revisited with many more real login pages in the training data.

Cautions:

- "Ordinary" links come from Common Crawl and are unlabelled. A few may be bad.
- Phishing and ordinary links come from different sources, so some of the gain may be source style. As a check, 80 OpenPhish domains from outside the training data were caught 35% of the time, up from 10%.
- Newer phishing links are campaign-heavy (USPS and toll texts).
- The served link model was refitted on all newer links after this test, so the test describes the method rather than that exact file.
- The ordinary links are not published, because Common Crawl's terms do not clearly allow it. `models/` holds the trained model, `scripts/08_collect_urls.py` collects a similar set, and `scripts/09_train_url_model.py` trains it.

## What was measured and rejected

Three plausible changes made things worse and were backed out; the reasoning is in the code comments so they are not retried:

- *A free-hosting-platform feature.* These suffixes cover 22,478 phishing rows and **1** legitimate row in PhiUSIIL. Trained as an input it became the #2 feature and scored real docs sites (`docs.github.io`, `nextjs.vercel.app`) at *p* ≈ 0.999. Kept only as the routing hint in [methodology.md](methodology.md).
- *Counting subdomain depth against the platform suffix.* Cost 4.7 points of recall: it also lowers every kit parked on those same suffixes, which is the larger population.
- *Widening the JS-shell heuristic and imputing all HTML features.* Cost 5.1 and 10.3 points of recall respectively. A phishing kit is also a thin page behind a few scripts, and `HasPasswordField` / `Bank` / `Pay` are genuinely measured on a kit's login page.

A separate encoding bug in the CSV has been replaced: `TLDLegitimateProb` was P(TLD | legit) — a volume share that made `.uk` (95% legitimate) look like phishing and `.com` look safe because it is half the legit class. Training now stores a Bayesian-shrunk P(legit | TLD) fit on the training split only. `tests/test_phiusiil.py` pins that `.io` / `.app` are no longer near-zero and that `docs.github.io` / `nextjs.vercel.app` do not pin at *p* ≈ 0.99 from the prior alone.

## Why this project exists (2012 → 2023)

The original notebook ([`research/Choi_Final.ipynb`](../research/Choi_Final.ipynb)) trained Random Forest on a random 80/20 split of the [UCI Phishing Websites](https://archive.ics.uci.edu/dataset/327/phishing+websites) set (Mohammad, Thabtah & McCluskey, 2012): 11,055 rows, 30 integer features, **97.69% test accuracy**. That number is real and also inflated. 47% of rows are exact duplicate feature patterns; a random split scores memorisation. Under `StratifiedGroupKFold` on those pattern ids, LightGBM is the honest winner at 0.956 accuracy, and the leak is 1–2 points for tree ensembles.

Five of those 30 features cannot be reproduced in 2026 (Alexa, toolbar PageRank, Google Index, inbound-link counts, 2012 blocklists). `SSLfinal_State` was the dominant signal in 2012; Let's Encrypt made it cheap to fake. A model trained under 2012 HTTPS prevalence drops recall from 0.95 to **0.78** if every site is forced to “have SSL”.

That is why Sphinx is not a 25-feature 2012 Random Forest with placeholders. The served model is PhiUSIIL (2023 URLs, living HTML features, host-grouped split), with a URL-only fallback so missing page content is not scored as a kit.

The **Research findings** tab still surfaces the 2012 leakage, encoding-audit, and obsolescence tables. They are the argument for replacing that model, not the score Sphinx shows you.

## Limitations

- Training pages are **2023 crawls**. Live 2026 HTML (minified homepages, JS shells) is a shifted distribution. Treat the grouped-holdout figure as an upper bound. On recent live links Sphinx reads **96.2% accuracy / 91.9% recall / 2.5% FPR** on the 364 of 542 it could rate.
- Roughly a quarter of PhiUSIIL phishing hosts no longer resolve, so live recall is measured on a shrinking and non-random subset of the phishing class.
- Page fetches do not execute JavaScript. SPA shells are imputed for a handful of link-count features; password / bank / pay markers are left as measured.
- `TLDLegitimateProb` is now a shrunk P(legit|TLD), not the CSV's volume share. Rare reputable TLDs no longer look identical to phishing TLDs.
- Free-hosting suffixes are a routing hint, not a feature, because they almost perfectly separate the PhiUSIIL classes.
- The page model has no time-based test. It has only seen 2023 pages.
- The served models are **not calibrated**. Holdout Brier is 0.0012 on frozen columns, but live false positives pin at *p* ≈ 1.0 and platform-hosted kits at *p* ≈ 0. Read the gauge as a score, not as a frequency.
- Rate limits and the concurrency cap are process-local. Replicating the API needs a shared store (Redis) to hold across instances.
- Unreachable hosts with a clean origin get no `url_pattern_risk` chip. Absence of a chip is not a legitimate verdict.
- The analyst explains a scan; it does not add detection. It can only be as right as the scan it is reading, and it is a language model — the tool trail under each answer is there to be checked. A visitor Groq key transits HTTPS to this API for that request; treat the operator as trusted for the duration of the chat.

## References

Prasad, A., & Chandra, S. (2023). PhiUSIIL Phishing URL Dataset. UCI Machine Learning Repository. https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset

Mohammad, R. M., Thabtah, F., & McCluskey, L. (2012). An Assessment of Features Related to Phishing Websites Using an Automated Technique. *ICITST*, 492–497.

UCI Machine Learning Repository: Phishing Websites Dataset. https://archive.ics.uci.edu/dataset/327/phishing+websites
