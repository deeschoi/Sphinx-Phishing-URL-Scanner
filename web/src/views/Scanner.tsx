import { type CSSProperties, type FormEvent, Fragment, Suspense, lazy, useEffect, useLayoutEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";
import { fetchScan, scanUrl, warmScanner } from "../api";
import { Analyst } from "../components/Analyst";
import { Gauge } from "../components/Gauge";
import { Lottie } from "../components/Lottie";
import { StatusMessage } from "../components/EmptyState";
import { ReputationNotice } from "../components/ReputationNotice";
import { ScannerPrimer } from "../components/Primer";
import { VerdictBadge } from "../components/VerdictBadge";
import { downloadJson } from "../export";
import { prefersStillness } from "../motion";
import { fixed, formatProbability, pct, yesNo } from "../format";
import { WITHHELD_VERDICTS, gaugeColour, urlPatternClass, urlPatternLabel } from "../verdict";
import type { Reputation, ReputationSource, ScanResult, Signal } from "../types";
import scanSweep from "../assets/lottie/scan-sweep.json";
import verdictSeal from "../assets/lottie/verdict-seal.json";
import unreachableArt from "../assets/art/unreachable.svg";

// three.js stays out of the Scanner chunk; it loads after first paint.
const SphinxScene = lazy(() => import("../components/SphinxScene"));

const EXAMPLES = [
  { url: "https://www.wikipedia.org", label: "wikipedia.org" },
  { url: "http://neverssl.com", label: "neverssl.com" },
  { url: "https://github.com/python/cpython", label: "github.com" },
];

const LIVE_SIGNALS_TITLE = "Why the model decided this";
const LIVE_SIGNALS_SUB =
  "Each bar is a SHAP value: how far that single signal pushed the score, in log-odds, away from the model's average prediction.";
const URL_ONLY_SIGNALS_TITLE = "URL-string score (page not measured)";
const URL_ONLY_SIGNALS_SUB =
  "The model scored the URL string and placeholder features. That number is not a live-site judgment.";

export function Scanner() {
  const [params] = useSearchParams();
  const [url, setUrl] = useState(params.get("url") ?? "");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState(false);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<ScanResult | null>(null);
  // The URL being scanned right now; null when idle or loading a stored scan.
  const [scanning, setScanning] = useState<string | null>(null);
  // Guards against out-of-order responses: only the newest scan may write.
  const requestId = useRef(0);
  const autoScanned = useRef<string | null>(null);
  const typingTimer = useRef<number | undefined>(undefined);

  async function runScan(target: string) {
    const trimmed = target.trim();
    // Without this the example chips could start a second scan while the first
    // was in flight, and whichever finished last won.
    if (!trimmed || busy) return;
    const id = ++requestId.current;
    setBusy(true);
    setScanning(trimmed);
    setError(false);
    setStatus("Fetching the page and scoring it…");
    try {
      // One request, answered when the scan is done. The queued job route
      // cost a QStash hop, a second (often cold) function and a poll loop;
      // batches still use it.
      const payload = await scanUrl(trimmed);
      if (id !== requestId.current) return;
      setResult(payload);
      setStatus(null);
    } catch (err) {
      if (id !== requestId.current) return;
      setError(true);
      setStatus(err instanceof Error ? err.message : "Scan failed.");
      // The previous result is deliberately left on screen. Clearing it meant a
      // transient network error wiped the verdict the user was still reading.
    } finally {
      if (id === requestId.current) {
        setBusy(false);
        setScanning(null);
      }
    }
  }

  async function hydrateScan(scanId: string) {
    const id = ++requestId.current;
    setBusy(true);
    setScanning(null);
    setError(false);
    setStatus("Loading stored scan…");
    try {
      const payload = await fetchScan(scanId);
      if (id !== requestId.current) return;
      if (payload.url) setUrl(payload.url);
      setResult(payload);
      setStatus(null);
    } catch (err) {
      if (id !== requestId.current) return;
      setError(true);
      setStatus(err instanceof Error ? err.message : "Could not load that scan.");
    } finally {
      if (id === requestId.current) setBusy(false);
    }
  }

  // Load the model while the visitor is still typing a URL.
  useEffect(() => {
    warmScanner();
    return () => window.clearInterval(typingTimer.current);
  }, []);

  /** Example chips type their URL into the box (~0.6s), then scan it. */
  function typeThenScan(target: string) {
    if (busy) return;
    window.clearInterval(typingTimer.current);
    if (prefersStillness()) {
      setUrl(target);
      void runScan(target);
      return;
    }
    const step = Math.max(1, Math.ceil(target.length / 24));
    let typed = 0;
    typingTimer.current = window.setInterval(() => {
      typed = Math.min(target.length, typed + step);
      setUrl(target.slice(0, typed));
      if (typed === target.length) {
        window.clearInterval(typingTimer.current);
        void runScan(target);
      }
    }, 25);
  }

  // History deep-links here with ?scan=<id> to rehydrate, or ?url= to rescan.
  useEffect(() => {
    const scanId = params.get("scan");
    if (scanId) {
      if (autoScanned.current === `scan:${scanId}`) return;
      autoScanned.current = `scan:${scanId}`;
      void hydrateScan(scanId);
      return;
    }
    const preset = params.get("url");
    if (!preset) return;
    setUrl(preset);
    if (autoScanned.current === preset) return;
    autoScanned.current = preset;
    void runScan(preset);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [params]);

  // Keep the compact scan bar and verdict at the top. Layout effect so this
  // wins over scroll anchoring / live-region focus before the first paint of
  // the result.
  useLayoutEffect(() => {
    if (!result) return;
    window.scrollTo(0, 0);
  }, [result]);

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    void runScan(url);
  }

  return (
    <div className={result ? "scanner-active" : "scanner-idle"}>
      <div className="scan-stage">
        {result ? null : <AmbientUrls />}
        <section className="scan-hero" aria-label="Scan a URL">
          {result ? (
            <p className="hero-kicker">Scan another URL</p>
          ) : (
            <>
              <Suspense fallback={null}>
                <SphinxScene />
              </Suspense>
              <p className="hero-kicker">Live phishing scanner</p>
              <h2 className="hero-title">Paste a URL. Sphinx will score it.</h2>
              <p className="hero-lede">
                Sphinx fetches the page (JavaScript is never executed), extracts
                signals from the URL and the HTML, and returns a verdict with the
                features that moved the score.
              </p>
            </>
          )}
          <form className="scanbar" autoComplete="off" onSubmit={onSubmit}>
            <input
              className="url-input"
              value={url}
              onChange={(event) => setUrl(event.target.value)}
              placeholder="Paste a URL for Sphinx to judge"
              aria-label="URL to scan"
              spellCheck={false}
            />
            <button className="scan-button" type="submit" disabled={busy}>
              {busy ? "Scanning…" : "Scan"}
            </button>
          </form>
          <p className="examples">
            Try:
            {EXAMPLES.map((example) => (
              <button
                key={example.url}
                type="button"
                className="chip"
                disabled={busy}
                onClick={() => typeThenScan(example.url)}
              >
                {example.label}
              </button>
            ))}
          </p>
          <ReputationNotice />
        </section>
        <div aria-live="polite" aria-atomic="true">
          {scanning ? (
            <ScanProgress key={scanning} url={scanning} status={status ?? ""} />
          ) : status ? (
            <StatusMessage message={status} error={error} />
          ) : null}
        </div>
      </div>
      {/* Keyed so a new result remounts and replays its entrance. */}
      {result ? (
        <ScanResultView key={result.scan_id ?? result.final_url} result={result} />
      ) : (
        <ScannerPrimer />
      )}
    </div>
  );
}

// Made-up decoration, not scans: drifting behind the idle hero. Each has a
// fixed spot so nothing lands behind the headline (the centre is also masked).
const AMBIENT = [
  { url: "https://docs.example.org/guide/install", safe: true, x: 4, y: 10 },
  { url: "http://secure-login.acc0unt-verify.net/session", safe: false, x: 58, y: 6 },
  { url: "https://shop.example.com/cart?id=4417", safe: true, x: 70, y: 24 },
  { url: "http://192.0.2.14/wallet/restore.php", safe: false, x: 2, y: 34 },
  { url: "https://news.example.net/2026/12/briefing", safe: true, x: 74, y: 48 },
  { url: "http://bank-alerts.support/verify-identity", safe: false, x: 6, y: 62 },
  { url: "https://mail.example.org/inbox", safe: true, x: 66, y: 72 },
  { url: "http://login-0ffice.example.co/auth/reset", safe: false, x: 18, y: 86 },
  { url: "https://status.example.dev/incidents", safe: true, x: 48, y: 92 },
];

function AmbientUrls() {
  return (
    <div className="ambient" aria-hidden="true">
      {AMBIENT.map((item, i) => (
        <span
          key={item.url}
          className={item.safe ? "ambient-url is-safe" : "ambient-url is-flagged"}
          style={
            {
              left: `${item.x}%`,
              top: `${item.y}%`,
              "--dur": `${11 + (i % 4) * 2}s`,
              "--delay": `${-i * 1.7}s`,
              "--dx": `${i % 2 ? 28 : -28}px`,
            } as CSSProperties
          }
        >
          {item.url}
        </span>
      ))}
    </div>
  );
}

const SCAN_STEPS = ["Resolving host", "Fetching page", "Extracting signals", "Scoring"];
// shortcut: steps advance on a timer because /scan answers in one response;
// drive them from server events if the scan route ever streams progress.
const STEP_MS = 900;

function ScanProgress({ url, status }: { url: string; status: string }) {
  const [step, setStep] = useState(0);
  useEffect(() => {
    const timer = setInterval(
      () => setStep((s) => Math.min(s + 1, SCAN_STEPS.length - 1)),
      STEP_MS,
    );
    return () => clearInterval(timer);
  }, []);
  return (
    <div className="scan-progress">
      <div className="scan-target">{url}</div>
      <Lottie data={scanSweep} loop className="scan-sweep" />
      <ol className="scan-steps" aria-hidden="true">
        {SCAN_STEPS.map((label, i) => (
          <li
            key={label}
            className={i < step ? "is-done" : i === step ? "is-active" : undefined}
          >
            {label}
          </li>
        ))}
      </ol>
      <p className="sr-only">{status}</p>
    </div>
  );
}

function ScanResultView({ result }: { result: ScanResult }) {
  const coverage = result.coverage;
  const quality = result.model_quality;
  const live = quality.live_sample;
  let notes = [...(result.notes ?? [])];
  if (result.error) notes.unshift(result.error);
  const reason = result.verdict_reason?.text;
  // The rationale may open with the reason, which is already shown above it.
  const rationale = reason ? result.rationale.replace(reason, "").trim() : result.rationale;
  if (reason) notes = notes.filter((text) => text !== reason);
  // Only worth showing when there is no live verdict to show instead. Beside
  // "can't verify", a safe-sounding chip would read as a clearance.
  const patternRisk =
    WITHHELD_VERDICTS.has(result.verdict) &&
    !(
      result.verdict === "unverified" &&
      (result.url_pattern_risk === "legitimate" || result.url_pattern_risk === "probably safe")
    )
      ? result.url_pattern_risk
      : null;
  const redirected = result.final_url !== result.url;

  return (
    <article
      className="result"
      style={{ "--verdict": gaugeColour(result.verdict) } as CSSProperties}
    >
      <div className="verdict-card">
        <div className="verdict-main">
          <Lottie data={verdictSeal} className="verdict-seal" />
          <VerdictBadge verdict={result.verdict} />
          {result.reputation?.listed ? <ListedLine reputation={result.reputation} /> : null}
          {patternRisk ? (
            <span
              className={`badge-url-pattern ${urlPatternClass(patternRisk)}`}
              title="How the URL string alone scores. This is not a live-page judgment."
            >
              {urlPatternLabel(patternRisk)}
            </span>
          ) : null}
          {reason ? <p className="verdict-reason">{reason}</p> : null}
          <h2 className="verdict-url">{result.final_url}</h2>
          {result.host_unicode ? (
            <p className="host-unicode">
              Unicode host: {result.host_unicode}
            </p>
          ) : null}
          {redirected ? (
            <p className="verdict-redirect">
              Redirected from <span className="clip">{result.url}</span>
            </p>
          ) : null}
          {rationale ? <p className="rationale">{rationale}</p> : null}
        </div>
        {result.verdict === "unreachable" ? (
          <img className="verdict-art" src={unreachableArt} alt="" />
        ) : null}
        <Gauge
          animate
          probability={result.probability}
          verdict={result.verdict}
          urlOnly={result.url_only}
          listed={result.reputation?.listed}
        />
      </div>

      <DualScores result={result} />

      {notes.length ? (
        <div className="notes">
          {notes.map((text) => (
            <div className="note" key={text}>
              {text}
            </div>
          ))}
        </div>
      ) : null}

      <h3 className="section-title">
        {result.url_only
          ? URL_ONLY_SIGNALS_TITLE
          : result.reputation?.listed
            ? "What moved the model's score"
            : LIVE_SIGNALS_TITLE}
      </h3>
      <p className="section-sub">
        {result.url_only ? URL_ONLY_SIGNALS_SUB : LIVE_SIGNALS_SUB}
      </p>
      <SignalList signals={result.signals} />

      <div className="meta-grid">
        <div className="meta-card">
          <h4>Scan coverage</h4>
          <dl>
            <Meta term="Reachability" value={coverage.reachability || "—"} />
            <Meta term="DNS resolved" value={yesNo(coverage.dns_ok)} />
            <Meta term="Page downloaded" value={yesNo(coverage.page_fetched)} />
            <Meta
              term="HTTP status"
              value={coverage.http_status ? String(coverage.http_status) : "—"}
            />
            <Meta term="Redirects followed" value={String(coverage.redirects ?? 0)} />
            {(coverage.redirect_hops?.length ?? 0) > 0 ? (
              <div className="hop-block">
                <dt>Hop list</dt>
                <dd>
                  <ol className="hop-list">
                    {coverage.redirect_hops!.map((hop) => (
                      <li key={hop.url}>
                        {hop.url}
                        {hop.shortener ? " (shortener)" : ""}
                      </li>
                    ))}
                  </ol>
                </dd>
              </div>
            ) : null}
            {/* Not "certificate inspected": no handshake is made and no
                certificate is parsed. This is the scheme of the landing page. */}
            <Meta term="Served over HTTPS" value={yesNo(coverage.https)} />
            <Meta
              term="Signals used"
              value={`${coverage.features_used} of ${coverage.features_in_dataset}`}
            />
            <Meta term="Model" value={result.model} />
          </dl>
        </div>
        <div className="meta-card">
          <h4>Model reliability</h4>
          <dl>
            <Meta term="Held-out accuracy" value={pct(quality.accuracy)} />
            <Meta term="AUROC" value={fixed(quality.auroc, 3)} />
            <Meta
              term="Warn / block thresholds"
              value={`${quality.warn_threshold.toFixed(2)} / ${quality.block_threshold.toFixed(2)}`}
            />
          </dl>
          <p className="meta-caption">
            Measured on {quality.measured_on ?? "a held-out split"} — not on live
            pages.
          </p>
          {live ? (
            <>
              <h5 className="meta-subhead">On live pages</h5>
              <dl>
                <Meta term="Accuracy" value={pct(live.accuracy)} />
                <Meta term="Phishing caught" value={pct(live.recall, 0)} />
                <Meta term="False alarm rate" value={pct(live.false_positive_rate)} />
              </dl>
              <p className="meta-caption">
                Same model, features re-extracted over the network on{" "}
                {live.n_per_class ?? "—"} hosts per class. This is what a scan of a
                real URL gets. {live.unrated_hosts ?? 0} sampled links were
                dead or could not be verified, so they were not rated.
              </p>
            </>
          ) : null}
        </div>
        {result.reputation ? <ReputationCard reputation={result.reputation} /> : null}
      </div>

      <Analyst result={result} />
      <div className="result-actions">
        <button
          type="button"
          className="ghost-button"
          onClick={() =>
            downloadJson(`sphinx-scan-${result.scan_id ?? "latest"}.json`, result)
          }
        >
          Export JSON
        </button>
      </div>
    </article>
  );
}

const SOURCE_STATUS: Record<ReputationSource["status"], string> = {
  match: "listed",
  note: "related listing",
  clear: "not listed",
  skipped: "not checked",
  error: "couldn't check",
};

// Wording and links required by Google's Safe Browsing usage policy:
// https://developers.google.com/safe-browsing/reference/Appropriate.Usage
function GoogleAdvisory() {
  return (
    <a href="https://developers.google.com/safe-browsing/v4/advisory">
      Advisory provided by Google
    </a>
  );
}

// RDAP is a domain-age lookup, not a list, so "not listed" would be wrong for it.
function sourceStatus({ name, status }: ReputationSource): string {
  if (name === "rdap" && status === "clear") return "checked";
  if (name === "rdap" && status === "note") return "new domain";
  return SOURCE_STATUS[status] ?? status;
}

function ListedLine({ reputation }: { reputation: Reputation }) {
  const matches = reputation.sources.filter((s) => s.status === "match");
  // Google's attribution must never sit on a warning that came from someone else.
  const google = matches.some((s) => s.name === "safe_browsing");
  const others = matches.filter((s) => s.name !== "safe_browsing").map((s) => s.label);
  return (
    <div className="listed-line">
      <p>
        <strong>This link is on a blocklist.</strong>
        {others.length ? ` Listed by ${others.join(" and ")}.` : null}
      </p>
      {google ? (
        <p>
          Google Safe Browsing flags it as a suspected unsafe page. Learn about{" "}
          <a href="https://developers.google.com/search/docs/monitor-debug/security/social-engineering">
            social engineering
          </a>{" "}
          and{" "}
          <a href="https://developers.google.com/search/docs/monitor-debug/security/malware">
            malware
          </a>
          . Google cannot guarantee its information is complete or error-free: some risky
          sites may not be identified, and some safe sites may be identified in error.{" "}
          <GoogleAdvisory />.
        </p>
      ) : null}
    </div>
  );
}

function domainAge(days: number): string {
  const [n, unit] =
    days < 60
      ? [days, "day"]
      : days < 730
        ? [Math.floor(days / 30.44), "month"]
        : [Math.floor(days / 365.25), "year"];
  return `${n} ${unit}${n === 1 ? "" : "s"}`;
}

function ReputationCard({ reputation }: { reputation: Reputation }) {
  return (
    <div className="meta-card reputation-card">
      <h4>Reputation checks</h4>
      <dl>
        {reputation.sources.map((source) => (
          <Fragment key={source.name}>
            <Meta term={source.label} value={sourceStatus(source)} />
            <dd className="source-detail">
              {source.detail}
              {source.name === "safe_browsing" && source.status === "match" ? (
                <>
                  {" "}
                  <GoogleAdvisory />.
                </>
              ) : null}
            </dd>
          </Fragment>
        ))}
        {reputation.domain_age_days != null ? (
          <Meta term="Domain age" value={domainAge(reputation.domain_age_days)} />
        ) : null}
      </dl>
      <p className="meta-caption">Not being listed does not mean a link is safe.</p>
    </div>
  );
}

/** Both estimators' scores, shown whenever they exist and disagree materially.
 *  The API has always returned these; hiding them made a rescued false positive
 *  look like a mysteriously low page score. */
function DualScores({ result }: { result: ScanResult }) {
  const page = result.page_probability;
  const urlScore = result.url_probability;
  if (page == null || urlScore == null) return null;
  const gap = Math.abs(page - urlScore);
  if (!result.url_disagreement && gap < 0.2) return null;
  return (
    <div className={`dual-scores${result.url_disagreement ? " is-reconciled" : ""}`}>
      <div className="dual-score">
        <span className="dual-label">Page-content model</span>
        <strong>{formatProbability(page)}</strong>
      </div>
      <div className="dual-score">
        <span className="dual-label">URL-string model</span>
        <strong>{formatProbability(urlScore)}</strong>
      </div>
      <p className="dual-note">
        {result.url_disagreement
          ? page != null && urlScore != null && page < urlScore
            ? "The two models disagreed. The URL-string score is the one shown above: the page looks like a rich legitimate site, but the host sits on shared free hosting, where platform HTML looks rich by construction."
            : "The two models disagreed. The URL-string score is the one shown above, because the page model's heaviest features are the ones that drifted since the 2023 training crawl."
          : "The two models differ on this page. The score above is the page model's; the URL-string score is what the model would say without downloading anything."}
      </p>
    </div>
  );
}

function Meta({ term, value }: { term: string; value: string }) {
  return (
    <>
      <dt>{term}</dt>
      <dd>{value}</dd>
    </>
  );
}

function SignalList({ signals }: { signals: Signal[] }) {
  if (!signals.length) {
    return (
      <p className="section-sub">
        No per-signal attribution is available for this scan.
      </p>
    );
  }
  const scale = Math.max(...signals.map((s) => Math.abs(s.contribution)), 0.5);
  return (
    <ul className="signals">
      {signals.map((signal) => {
        const width = (Math.abs(signal.contribution) / scale) * 50;
        const dir = signal.contribution >= 0 ? "up" : "down";
        const flat = Math.abs(signal.contribution) < 0.005;
        return (
          <li
            key={signal.feature}
            className={`signal${signal.measured ? "" : " is-unmeasured"}`}
          >
            <div>
              <span className="signal-name">{signal.label}</span>
              <span className="signal-value">
                {signal.measured ? signal.value_meaning : "Could not be measured"}
              </span>
              {signal.encoding_unreliable ? (
                <span
                  className="signal-flag"
                  title="In this dataset the feature behaves opposite to its documented meaning."
                >
                  encoding unreliable
                </span>
              ) : null}
            </div>
            <div className="signal-evidence">{signal.evidence}</div>
            <div className="bar">
              <span className="bar-axis" />
              <span className={`bar-fill ${dir}`} style={{ width: `${width}%` }} />
            </div>
            <div
              className={`signal-score ${flat ? "flat" : dir}`}
              title={signal.direction}
            >
              {signal.contribution >= 0 ? "+" : "−"}
              {Math.abs(signal.contribution).toFixed(2)}
            </div>
          </li>
        );
      })}
    </ul>
  );
}
