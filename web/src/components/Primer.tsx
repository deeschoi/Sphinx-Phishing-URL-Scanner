import type { CSSProperties } from "react";
import { useInView } from "../motion";
import { BLOCK_P, WARN_P } from "../verdict";
import { Gauge } from "./Gauge";
import { VerdictBadge } from "./VerdictBadge";

const URL_PARTS = [
  { text: "http://", note: "No HTTPS: shown, not scored" },
  { text: "secure-login.", note: "Bait words in the subdomain" },
  { text: "paypa1-verify.com", note: "Lookalike host: 1 for l" },
  { text: "/account/update.php", note: "Login-style path" },
];

// The example score threads sections 2 and 3: the gauge fills to it and the
// scale's marker stops on it.
const EXAMPLE_P = 0.91;

const EXAMPLE_SIGNALS = [
  { label: "Hostname length", value: 1.8 },
  { label: "Lookalike host", value: 1.2 },
  { label: "Password form on page", value: 0.9 },
  { label: "Few external links", value: -0.4 },
];

const ZONES = [
  { from: 0, to: 0.2, verdict: "legitimate", note: "Very low score on a page that loaded." },
  { from: 0.2, to: WARN_P, verdict: "probably safe", note: "Low score. Not a guarantee the site is honest." },
  { from: WARN_P, to: BLOCK_P, verdict: "suspicious", note: "Cleared the warn threshold but not a block." },
  { from: BLOCK_P, to: 1, verdict: "phishing", note: "High confidence. Treat the link as hostile." },
];

function AnnotatedUrl() {
  const [ref, seen] = useInView<HTMLDivElement>();
  return (
    <div ref={ref} className={`anno${seen ? " is-in" : ""}`}>
      <p className="anno-url" aria-label="Example: http://secure-login.paypa1-verify.com/account/update.php">
        {URL_PARTS.map((part, i) => (
          <span key={part.text} className="anno-part" style={{ "--i": i } as CSSProperties}>
            <span className="anno-text">{part.text}</span>
            <span className="anno-note">
              <span className="anno-num">{i + 1}</span>
              {part.note}
            </span>
          </span>
        ))}
      </p>
      <p className="anno-after">
        Then the fetched page: forms, external links, HTML structure, and every
        redirect on the way. Private and local addresses are refused before any
        request is made.
      </p>
    </div>
  );
}

function ExampleResult() {
  const [ref, seen] = useInView<HTMLDivElement>();
  const scale = Math.max(...EXAMPLE_SIGNALS.map((s) => Math.abs(s.value)));
  return (
    <div ref={ref} className={`example${seen ? " is-in" : ""}`} aria-hidden="true">
      <div className="example-head">
        <div>
          <span className="example-kicker">Example result</span>
          <VerdictBadge verdict="phishing" />
          <p className="example-url">secure-login.paypa1-verify.com</p>
        </div>
        <Gauge probability={seen ? EXAMPLE_P : 0} verdict="phishing" urlOnly={false} />
      </div>
      <ul className="example-signals">
        {EXAMPLE_SIGNALS.map((s, i) => {
          const dir = s.value >= 0 ? "up" : "down";
          return (
            <li key={s.label} style={{ "--i": i } as CSSProperties}>
              <span>{s.label}</span>
              <span className="bar">
                <span className="bar-axis" />
                <span
                  className={`bar-fill ${dir}`}
                  style={{ width: seen ? `${(Math.abs(s.value) / scale) * 50}%` : 0 }}
                />
              </span>
              <span className={`signal-score ${dir}`}>
                {s.value >= 0 ? "+" : "−"}
                {Math.abs(s.value).toFixed(1)}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

function VerdictScale() {
  const [ref, seen] = useInView<HTMLDivElement>();
  return (
    <div ref={ref} className={`scale${seen ? " is-in" : ""}`}>
      <div className="scale-track">
        {ZONES.map((z) => (
          <span
            key={z.verdict}
            className={`scale-zone is-${z.verdict.replace(" ", "-")}`}
            style={{ flexGrow: z.to - z.from }}
          />
        ))}
        <span className="scale-marker" style={{ left: `${(seen ? EXAMPLE_P : 0) * 100}%` }}>
          <span>{EXAMPLE_P.toFixed(2)}</span>
        </span>
      </div>
      <div className="scale-ticks" aria-hidden="true">
        {[0, 0.2, WARN_P, BLOCK_P, 1].map((t) => (
          <span key={t} style={{ left: `${t * 100}%` }}>
            {t === 0 || t === 1 ? t : t.toFixed(2).replace(/^0/, "")}
          </span>
        ))}
      </div>
      <ol className="scale-zones">
        {ZONES.map((z, i) => (
          <li key={z.verdict} style={{ flexGrow: z.to - z.from, "--i": i } as CSSProperties}>
            <VerdictBadge verdict={z.verdict} />
            <p>{z.note}</p>
          </li>
        ))}
      </ol>
      <p className="scale-off">
        <VerdictBadge verdict="unreachable" />
        <span>
          Off the scale. The host did not resolve, so Sphinx withholds a live-site
          rating instead of guessing safe.
        </span>
      </p>
      <p className="scale-off">
        <VerdictBadge verdict="unverified" />
        <span>
          Off the scale. The page could not be checked, or the two models disagree,
          so a low score is not reported as safe.
        </span>
      </p>
    </div>
  );
}

export function ScannerPrimer() {
  return (
    <div className="primer">
      <section className="primer-row">
        <header>
          <h3>What Sphinx looks at</h3>
          <p className="section-sub">The URL string first, then the page it lands on.</p>
        </header>
        <AnnotatedUrl />
      </section>
      <section className="primer-row">
        <header>
          <h3>What you get back</h3>
          <p className="section-sub">
            A probability, a verdict, and the signals that moved it. Optional
            analyst chat walks through the same evidence if you paste a Groq key.
          </p>
        </header>
        <ExampleResult />
      </section>
      <section className="primer-row">
        <header>
          <h3>Verdicts Sphinx can return</h3>
          <p className="section-sub">
            Ratings are cuts on one probability. Sphinx does not call a link safe
            when it could not check the page.
          </p>
        </header>
        <VerdictScale />
      </section>
    </div>
  );
}
