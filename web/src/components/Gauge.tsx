import { useEffect, useState } from "react";
import { formatProbability } from "../format";
import { prefersStillness } from "../motion";
import { BLOCK_P, GAUGE_CIRCUMFERENCE, WARN_P, gaugeColour } from "../verdict";

const COUNT_MS = 1200;

/** Counts from 0 to target. jsdom (no matchMedia) and reduced motion get the end value. */
function useCountUp(target: number, enabled: boolean) {
  const [value, setValue] = useState(enabled ? 0 : target);
  useEffect(() => {
    if (!enabled || prefersStillness()) {
      setValue(target);
      return;
    }
    const start = performance.now();
    let frame = 0;
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / COUNT_MS);
      setValue(target * (1 - (1 - t) ** 3));
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [target, enabled]);
  return value;
}

export function Gauge({
  probability,
  verdict,
  urlOnly,
  listed = false,
  animate = false,
  warn = WARN_P,
  block = BLOCK_P,
}: {
  probability: number;
  verdict: string;
  urlOnly: boolean;
  /** A blocklist decided the verdict, so the number is only the model's opinion. */
  listed?: boolean;
  /** Fill the arc and count the number up on mount. */
  animate?: boolean;
  /** The cuts this scan was judged by. The page and link models differ. */
  warn?: number;
  block?: number;
}) {
  const zones = [
    { cls: "is-safe", from: 0, to: warn },
    { cls: "is-warn", from: warn, to: block },
    { cls: "is-danger", from: block, to: 1 },
  ];
  const shown = useCountUp(probability, animate);
  const offset = GAUGE_CIRCUMFERENCE * (1 - probability);
  return (
    <div className={animate ? "gauge is-animated" : "gauge"}>
      <svg viewBox="0 0 120 120" className="gauge-svg" aria-hidden="true">
        <circle className="gauge-halo" cx="60" cy="60" r="57" />
        <circle className="gauge-track" cx="60" cy="60" r="52" />
        {zones.map((z) => (
          <circle
            key={z.cls}
            className={`gauge-zone ${z.cls}`}
            cx="60"
            cy="60"
            r="52"
            strokeDasharray={`${GAUGE_CIRCUMFERENCE * (z.to - z.from)} ${GAUGE_CIRCUMFERENCE}`}
            strokeDashoffset={-GAUGE_CIRCUMFERENCE * z.from}
          />
        ))}
        {[warn, block].map((p) => (
          // The svg is already rotated -90deg, so p*360deg from 3 o'clock lands on the arc.
          <line
            key={p}
            className="gauge-tick"
            x1="60"
            y1="5"
            x2="60"
            y2="11"
            transform={`rotate(${p * 360 + 90} 60 60)`}
          />
        ))}
        <circle
          className="gauge-arc"
          cx="60"
          cy="60"
          r="52"
          style={{ stroke: gaugeColour(verdict), strokeDashoffset: offset }}
        />
      </svg>
      <div className="gauge-label">
        <strong>{formatProbability(shown)}</strong>
        <span>
          {listed ? (
            <>
              model&apos;s
              <br />
              score
            </>
          ) : verdict === "unverified" ? (
            // A bare low "phishing probability" would read as a clean bill of health.
            <>
              score only,
              <br />
              not a verdict
            </>
          ) : urlOnly ? (
            <>
              URL-string
              <br />
              score
            </>
          ) : (
            <>
              phishing
              <br />
              probability
            </>
          )}
        </span>
      </div>
    </div>
  );
}
