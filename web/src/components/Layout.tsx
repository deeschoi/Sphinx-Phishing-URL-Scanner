import { Link, NavLink } from "react-router-dom";
import { type ReactNode, useEffect, useRef } from "react";
import { prefersStillness } from "../motion";

const TABS = [
  { to: "/", label: "Scanner", end: true },
  { to: "/batch", label: "Batch", end: false },
  { to: "/history", label: "History", end: false },
  { to: "/stats", label: "Stats", end: false },
  { to: "/findings", label: "Research", end: false },
  { to: "/about", label: "About", end: false },
] as const;

const EYE = "M2.5 11Q12 3 21.5 11Q12 19 2.5 11Z";
// Pupil travel in viewBox units: wide across, shallow up and down.
const LOOK_X = 3;
const LOOK_Y = 1.2;

// An eye with a slit pupil: the sphinx's gaze. It follows the pointer, blinks,
// and narrows while a scan runs (CSS, keyed off .scan-progress being on screen).
function BrandMark() {
  const pupil = useRef<SVGGElement>(null);
  useEffect(() => {
    if (prefersStillness()) return;
    let frame = 0;
    const onMove = (event: PointerEvent) => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        const el = pupil.current;
        const svg = el?.ownerSVGElement;
        if (!el || !svg) return;
        const box = svg.getBoundingClientRect();
        const dx = event.clientX - (box.left + box.width / 2);
        const dy = event.clientY - (box.top + box.height / 2);
        const dist = Math.hypot(dx, dy) || 1;
        // Full travel once the pointer is ~300px away; less when it is close.
        const reach = Math.min(1, dist / 300);
        el.style.transform = `translate(${(dx / dist) * LOOK_X * reach}px, ${(dy / dist) * LOOK_Y * reach}px)`;
      });
    };
    window.addEventListener("pointermove", onMove, { passive: true });
    return () => {
      window.removeEventListener("pointermove", onMove);
      cancelAnimationFrame(frame);
    };
  }, []);
  return (
    <svg className="brand-mark" viewBox="0 0 24 28" aria-hidden="true" focusable="false">
      <defs>
        <clipPath id="brand-eye-clip">
          <path d={EYE} />
        </clipPath>
      </defs>
      <path
        d={EYE}
        fill="none"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinejoin="round"
      />
      {/* Brow, teardrop and spiral tail sit outside the clip so they stay put. */}
      <g fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round">
        <path d="M4 4.5Q12 0.5 20 4.5" />
        <path d="M12 17.5V22.5" />
        <path d="M19.5 13.5Q21.5 21 16.5 23.5Q13.8 24.8 14 22.8Q14.4 21.4 15.8 22" />
      </g>
      <g clipPath="url(#brand-eye-clip)">
        <g ref={pupil} className="brand-pupil">
          <circle className="brand-iris" cx="12" cy="11" r="4.2" />
          <path d="M12 8a3 3 0 1 0 0 6a3 3 0 1 0 0-6Z" fill="currentColor" />
        </g>
      </g>
    </svg>
  );
}

export function Layout({ children }: { children: ReactNode }) {
  return (
    <>
      <header className="masthead">
        <div className="wrap">
          <Link to="/" className="brand">
            <BrandMark />
            <h1>Sphinx</h1>
            <p className="brand-kicker">phishing scanner</p>
          </Link>
          {/* Plain navigation, not a tablist. role="tablist" without
              aria-selected/aria-controls told a screen reader these were tabs
              and then gave it none of the state a tab is supposed to carry. */}
          <nav className="tabs" aria-label="Sections">
            {TABS.map((tab) => (
              <NavLink
                key={tab.to}
                to={tab.to}
                end={tab.end}
                className={({ isActive }) => (isActive ? "tab is-active" : "tab")}
              >
                {tab.label}
              </NavLink>
            ))}
          </nav>
        </div>
      </header>
      <main className="wrap">
        <section className="view">{children}</section>
      </main>
      <footer className="footer">
        <div className="wrap footer-grid">
          <p>
            The scanner is trained on the PhiUSIIL Phishing URL dataset (Prasad
            &amp; Chandra, 2023): 48 features from the URL string and the fetched
            HTML, evaluated on a hold-out split grouped by hostname so no host
            appears in both training and test. Held-out accuracy is measured on
            that dataset's frozen columns; the live figures on each scan are the
            same model re-extracting features over the network, and they are the
            ones that describe a real scan.
          </p>
          <p>
            The <strong>Research</strong> tab is separate coursework on
            the older UCI Phishing Websites dataset (Mohammad, Thabtah &amp;
            McCluskey, 2012). Nothing there is used to score a URL.
          </p>
        </div>
      </footer>
    </>
  );
}
