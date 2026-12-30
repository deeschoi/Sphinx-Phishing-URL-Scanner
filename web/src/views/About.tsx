import { Link } from "react-router-dom";
import { ScannerPrimer } from "../components/Primer";

const REPO_URL = "https://github.com/deeschoi/Sphinx-Phishing-URL-Scanner";

export function About() {
  return (
    <section className="about">
      <div className="about-top">
        <div className="about-intro">
          <header>
            <h2>How Sphinx reads a link</h2>
            <p className="about-lede">
              Sphinx fetches the page without executing any JavaScript, then pulls signals from the
              URL and the HTML. It returns a verdict along with the features that moved the score.
            </p>
          </header>

          <div className="about-background">
            <h3>Background</h3>
            <p>
              Sphinx began as a DATS 2103 data-mining project on the 2012 UCI Phishing Websites
              dataset (Mohammad, Thabtah &amp; McCluskey). Its 97.7% accuracy turned out inflated:
              nearly half the rows are duplicate feature patterns, and five of its 30 features
              (Alexa rank, PageRank, 2012 blocklists and others) can no longer be measured. So the
              live scanner was rebuilt on PhiUSIIL (Prasad &amp; Chandra, 2023), 235,795 recent URLs
              with features that can still be extracted today.
            </p>
            <p>
              Each scan measures 48 features from the URL string and, when the page loads, its HTML.
              An XGBoost model scores them, evaluated on a hold-out split grouped by hostname so no
              site appears in both training and test. SHAP values show which signals pushed the
              score up or down. Private and local addresses are refused before any request is made.
            </p>
            <p>
              When reputation checks are on, a scan also asks Google Safe Browsing and URLhaus
              whether the link is listed, and looks up how old the domain is. A listing overrides
              the model. Google cannot guarantee its information is comprehensive or error-free:
              some risky sites may not be identified, and some safe sites may be identified in
              error. Not being listed does not mean a link is safe.
            </p>
            <p>
              The original coursework lives on under the Research tab. Nothing there is used to
              score a URL.
            </p>
          </div>
        </div>

        <aside className="about-facts" aria-label="At a glance">
          <h3>At a glance</h3>
          <dl>
            <div>
              <dt>48</dt>
              <dd>features from the URL and page HTML, scored by XGBoost</dd>
            </div>
            <div>
              <dt>235,795</dt>
              <dd>training URLs (PhiUSIIL, 2023), plus about 12,900 links from 2025-26 for the link model</dd>
            </div>
            <div>
              <dt>96.2%</dt>
              <dd>
                accuracy on the 364 of 542 recent live links it could rate, vs 99.9% on the 2023 dataset's held-out split
              </dd>
            </div>
          </dl>
          <p className="about-links">
            <a href={REPO_URL} target="_blank" rel="noreferrer">
              Source code on GitHub
            </a>
          </p>
        </aside>
      </div>

      <ScannerPrimer />

      {/* Router links keep the scroll position; the Scanner's hero is at the top. */}
      <Link to="/" className="scan-button about-cta" onClick={() => window.scrollTo(0, 0)}>
        Scan a URL
      </Link>
    </section>
  );
}
