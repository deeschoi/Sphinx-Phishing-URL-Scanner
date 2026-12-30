import { act, fireEvent, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { Scanner } from "./views/Scanner";
import type { Reputation, ReputationSource, ScanResult } from "./types";

// The idle primer shows example badges too; only the result card's badge counts.
const RESULT_BADGE = { selector: ".verdict-card .badge" };

function jsonResponse(body: unknown, status = 200): Promise<Response> {
  return Promise.resolve({
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 403 ? "Forbidden" : "OK",
    json: () => Promise.resolve(body),
  } as Response);
}

function scanResult(overrides: Partial<ScanResult> = {}): ScanResult {
  return {
    url: "https://example.com",
    final_url: "https://example.com",
    redirect_chain: [],
    http_status: 200,
    reachability: {
      status: "resolved",
      dns_ok: true,
      page_fetched: true,
      tls_inspected: true,
      final_url: "https://example.com",
      status_code: 200,
      n_redirects: 0,
      redirect_chain: [],
      truncated: false,
    },
    verdict: "legitimate",
    risk: "legitimate",
    prediction: "legitimate",
    threshold: 0.205,
    warnings: [],
    features: {},
    url_only: false,
    probability: 0.02,
    page_probability: 0.02,
    url_probability: 0.05,
    url_pattern_risk: "legitimate",
    url_disagreement: false,
    rationale: "This looks legitimate; page structure pulled the score toward safe.",
    notes: [],
    error: null,
    signals: [
      {
        feature: "NoOfExternalRef",
        label: "Off-domain links",
        contribution: -2.1,
        measured: true,
        value_meaning: "42",
        encoding_unreliable: false,
        evidence: "42",
        direction: "pushed toward legitimate",
      },
    ],
    coverage: {
      reachability: "resolved",
      dns_ok: true,
      page_fetched: true,
      https: true,
      tls_checked: true,
      http_status: 200,
      redirects: 0,
      truncated: false,
      features_used: 48,
      features_in_dataset: 48,
    },
    model: "XGBoost",
    model_quality: {
      accuracy: 0.9995,
      auroc: 0.9999,
      recall_at_warn: 0.9995,
      false_positive_rate_at_warn: 0.0005,
      warn_threshold: 0.205,
      block_threshold: 0.9,
      measured_on: "grouped holdout of the frozen 2023 dataset columns",
      live_sample: {
        accuracy: 0.906,
        recall: 0.75,
        false_positive_rate: 0.009,
        n_per_class: 120,
        unrated_hosts: 59,
      },
    },
    ...overrides,
  } as ScanResult;
}

function renderScanner(initial = "/") {
  return render(
    <MemoryRouter initialEntries={[initial]}>
      <Scanner />
    </MemoryRouter>,
  );
}

/** The Analyst panel polls /api/agent on mount; every test stubs it off so the
 *  chat UI never interferes with what is being asserted. */
function stubFetch(handler: (url: string, init?: RequestInit) => Promise<Response>) {
  const spy = vi.fn((input: RequestInfo | URL, init?: RequestInit) =>
    handler(String(input), init),
  );
  vi.stubGlobal("fetch", spy);
  return spy;
}

function isScanPost(input: unknown, init: unknown): boolean {
  return (
    String(input).endsWith("/api/scan") &&
    (init as RequestInit | undefined)?.method === "POST"
  );
}

const AGENT_OFF = { enabled: false, model: null, detail: "not configured" };

function stubScanApi(
  result: ScanResult | ((url: string, init?: RequestInit) => Promise<Response>),
) {
  return stubFetch((url, init) => {
    if (url.includes("/api/agent")) return jsonResponse(AGENT_OFF);
    if (url.includes("/api/warm")) return jsonResponse({}, 204);
    if (typeof result === "function") return result(url, init);
    if (url.includes("/api/scans/")) return jsonResponse(result);
    return jsonResponse(result);
  });
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Scanner", () => {
  it("warms the model once on load, before any scan", async () => {
    const spy = stubScanApi(scanResult());
    renderScanner();
    await waitFor(() =>
      expect(spy.mock.calls.filter(([input]) => String(input) === "/api/warm")).toHaveLength(1),
    );
    expect(spy.mock.calls.some(([input, init]) => isScanPost(input, init))).toBe(false);
  });

  it("fills the idle scanner with primer cards", () => {
    renderScanner();
    expect(
      screen.getByRole("heading", { name: "Paste a URL. Sphinx will score it." }),
    ).toBeInTheDocument();
    expect(screen.getByText("What Sphinx looks at")).toBeInTheDocument();
    expect(screen.getByText("What you get back")).toBeInTheDocument();
    expect(screen.getByText("Verdicts Sphinx can return")).toBeInTheDocument();
  });

  it("hides the idle primer after a scan returns", async () => {
    stubScanApi(scanResult());
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    expect(screen.queryByText("What Sphinx looks at")).not.toBeInTheDocument();
    expect(
      screen.queryByRole("heading", { name: "Paste a URL. Sphinx will score it." }),
    ).not.toBeInTheDocument();
  });

  it("shows the URL under a scanline while the scan runs, then clears it", async () => {
    let answer: (r: Response) => void = () => {};
    stubScanApi(() => new Promise<Response>((resolve) => (answer = resolve)));
    const user = userEvent.setup();
    const { container } = renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(container.querySelector(".scan-target")).toHaveTextContent("https://example.com");
    expect(screen.getByText("Fetching the page and scoring it…")).toBeInTheDocument();

    answer(await jsonResponse(scanResult()));
    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    expect(container.querySelector(".scan-progress")).toBeNull();
  });

  it("types an example chip's URL into the box before scanning it", async () => {
    vi.useFakeTimers();
    vi.stubGlobal("matchMedia", () => ({ matches: false }));
    const spy = stubScanApi(scanResult());
    renderScanner();
    const input = screen.getByLabelText("URL to scan") as HTMLInputElement;

    fireEvent.click(screen.getByRole("button", { name: "wikipedia.org" }));
    act(() => vi.advanceTimersByTime(100));
    expect(input.value.length).toBeGreaterThan(0);
    expect("https://www.wikipedia.org".startsWith(input.value)).toBe(true);
    expect(spy.mock.calls.some(([u, i]) => isScanPost(u, i))).toBe(false);

    await act(async () => vi.advanceTimersByTime(1000));
    expect(input.value).toBe("https://www.wikipedia.org");
    expect(spy.mock.calls.filter(([u, i]) => isScanPost(u, i))).toHaveLength(1);
    vi.useRealTimers();
    vi.unstubAllGlobals();
  });

  it("renders a verdict, its rationale, and the live-sample metrics", async () => {
    stubScanApi(scanResult());
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    expect(screen.getByText(/pulled the score toward safe/)).toBeInTheDocument();
    // Both accuracy figures are on screen, and each says what it measured.
    expect(screen.getByText("100.0%")).toBeInTheDocument(); // held-out, rounded
    expect(screen.getByText("90.6%")).toBeInTheDocument(); // live sample
    expect(screen.getByText(/not on live pages/)).toBeInTheDocument();
    expect(screen.getByText("On live pages")).toBeInTheDocument();
  });

  it("shows the API's message when a private target is refused", async () => {
    stubScanApi(() =>
      jsonResponse({ detail: "Refusing to scan a private or local address." }, 403),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "http://127.0.0.1");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(
      await screen.findByText("Refusing to scan a private or local address."),
    ).toBeInTheDocument();
  });

  it("keeps the previous result on screen when a later scan fails", async () => {
    let posts = 0;
    stubScanApi(() => {
      posts += 1;
      return posts === 1
        ? jsonResponse(scanResult())
        : jsonResponse({ detail: "Scan failed: ConnectionError" }, 500);
    });
    const user = userEvent.setup();
    renderScanner();

    const input = screen.getByLabelText("URL to scan");
    await user.type(input, "https://example.com");
    await user.click(screen.getByRole("button", { name: "Scan" }));
    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();

    await user.clear(input);
    await user.type(input, "https://broken.example");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("Scan failed: ConnectionError")).toBeInTheDocument();
    // The verdict the user was reading is still there.
    expect(screen.getByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
  });

  it("withholds a rating for an unreachable host but still shows the URL chip", async () => {
    stubScanApi(
      scanResult({
        verdict: "unreachable",
        risk: null,
        prediction: null,
        url_only: true,
        url_pattern_risk: "phishing",
        probability: 0.94,
        rationale: "The hostname does not resolve, so this is not a live-site judgment.",
        coverage: {
          ...scanResult().coverage,
          reachability: "unreachable",
          dns_ok: false,
          page_fetched: false,
          https: false,
          tls_checked: false,
          http_status: null,
        },
      }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://gone.example");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    // The badge and the coverage row both say "unreachable"; the badge is the
    // one that matters, so match it by its class rather than by text alone.
    const badge = await screen.findByText("unreachable", { selector: ".badge" });
    expect(badge).toBeInTheDocument();
    expect(screen.getByText("URL pattern: phishing")).toBeInTheDocument();
    expect(screen.getByText(/URL-string score/)).toBeInTheDocument();
  });

  it("does not show a legitimate URL chip for an unreachable clean origin", async () => {
    stubScanApi(
      scanResult({
        verdict: "unreachable",
        risk: null,
        prediction: null,
        url_only: true,
        url_pattern_risk: null,
        probability: 0.06,
        rationale:
          "The hostname does not resolve, so this is not a live-site judgment. A clean-looking origin is not a finding that the site is safe.",
        coverage: {
          ...scanResult().coverage,
          reachability: "unreachable",
          dns_ok: false,
          page_fetched: false,
          https: false,
          tls_checked: false,
          http_status: null,
        },
      }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://inzizi.com/");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    const badge = await screen.findByText("unreachable", { selector: ".badge" });
    expect(badge).toBeInTheDocument();
    expect(screen.queryByText(/URL pattern:/)).not.toBeInTheDocument();
    expect(screen.queryByText("legitimate", RESULT_BADGE)).not.toBeInTheDocument();
  });

  it("labels an offline scan instead of printing the raw verdict", async () => {
    stubScanApi(scanResult({ verdict: "not_probed", risk: null, url_only: true }));
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://example.com");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("not rated")).toBeInTheDocument();
    expect(screen.queryByText("not_probed")).not.toBeInTheDocument();
  });

  const REASON = `The site refused the connection. ${"This does not show the link is harmless. ".repeat(20)}`.trim();

  async function scanUnverified(overrides: Partial<ScanResult>) {
    stubScanApi(
      scanResult({
        verdict: "unverified",
        risk: null,
        prediction: null,
        url_only: true,
        url_pattern_risk: "legitimate",
        final_url: `https://example.com/${"a".repeat(2000)}`,
        ...overrides,
      }),
    );
    renderScanner("/?url=https%3A%2F%2Fexample.com");
    return screen.findByText("can't verify", RESULT_BADGE);
  }

  it("shows the reason once and no safe chip for an unverified scan", async () => {
    await scanUnverified({
      verdict_reason: { code: "connection", text: REASON },
      rationale: `${REASON} The URL string alone scores low.`,
      notes: [REASON],
    });
    expect(screen.getAllByText(REASON, { exact: false })).toHaveLength(1);
    expect(screen.getByText("The URL string alone scores low.")).toBeInTheDocument();
    expect(screen.queryByText(/URL pattern:/)).not.toBeInTheDocument();
    expect(screen.getByText(/not a verdict/)).toBeInTheDocument();
  });

  it("renders an unverified scan without verdict_reason and keeps a phishing chip", async () => {
    await scanUnverified({ url_pattern_risk: "phishing", rationale: "Plain rationale." });
    expect(document.querySelector(".verdict-reason")).toBeNull();
    expect(screen.getByText("Plain rationale.")).toBeInTheDocument();
    expect(screen.getByText("URL pattern: phishing")).toBeInTheDocument();
  });

  async function scanReputation(overrides: Partial<ScanResult>) {
    stubScanApi(scanResult(overrides));
    renderScanner("/?url=https%3A%2F%2Fexample.com");
    await screen.findByRole("button", { name: "Export JSON" });
  }

  function reputation(
    status: ReputationSource["status"],
    detail = "Checked.",
  ): Reputation {
    return {
      sources: [
        { name: "safe_browsing", label: "Google Safe Browsing", status, detail },
        { name: "urlhaus", label: "URLhaus", status, detail },
      ],
      domain_age_days: 400,
      listed: status === "match",
    };
  }

  const advisory = () => screen.queryAllByRole("link", { name: "Advisory provided by Google" });

  it("says a listed link is on a blocklist and labels the gauge as the model's", async () => {
    await scanReputation({
      verdict: "phishing",
      risk: "phishing",
      reputation: reputation("match"),
    });
    expect(screen.getByText("This link is on a blocklist.")).toBeInTheDocument();
    expect(screen.getByText(/suspected unsafe page/)).toBeInTheDocument();
    expect(document.querySelector(".gauge-label")).toHaveTextContent("model'sscore");
    expect(advisory()).toHaveLength(2);
  });

  it("does not put Google's name on another source's listing", async () => {
    const data = reputation("match");
    data.sources[0].status = "clear";
    await scanReputation({ verdict: "phishing", risk: "phishing", reputation: data });
    expect(document.querySelector(".listed-line")).toHaveTextContent("Listed by URLhaus.");
    expect(document.querySelector(".listed-line")).not.toHaveTextContent("Google");
  });

  it("shows not listed with the caveat, domain age and a long detail", async () => {
    const detail = "x".repeat(2000);
    await scanReputation({ reputation: reputation("clear", detail) });
    expect(screen.getAllByText("not listed")).toHaveLength(2);
    expect(screen.getByText("13 months")).toBeInTheDocument();
    expect(screen.getByText("Not being listed does not mean a link is safe.")).toBeInTheDocument();
    expect(screen.getAllByText(detail, { exact: false })).toHaveLength(2);
    expect(screen.queryByText("This link is on a blocklist.")).not.toBeInTheDocument();
    expect(advisory()).toHaveLength(0);
    expect(screen.getByText(/lists are not perfect/)).toBeInTheDocument();
  });

  it("does not call a domain-age result a listing", async () => {
    const data = reputation("clear");
    data.sources.push({ name: "rdap", label: "Domain age (RDAP)", status: "note", detail: "New." });
    await scanReputation({ reputation: data });
    expect(screen.getByText("new domain")).toBeInTheDocument();
    expect(screen.queryByText("related listing")).not.toBeInTheDocument();
  });

  it("shows no Google attribution when every source was skipped", async () => {
    await scanReputation({ reputation: reputation("skipped") });
    expect(screen.getAllByText("not checked")).toHaveLength(2);
    expect(advisory()).toHaveLength(0);
  });

  it.each([undefined, null])("renders a scan whose reputation is %s", async (value) => {
    await scanReputation({ reputation: value });
    expect(screen.queryByText("Reputation checks")).not.toBeInTheDocument();
    expect(advisory()).toHaveLength(0);
  });

  it("shows both estimator scores when the disagreement rule fires", async () => {
    stubScanApi(
      scanResult({
        url_disagreement: true,
        page_probability: 0.999,
        url_probability: 0.03,
        probability: 0.03,
      }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://modern.example");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("Page-content model")).toBeInTheDocument();
    expect(screen.getByText("URL-string model")).toBeInTheDocument();
    expect(screen.getByText(/The two models disagreed/)).toBeInTheDocument();
  });

  it("reports the landing page after a redirect, not the URL that was typed", async () => {
    stubScanApi(
      scanResult({
        url: "https://short.example/abc",
        final_url: "https://phish.example/login",
      }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://short.example/abc");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("https://phish.example/login")).toBeInTheDocument();
    expect(screen.getByText(/Redirected from/)).toBeInTheDocument();
  });

  it("lists redirect hops and a decoded punycode host", async () => {
    stubScanApi(
      scanResult({
        url: "https://bit.ly/abc",
        final_url: "https://xn--e1afmkfd.xn--p1ai/login",
        host_unicode: "пример.рф",
        coverage: {
          ...scanResult().coverage,
          redirects: 1,
          redirect_hops: [
            { url: "https://bit.ly/abc", host: "bit.ly", shortener: true },
            {
              url: "https://xn--e1afmkfd.xn--p1ai/login",
              host: "xn--e1afmkfd.xn--p1ai",
              shortener: false,
            },
          ],
        },
      }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.type(screen.getByLabelText("URL to scan"), "https://bit.ly/abc");
    await user.click(screen.getByRole("button", { name: "Scan" }));

    expect(await screen.findByText("Unicode host: пример.рф")).toBeInTheDocument();
    expect(screen.getByText(/bit\.ly\/abc \(shortener\)/)).toBeInTheDocument();
  });

  it("scans automatically when arriving with ?url=", async () => {
    const spy = stubScanApi(scanResult({ url: "https://preset.example" }));
    renderScanner("/?url=https%3A%2F%2Fpreset.example");

    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    await waitFor(() =>
      expect(
        spy.mock.calls.some(([input, init]) => isScanPost(input, init)),
      ).toBe(true),
    );
  });

  it("hydrates a stored scan from ?scan= without running a scan", async () => {
    const spy = stubScanApi(scanResult({ url: "https://stored.example", scan_id: "9" }));
    renderScanner("/?scan=9");

    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    expect(
      spy.mock.calls.some(([input]) => String(input).includes("/api/scans/9")),
    ).toBe(true);
    expect(spy.mock.calls.some(([input, init]) => isScanPost(input, init))).toBe(false);
  });

  it("does not start a second scan while one is in flight", async () => {
    let resolvePost: (value: Response) => void = () => {};
    const spy = stubScanApi(
      () =>
        new Promise<Response>((resolve) => {
          resolvePost = resolve;
        }),
    );
    const user = userEvent.setup();
    renderScanner();

    await user.click(screen.getByRole("button", { name: "wikipedia.org" }));
    // The chips are disabled while busy, so a second click cannot fire.
    expect(screen.getByRole("button", { name: "neverssl.com" })).toBeDisabled();

    resolvePost({
      ok: true,
      status: 200,
      json: () => Promise.resolve(scanResult()),
    } as Response);

    expect(await screen.findByText("legitimate", RESULT_BADGE)).toBeInTheDocument();
    const postCalls = spy.mock.calls.filter(([input, init]) => isScanPost(input, init));
    expect(postCalls).toHaveLength(1);
  });
});
