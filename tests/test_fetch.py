"""Pages that were not really read, or sit behind a clean-looking address, are never cleared."""

from __future__ import annotations

import pytest
from bs4 import BeautifulSoup

from phishing.features.fetch import FetchResult, fetch_page
from phishing.features.phiusiil_url import extract_phiusiil_url_features
from phishing.scanner import scan
from phishing.tuning import load_payload

LOW = {"legitimate", "probably safe"}
RICH = (
    "<html><head><title>Example Studio</title><link rel='icon' href='/f.ico'>"
    "<link rel='stylesheet' href='/s.css'><meta name='viewport' content='w'>"
    "<meta name='description' content='Studio'><meta name='robots' content='index'></head><body>"
    + "<img src='/a.png'><script src='/a.js'></script><a href='/about'>About</a>"
    "<a href='https://partner.org/'>Partner</a>\n" * 60
    + "<a href='https://twitter.com/x'>t</a><p>&copy; 2026 Example Studio</p></body></html>"
)
LOGIN = (
    "<html><head><title>Sign in</title></head><body><form action='p.php'>"
    "<input type='text'><input type='password'><input type='submit'></form></body></html>"
)


@pytest.fixture(autouse=True)
def offline(monkeypatch):
    monkeypatch.setattr("phishing.netguard.resolve_host", lambda host: [])


@pytest.fixture
def model():
    try:
        load_payload()
    except FileNotFoundError:
        pytest.skip("no trained model")


def page(url: str, html: str, final: str | None = None) -> FetchResult:
    final = final or url
    return FetchResult(
        url=url,
        final_url=final,
        ok=True,
        status_code=200,
        html=html,
        soup=BeautifulSoup(html, "lxml"),
        n_redirects=int(final != url),
        history_urls=[url] if final != url else [],
    )


def stub_session(monkeypatch, body: bytes, headers: dict[str, str]):
    class Resp:
        status_code = 200
        encoding = "utf-8"

        def iter_content(self, chunk_size=8192):
            yield body

        def close(self):
            pass

    Resp.headers = headers

    class Session:
        def get(self, *args, **kwargs):
            return Resp()

        def close(self):
            pass

    monkeypatch.setattr("phishing.features.fetch.assert_public_url", lambda url: None)
    monkeypatch.setattr("phishing.features.fetch.guarded_session", Session)


HTML = {"Content-Type": "text/html; charset=utf-8"}


@pytest.mark.parametrize(
    ("body", "headers", "kind", "code"),
    [
        (b"", HTML, "not_html", "not_html"),
        (b"  \n ", {}, "not_html", "not_html"),
        (b"%PDF-1.7 binary", {"Content-Type": "application/pdf"}, "not_html", "not_html"),
        (b'{"ok": true}', {"Content-Type": "application/json"}, "not_html", "not_html"),
        (b"<title>Just a moment...</title>", HTML, "challenge", "blocked"),
        (b"<title>ATTENTION REQUIRED! | Cloudflare</title>", HTML, "challenge", "blocked"),
        (b"<p>check</p>", {**HTML, "cf-mitigated": "challenge"}, "challenge", "blocked"),
    ],
)
def test_a_2xx_that_is_not_the_page_is_not_cleared(
    model, monkeypatch, body, headers, kind, code
):
    stub_session(monkeypatch, body, headers)
    url = "https://jumidai.com/ch"
    fetched = fetch_page(url)
    assert fetched.ok is False
    assert fetched.soup is None
    assert fetched.error_kind == kind

    result = scan(url, fetch=fetched)
    assert result["verdict"] not in LOW
    if result["verdict"] == "unverified":
        assert result["verdict_reason"]["code"] == code
        assert "200" not in result["verdict_reason"]["text"]


@pytest.mark.parametrize("headers", [HTML, {}, {"Content-Type": "application/xhtml+xml"}])
def test_html_with_or_without_a_content_type_still_parses(monkeypatch, headers):
    stub_session(monkeypatch, b"<title>Just a moment with us</title>", headers)
    assert fetch_page("https://example.com/").ok is True


def test_one_malformed_link_does_not_discard_the_page(model):
    url = "https://evil.com/login.php"
    bad = LOGIN.replace("<form", "<a href='http://[x'>x</a><script src='http://[y'></script><form")
    result = scan(url, fetch=page(url, bad))
    assert result["reachability"]["page_fetched"] is True
    assert result["verdict"] == "phishing"
    assert result["features"]["HasPasswordField"] == 1


def test_a_page_that_cannot_be_parsed_was_not_measured(model, monkeypatch):
    def boom(*_a):
        raise ValueError("bad markup")

    monkeypatch.setattr(
        "phishing.features.extractor.extract_phiusiil_content_features", boom
    )
    url = "https://example.com/"
    result = scan(url, fetch=page(url, RICH))
    assert result["reachability"]["status"] == "fetch_failed"
    assert result["reachability"]["page_fetched"] is False
    assert result["reachability"]["tls_inspected"] is False
    assert result["reachability"]["error_kind"] == "other"
    assert result["verdict"] not in LOW


@pytest.mark.parametrize(
    ("final", "html"),
    [("https://evil.com/login.php", LOGIN), ("https://a8d9f7.web.app/login", RICH)],
)
def test_an_open_redirect_is_judged_by_where_it_landed(model, final, html):
    url = "https://www.google.com/url"
    result = scan(url, fetch=page(url, html, final))
    assert result["verdict"] not in LOW
    # The signals describe the URL that was scored.
    extra = load_payload()["artifact"].extra
    # The mirror rule scores a free-hosting page with the link model.
    tld_prob = extra["url_tld_legit_prob" if result["url_disagreement"] else "tld_legit_prob"]
    for name, value in extract_phiusiil_url_features(final, tld_prob=tld_prob).items():
        assert result["features"][name] == pytest.approx(value), name


def test_a_shortener_to_an_ordinary_site_is_legitimate(model):
    url = "https://bit.ly/3abc"
    result = scan(url, fetch=page(url, RICH, "https://www.examplestudio.com/"))
    assert result["verdict"] == "legitimate"


@pytest.mark.parametrize(
    ("url", "final", "verdict"),
    [
        ("https://a8d9f7.web.app/x", "https://www.examplestudio.com/", "unverified"),
        ("https://www.oldstudio.com/go.php", "https://www.examplestudio.com/", "unverified"),
        ("https://www.oldstudio.com/", "https://www.examplestudio.com/", "legitimate"),
        ("http://www.examplestudio.com/", "https://www.examplestudio.com/", "legitimate"),
    ],
)
def test_cross_site_redirect(model, url, final, verdict):
    result = scan(url, fetch=page(url, RICH, final))
    assert result["verdict"] == verdict
    if verdict == "unverified":
        assert result["verdict_reason"]["code"] == "redirected"


def test_drift_rescue_does_not_clear_a_password_page(model):
    url = "https://www.examplestudio.com/"
    result = scan(url, fetch=page(url, LOGIN))
    assert result["url_disagreement"] is True
    assert result["verdict"] == "unverified"
    assert result["verdict_reason"]["code"] == "models_disagree"
    assert "password" in result["verdict_reason"]["text"]
    assert not any("drift" in note for note in result["notes"])

    plain = scan(url, fetch=page(url, LOGIN.replace("type='password'", "type='text'")))
    assert plain["url_disagreement"] is True
    assert plain["verdict"] in LOW
