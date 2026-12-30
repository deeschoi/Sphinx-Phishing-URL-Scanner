"""Collect recent links for scripts/09_train_url_model.py. Site addresses and dates only.

datasets/recent_phishing.csv: links.list in github.com/Phishing-Database/phishing (MIT).
  first_seen is the commit date, so it is a report date, not the start of the attack.
data/recent_ordinary.csv: random slices of the Common Crawl index, at most half from Tranco
  domains. "Ordinary" only means crawled and not listed. Common Crawl's terms do not clearly
  allow republishing, so this file stays out of git.
Links are handled as strings only. Nothing here opens or resolves a listed link.

Usage: python scripts/08_collect_urls.py DOWNLOAD_DIR   (about 11 minutes; downloads are cached)
"""

import collections
import concurrent.futures as cf
import csv
import datetime as dt
import io
import ipaddress
import json
import pathlib
import random
import re
import subprocess
import sys
import tarfile
import time
import zipfile
import zlib
from urllib.parse import urlsplit

import requests
import tldextract

UA = {"User-Agent": "Mozilla/5.0 (compatible; url-dataset-research/1.0)"}
REPO = "https://github.com/Phishing-Database/phishing"
CC = "https://data.commoncrawl.org/cc-index/collections/{}/indexes/{}"
START = "2025-01-01"
ROOT = pathlib.Path(__file__).resolve().parents[1]
PHISHING, ORDINARY = (
    ROOT / "datasets" / "recent_phishing.csv",
    ROOT / "data" / "recent_ordinary.csv",
)
PHISH_PER_HOST, LEGIT_PER_HOST, LEGIT_PER_DOMAIN, LEGIT_PER_SLICE = 3, 1, 3, 20
icann_domain = tldextract.TLDExtract(suffix_list_urls=())
split_domain = tldextract.TLDExtract(suffix_list_urls=(), include_psl_private_domains=True)


def clean(url):
    """Return (url, host) in one spelling, or None if it is not a real public web link."""
    url = url.strip()
    try:
        p = urlsplit(url)
        host, port = (p.hostname or "").rstrip("."), p.port
    except ValueError:
        return None
    if (
        p.scheme not in ("http", "https")
        or not host
        or re.search(r"[\s\x00-\x1f\"<>\\]", url)
        or len(url) > 2000
    ):
        return None
    try:
        if not ipaddress.ip_address(host).is_global or ":" in host:
            return None
    except ValueError:
        if not re.fullmatch(r"[^\W_](?:[\w-]*\.)+[\w-]{2,}", host) or not split_domain(host).suffix:
            return None
    netloc = host if port in (None, 80 if p.scheme == "http" else 443) else f"{host}:{port}"
    rest = url.split("://", 1)[1][len(p.netloc) :]
    if not rest.startswith("/"):
        rest = (
            "/" + rest
        )  # Common Crawl always writes the root slash and the phishing list often does not
    return f"{p.scheme}://{netloc}{rest}", host


def fetch(url, path=None, span=None):
    if path and path.exists():
        return path.read_bytes()
    headers = dict(UA, **({"Range": f"bytes={span[0]}-{span[1]}"} if span else {}))
    for attempt in range(5):
        try:
            r = requests.get(url, headers=headers, timeout=60)
        except requests.RequestException:
            r = None
        if r is not None and r.status_code == (206 if span else 200):
            if path:
                path.write_bytes(r.content)
            time.sleep(0.1)
            return r.content
        time.sleep(5 * 2**attempt)
    raise RuntimeError(f"cannot download {url}")


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, check=True
    ).stdout.decode("utf8", "replace")


def phishing(dl):
    repo = dl / "phishing-repo"
    if not repo.exists():
        subprocess.run(["git", "clone", "-q", "--no-checkout", REPO, str(repo)], check=True)
    # Current links only: maintainers delete false positives. It was add-link until 2025-07-12.
    current = {
        u.strip() for u in git(repo, "show", "HEAD:additions/permanent/links.list").splitlines()
    }
    wrong = {
        u.strip()
        for f in ("domains", "links")
        for u in git(repo, "show", f"HEAD:falsepositives/permanent/{f}.list").splitlines()
    }
    first, day = {}, None
    log = git(
        repo,
        "log",
        "--reverse",
        "--date=short",
        "--format=@@day %cd",
        "-p",
        "--unified=0",
        "--no-renames",
        "--no-color",
        "--no-ext-diff",
        "--",
        "add-link",
        "additions/permanent/links.list",
        "additions/temporary/links.list",
    )
    for line in log.split("\n"):
        if line.startswith("@@day "):
            day = line[6:]
        elif line.startswith("+") and not line.startswith("+++ "):
            link = line[1:].strip()
            first[link] = min(day, first.get(link, day))
    rows, hosts = {}, set()
    for link in sorted(current):
        c = clean(link)
        if c:
            hosts.add(c[1])
            if c[1] not in wrong and link not in wrong and first.get(link, "") >= START:
                rows[c[0]] = min(first[link], rows.get(c[0], ("9",))[0]), c[1]
    return rows, hosts


def listed_hosts(dl):
    """Every host in the wider Phishing.Database feed; used only to throw out Common Crawl rows."""
    hosts = set()
    for kind in ("domains", "links"):
        name = f"ALL-phishing-{kind}.tar.gz"
        with tarfile.open(
            fileobj=io.BytesIO(fetch(f"https://phish.co.za/latest/{name}", dl / name))
        ) as tar:
            for member in tar:
                if member.isfile():
                    for line in (
                        tar.extractfile(member).read().decode("utf8", "replace").split("\n")
                    ):
                        line = line.strip().lower()
                        hosts.add(re.split(r"[/:?#]", line.split("://", 1)[-1])[0])
    return hosts - {""}


def crawl_slices(crawl, n, dl, rng):
    """n random index slices of one crawl, as (slice id, first lines of that gzip block)."""
    size = int(
        requests.head(CC.format(crawl, "cluster.idx"), headers=UA, timeout=60).headers[
            "Content-Length"
        ]
    )
    picks = []
    for i in range(-(-n // 6)):
        at = rng.randrange(size - 65536)
        text = fetch(
            CC.format(crawl, "cluster.idx"), dl / f"{crawl}-idx-{i}", (at, at + 65535)
        ).decode("utf8", "replace")
        picks += rng.sample(text.split("\n")[1:-1], 6)

    def one(line):
        _, shard, offset, length, block = line.split("\t")
        end = int(offset) + min(int(length), 65536) - 1
        data = fetch(CC.format(crawl, shard), dl / f"{crawl}-block-{block}", (int(offset), end))
        return f"{crawl}-{block}", zlib.decompressobj(31).decompress(data).decode(
            "utf8", "replace"
        ).split("\n")[:-1]

    with cf.ThreadPoolExecutor(4) as pool:
        return list(pool.map(one, picks))


def legitimate(dl, want, bad, rng):
    """want = {crawl id: rows}. Up to half of each crawl's rows come from popular domains."""
    with zipfile.ZipFile(
        io.BytesIO(fetch("https://tranco-list.eu/top-1m.csv.zip", dl / "tranco.zip"))
    ) as z:
        popular = {
            line.split(",")[1].strip() for line in z.read(z.namelist()[0]).decode().splitlines()
        }
    rows, used, hosts_done, dropped = {}, collections.Counter(), set(), 0
    for crawl, quota in want.items():
        pools = {True: [], False: []}
        for _, lines in crawl_slices(crawl, max(30, quota // 4), dl, rng):
            by_host = collections.defaultdict(list)
            for line in lines:
                try:
                    _, stamp, meta = line.split(" ", 2)
                    meta = json.loads(meta)
                except ValueError:
                    continue
                if meta.get("status") != "200" or "html" not in meta.get("mime-detected", ""):
                    continue
                c = clean(meta["url"])
                if c:
                    by_host[c[1]].append((c[0], f"{stamp[:4]}-{stamp[4:6]}-{stamp[6:8]}"))
            for host in rng.sample(sorted(by_host), min(LEGIT_PER_SLICE, len(by_host))):
                e = split_domain(host)
                domain = f"{e.domain}.{e.suffix}"
                parents = {host, host.removeprefix("www."), "www." + host, domain, "www." + domain}
                if parents & bad:
                    dropped += 1
                    continue
                pages = by_host[host]
                homes = [p for p in pages if urlsplit(p[0]).path == "/" and "?" not in p[0]]
                chosen = rng.sample(pages, min(LEGIT_PER_HOST, len(pages)))
                if homes and rng.random() < 0.5:
                    chosen[0] = homes[0]
                plain = icann_domain(host)
                pools[f"{plain.domain}.{plain.suffix}" in popular].append(
                    (host, domain, dict(chosen))
                )
        count = 0
        for flag in (True, False):  # what the popular pool cannot fill passes to the ordinary pool
            count += quota // 2 if flag else quota - quota // 2
            rng.shuffle(pools[flag])
            for host, domain, chosen in pools[flag]:
                if count <= 0:
                    break
                if host in hosts_done:
                    continue
                for url, day in chosen.items():
                    if count > 0 and used[domain] < LEGIT_PER_DOMAIN and url not in rows:
                        rows[url] = (
                            day,
                            host,
                            f"common-crawl:{crawl}:{'tranco' if flag else 'other'}",
                        )
                        used[domain] += 1
                        count -= 1
                        hosts_done.add(host)
        if count > 0:
            print(f"{crawl}: short by {count} rows")
    print("Common Crawl hosts dropped because they are listed as phishing:", dropped)
    return rows


def write(path, rows):
    """Site addresses only: the model reads nothing else, and paths can hold personal data."""
    first = {}
    for url, _, day, _ in rows:
        p = urlsplit(url)
        origin = f"{p.scheme}://{p.netloc}"
        first[origin] = min(day, first.get(origin, day))
    with path.open("w", newline="", encoding="utf8") as fh:
        writer = csv.writer(fh, lineterminator="\n")
        writer.writerow(("url", "first_seen"))
        writer.writerows(sorted(first.items(), key=lambda kv: (kv[1], kv[0])))
    print(path, len(first))


def main():
    dl = pathlib.Path(sys.argv[1])
    dl.mkdir(parents=True, exist_ok=True)
    rng = random.Random(42)
    found, phish_hosts = phishing(dl)
    per_host, rows = collections.Counter(), []
    for url, (day, host) in sorted(found.items(), key=lambda kv: rng.random()):
        if per_host[host] < PHISH_PER_HOST:
            per_host[host] += 1
            rows.append((url, 1, day, "phishing-database"))
    crawls = {
        c["id"]: c["from"][:10]
        for c in json.loads(
            fetch("https://index.commoncrawl.org/collinfo.json", dl / "collinfo.json")
        )
        if c["from"][:10] >= START
    }

    # Match ordinary dates to phishing dates, so a split by date keeps both classes.
    def near(day):
        return min(
            crawls, key=lambda c: abs(dt.date.fromisoformat(crawls[c]) - dt.date.fromisoformat(day))
        )

    want = collections.Counter(near(r[2]) for r in rows)
    legit = legitimate(
        dl, {c: max(60, want[c]) for c in sorted(crawls)}, phish_hosts | listed_hosts(dl), rng
    )
    rows += [(url, 0, day, source) for url, (day, _, source) in legit.items()]
    write(PHISHING, [r for r in rows if r[1] == 1])
    write(ORDINARY, [r for r in rows if r[1] == 0])


if __name__ == "__main__":
    main()
