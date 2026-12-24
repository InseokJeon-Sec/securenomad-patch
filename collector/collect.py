#!/usr/bin/env python3
"""Patch First 수집기. 표준 라이브러리만 사용한다.

공개 소스를 받아 public/data/ 에 정적 JSON을 만든다.
- 소스 하나가 실패하면 .cache/ 의 직전 데이터를 쓰고 상태를 'stale'로 남긴다.
- 필수 소스(KEV, CVE 목록)가 캐시까지 없으면 종료 코드 1로 끝내 배포를 막는다.
"""
import csv, gzip, io, json, os, re, shutil, subprocess, sys, tempfile, time, zipfile
import urllib.error, urllib.parse, urllib.request
from collections import Counter, defaultdict
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import content
import translate

ROOT = Path(__file__).resolve().parent.parent
CACHE = ROOT / ".cache"
OUT = ROOT / "public" / "data"
WINDOW_DAYS = 90
KST = timezone(timedelta(hours=9))
UA = "PatchFirst/1.0 (+https://patch.securenomad.kr)"
NEWS = "https://news.securenomad.kr"
NEWS_REPO = "https://github.com/InseokJeon-Sec/securenomad-news.git"   # 2026-12 위키에서 분리
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,}")
CWE_KO = json.loads((Path(__file__).parent / "cwe_ko.json").read_text("utf-8"))


def now():
    return datetime.now(timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def fetch(url, timeout=120, headers=None, tries=3):
    last = None
    for n in range(tries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": UA, **(headers or {})})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = e
        except Exception as e:  # 네트워크 오류는 종류를 가리지 않고 재시도
            last = e
        if n < tries - 1:
            time.sleep(6 * (n + 1))
    raise last


# ---------- 소스 ----------

def get_kev(_prev):
    """CISA 원본과 CISA 공식 GitHub 미러 중 더 최신 판을 쓴다."""
    best, errors = None, []
    for url in (
        "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
        "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    ):
        try:
            d = json.loads(fetch(url, tries=2, timeout=60))
            if len(d["vulnerabilities"]) < 1000:
                raise ValueError("KEV 항목 수가 비정상적으로 적음")
            if best is None or d["dateReleased"] > best["dateReleased"]:
                best = d
        except Exception as e:
            errors.append(f"{url}: {e}")
    if not best:
        raise RuntimeError("; ".join(errors))
    return {
        "asOf": best["dateReleased"],
        "items": {v["cveID"]: {
            "vendor": v["vendorProject"].strip(), "product": v["product"].strip(),
            "name": v["vulnerabilityName"], "added": v["dateAdded"], "due": v["dueDate"],
            "desc": v["shortDescription"], "action": v["requiredAction"],
            "ransom": v.get("knownRansomwareCampaignUse") == "Known",
            "triage": v.get("forensicTriage") == "Yes", "cwes": v.get("cwes") or [],
        } for v in best["vulnerabilities"]},
    }


def get_news(_prev):
    """News 공개 저장소의 news/ 글에서 CVE 번호를 뽑아 글 주소와 잇는다."""
    tmp = Path(tempfile.mkdtemp())
    try:
        git = ["git", "-c", "advice.detachedHead=false"]
        subprocess.run([*git, "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse",
                        NEWS_REPO, str(tmp / "w")], check=True, timeout=180)
        subprocess.run(["git", "-C", str(tmp / "w"), "sparse-checkout", "set", "news"],
                       check=True, timeout=180)
        items, posts = defaultdict(list), []
        for f in sorted((tmp / "w" / "news").glob("*.md*"), reverse=True):
            post = parse_post(f.name, f.read_text("utf-8"))
            if not post:
                continue
            idx = len(posts)
            posts.append({k: post[k] for k in ("title", "date", "url")})
            for c in post["cves"]:
                items[c].append(idx)
        if not posts:
            raise RuntimeError("News 글을 찾지 못함")
        return {"asOf": posts[0]["date"], "posts": posts, "items": dict(items)}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def parse_post(name, raw):
    m = re.match(r"^(\d{4})-(\d{2})-(\d{2})-(.+)\.mdx?$", name)
    if not m:
        return None
    y, mo, d, slug = m.groups()
    fm = re.match(r"^---\r?\n(.*?)\r?\n---", raw, re.S)
    t = re.search(r"^title:\s*(.+?)\s*$", fm.group(1), re.M) if fm else None
    return {"title": t.group(1).strip("'\"") if t else slug, "date": f"{y}-{mo}-{d}",
            "url": f"{NEWS}/{y}/{mo}/{d}/{slug}", "cves": sorted(set(CVE_RE.findall(raw)))}


def get_cve(prev, wanted, since):
    """CVE Program 일일 전체 압축본에서 최근 공개분과 wanted만 남기고, 당일 변경분을 덧입힌다."""
    tmp = Path(tempfile.mkdtemp())
    try:
        day = None
        for back in range(3):
            d = (now() - timedelta(days=back)).strftime("%Y-%m-%d")
            url = (f"https://github.com/CVEProject/cvelistV5/releases/download/"
                   f"cve_{d}_0000Z/{d}_all_CVEs_at_midnight.zip.zip")
            try:
                req = urllib.request.Request(url, headers={"User-Agent": UA})
                with urllib.request.urlopen(req, timeout=300) as r, open(tmp / "all.zip", "wb") as w:
                    shutil.copyfileobj(r, w, 1 << 20)
                day = d
                break
            except urllib.error.HTTPError as e:
                if e.code != 404:
                    raise
        if not day:
            raise RuntimeError("최근 3일 안의 CVE 전체 압축본을 찾지 못함")
        with zipfile.ZipFile(tmp / "all.zip") as z:
            z.extract("cves.zip", tmp)
        (tmp / "all.zip").unlink()
        items, as_of = {}, f"{day}T00:00:00Z"
        with zipfile.ZipFile(tmp / "cves.zip") as z:
            for cid, raw in cve_files(z):
                r = pick(cid, raw, wanted, since)
                if r:
                    items[cid] = r
        # 당일 변경분: 자정 이후 누적이므로 가장 최근 것 하나면 된다
        for h in delta_hours(day, now()):
            u = (f"https://github.com/CVEProject/cvelistV5/releases/download/"
                 f"cve_{day}_{h:%H}00Z/{day}_delta_CVEs_at_{h:%H}00Z.zip")
            try:
                with zipfile.ZipFile(io.BytesIO(fetch(u, tries=1))) as z:
                    for cid, raw in cve_files(z):
                        r = pick(cid, raw, wanted, since)
                        if r:
                            items[cid] = r
                        elif b'"REJECTED"' in raw[:1500]:
                            items.pop(cid, None)
                as_of = f"{day}T{h:%H}:00:00Z"
                break
            except Exception as e:
                print("  당일 변경분 건너뜀:", h.hour, e)
        if len(items) < 5000:
            raise RuntimeError(f"CVE 수가 비정상적으로 적음: {len(items)}")
        return {"asOf": as_of, "items": items}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def delta_hours(day, t):
    """당일 변경분을 찾아볼 시각(최근 것부터). 오늘 전체 압축본이 아직 안 나와 전날 것으로
    물러났으면 그날 23시 변경분부터 본다. 그래야 전날 하루치 변경이 빠지지 않는다."""
    h = min(t.replace(minute=0, second=0, microsecond=0),
            datetime.fromisoformat(f"{day}T23:00:00+00:00"))
    out = []
    while len(out) < 5 and h.strftime("%Y-%m-%d") == day and h.hour != 0:
        out.append(h)
        h -= timedelta(hours=1)
    return out


def cve_files(z):
    for i in z.infolist():
        m = re.search(r"(CVE-\d{4}-\d+)\.json$", i.filename)
        if m:
            yield m.group(1), z.read(i)


PUB_RE = re.compile(rb'"datePublished"\s*:\s*"(\d{4}-\d\d-\d\d)')


def pick(cid, raw, wanted, since):
    if cid not in wanted and not any(d.decode() >= since for d in PUB_RE.findall(raw)):
        return None
    r = json.loads(raw)
    meta = r["cveMetadata"]
    pub = (meta.get("datePublished") or "")[:10]
    if meta["state"] != "PUBLISHED" or (cid not in wanted and pub < since):
        return None
    return normalize(r)


def cvss_of(metrics, src):
    out = []
    for m in metrics or []:
        for key, ver in (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0")):
            c = m.get(key)
            if c and isinstance(c.get("baseScore"), (int, float)):
                out.append({"src": src, "ver": ver, "score": c["baseScore"],
                            "vector": c.get("vectorString", "")})
    return out


SAFE_TAGS = {"vendor-advisory", "patch", "mitigation", "release-notes", "x_refsource_confirm",
             "government-resource", "product"}
VENDOR_URL = re.compile(r"/security/advisories/GHSA-|/security-advisor|msrc\.microsoft\.com|"
                        r"psirt|/releases/tag/|access\.redhat\.com/(errata|security)", re.I)
BLOCK_URL = re.compile(r"exploit-db\.com|packetstorm|/poc|exploit|gist\.github|known-exploited", re.I)


def safe_refs(refs):
    """권고·패치 링크만 남긴다. PoC·익스플로잇 링크는 싣지 않는다."""
    out, seen = [], set()
    for r in refs:
        u, tags = r.get("url", ""), {t.lower() for t in r.get("tags") or []}
        vendor = bool(VENDOR_URL.search(u)) or "vendor-advisory" in tags
        if not u.startswith(("https://", "http://")) or u in seen or BLOCK_URL.search(u):
            continue
        if not (vendor or tags & SAFE_TAGS) or ("exploit" in tags and not vendor):
            continue
        seen.add(u)
        out.append((0 if vendor else 1, u, "권고" if vendor else "패치" if "patch" in tags else "참고"))
    out.sort(key=lambda x: x[0])
    return [[k, u] for _, u, k in out[:8]]


def kst_day(ts):
    """UTC 시각 문자열을 한국 날짜로 바꾼다."""
    try:
        t = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return str((t if t.tzinfo else t.replace(tzinfo=timezone.utc)).astimezone(KST).date())
    except (AttributeError, ValueError):
        return ""


def clean(s):
    return re.sub(r"\s+", " ", s or "").strip()


def known(s):
    s = clean(s)
    return "" if s.lower() in ("n/a", "unknown", "unspecified", "-", "") else s


def versions_of(a):
    out = []
    for v in a.get("versions") or []:
        ver, end, ende = clean(str(v.get("version", ""))), v.get("lessThan"), v.get("lessThanOrEqual")
        st = v.get("status")
        if st != "affected":
            continue
        base = "" if ver.lower() in ("0", "n/a", "unspecified", "*", "") else ver
        if end and end != "*":
            s = f"{base} 이상 {end} 미만" if base else f"{end} 미만"
        elif ende and ende != "*":
            s = f"{base} 이상 {ende} 이하" if base else f"{ende} 이하"
        elif end == "*" or ende == "*":
            s = f"{base} 이상" if base else "모든 버전"
        else:
            s = base or ("모든 버전" if ver in ("0", "*") else "")
        if s and s not in out:
            out.append(s[:90])
    return out


def normalize(r):
    cna, adps = r["containers"]["cna"], r["containers"].get("adp") or []
    meta = r["cveMetadata"]
    cisa = next((a for a in adps if a.get("title") == "CISA ADP Vulnrichment"), {})
    desc = next((clean(d["value"]) for d in cna.get("descriptions") or []
                 if d.get("lang", "").lower().startswith("en")), "")
    aff = []
    for a in (cna.get("affected") or [])[:40]:
        v, p = known(a.get("vendor")), known(a.get("product"))
        if p or v:
            vs = versions_of(a)
            row = [v, p, vs[:6], max(0, len(vs) - 6)]
            if row not in aff:
                aff.append(row)
    cwes = []
    for c in (cna, cisa):
        for p in c.get("problemTypes") or []:
            for d in p.get("descriptions") or []:
                m = re.search(r"CWE-\d+", d.get("cweId") or d.get("description") or "")
                if m and m.group(0) not in cwes:
                    cwes.append(m.group(0))
    ssvc = None
    for m in cisa.get("metrics") or []:
        o = m.get("other") or {}
        if o.get("type") == "ssvc":
            opt = {}
            for x in o["content"].get("options") or []:
                opt.update(x)
            ssvc = [opt.get("Exploitation", "").lower(), opt.get("Automatable", "").lower(),
                    opt.get("Technical Impact", "").lower()]
    return {
        "pub": meta.get("datePublished", "")[:10],
        "pubk": kst_day(meta.get("datePublished")), "upd": meta.get("dateUpdated", "")[:10],
        "cna": meta.get("assignerShortName", ""), "title": clean(cna.get("title"))[:200],
        "desc": desc[:2500], "aff": aff[:8], "affMore": max(0, len(aff) - 8), "cwes": cwes[:5],
        "cvss": cvss_of(cna.get("metrics"), "CNA") + cvss_of(cisa.get("metrics"), "CISA"),
        "ssvc": ssvc,
        "refs": safe_refs((cna.get("references") or []) + (cisa.get("references") or [])),
    }


def get_epss(_prev, ids):
    """FIRST EPSS 일일 점수. 원본이 안 되면 같은 기관의 공식 GitHub 보관본을 쓴다."""
    urls = ["https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"]
    for back in range(4):
        d = (now() - timedelta(days=back)).date()
        urls.append(f"https://raw.githubusercontent.com/empiricalsec/epss_scores/main/"
                    f"{d.year}/epss_scores-{d}.csv.gz")
    err = None
    for u in urls:
        try:
            text = gzip.decompress(fetch(u, tries=2 if u is urls[0] else 1, timeout=60)).decode()
            head, body = text.split("\n", 1)
            as_of = re.search(r"score_date:([\dT:+\-Z]+)", head).group(1)
            items = {row["cve"]: [round(float(row["epss"]), 4), round(float(row["percentile"]), 4)]
                     for row in csv.DictReader(io.StringIO(body)) if row["cve"] in ids}
            if len(items) < 1000:
                raise RuntimeError("EPSS 항목 수가 비정상적으로 적음")
            return {"asOf": as_of, "items": items, "week": epss_week_ago(as_of[:10], ids)}
        except Exception as e:
            err = e
    raise err


def epss_week_ago(day, ids):
    """7일 전 점수. 급상승 표시에만 쓰므로 실패하면 빈 값을 돌려준다."""
    d = date.fromisoformat(day) - timedelta(days=7)
    try:
        text = gzip.decompress(fetch(f"https://raw.githubusercontent.com/empiricalsec/epss_scores/main/"
                                     f"{d.year}/epss_scores-{d}.csv.gz", tries=2, timeout=60)).decode()
        return {r["cve"]: round(float(r["epss"]), 4)
                for r in csv.DictReader(io.StringIO(text.split("\n", 1)[1])) if r["cve"] in ids}
    except Exception as e:
        print("  7일 전 EPSS 건너뜀:", e)
        return {}


def get_nvd(prev, ids, since):
    """NVD API 2.0. 첫 실행은 최근 공개분 전체, 이후에는 바뀐 것만 받는다."""
    t, key = now(), os.environ.get("NVD_API_KEY", "").strip()
    fmt = "%Y-%m-%dT%H:%M:%S.000Z"
    items = dict((prev or {}).get("items", {}))
    last = (prev or {}).get("asOf")
    if last and t - datetime.fromisoformat(last.replace("Z", "+00:00")) < timedelta(days=30):
        start = datetime.fromisoformat(last.replace("Z", "+00:00")) - timedelta(hours=2)
        queries = [{"lastModStartDate": start.strftime(fmt), "lastModEndDate": t.strftime(fmt)}]
    else:
        items = {}
        queries = [{"pubStartDate": f"{since}T00:00:00.000Z", "pubEndDate": t.strftime(fmt)},
                   {"hasKev": ""}]
    for q in queries:
        start = 0
        while True:
            qs = urllib.parse.urlencode({**q, "resultsPerPage": 2000, "startIndex": start}).replace("hasKev=", "hasKev")
            d = json.loads(fetch("https://services.nvd.nist.gov/rest/json/cves/2.0?" + qs,
                                 headers={"apiKey": key} if key else None, timeout=180))
            for x in d["vulnerabilities"]:
                cid, rec = parse_nvd(x["cve"])
                items[cid] = rec
            start += d["resultsPerPage"]
            time.sleep(1 if key else 6.5)
            if not d["resultsPerPage"] or start >= d["totalResults"]:
                break
    return {"asOf": iso(t), "items": {k: v for k, v in items.items() if k in ids}}


def parse_nvd(c):
    out = []
    for key, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV40", "4.0")):
        for m in c.get("metrics", {}).get(key, []):
            if m.get("source") == "nvd@nist.gov":
                out.append({"src": "NVD", "ver": ver, "score": m["cvssData"]["baseScore"],
                            "vector": m["cvssData"].get("vectorString", "")})
    return c["id"], {"status": c.get("vulnStatus", ""), "cvss": out}


# ---------- 판단 ----------

def severity(s):
    if s is None:
        return ""
    return "C" if s >= 9 else "H" if s >= 7 else "M" if s >= 4 else "L" if s > 0 else "N"


def main_cvss(scores):
    """대표 점수: CVE를 낸 기관(CNA) → NVD → CISA 순, 같은 출처면 v3.1 → v3.0 → v4.0."""
    for src in ("CNA", "NVD", "CISA"):
        for ver in ("3.1", "3.0", "4.0"):
            for c in scores:
                if c["src"] == src and c["ver"] == ver:
                    return c
    return None


def priority(kev, ssvc, epss, score):
    """1 즉시 · 2 우선 · 3 계획 · 4 관찰 · 0 정보 부족. (등급, 근거 목록)을 돌려준다."""
    exp, auto, impact = ssvc or ("", "", "")
    why = []
    if kev:
        why.append("CISA KEV에 실제 악용으로 등재")
    if exp == "active":
        why.append("CISA SSVC 판단: 악용 중")
    if why:
        return 1, why
    poc = exp == "poc"
    if epss is not None and epss >= 0.5:
        why.append(f"EPSS {epss*100:.0f}%: 30일 안에 악용될 확률 50% 이상")
    if poc and auto == "yes" and impact == "total":
        why.append("공개 PoC 있음, 공격 자동화 가능, 시스템 전체 영향(SSVC)")
    if poc and score is not None and score >= 9:
        why.append(f"공개 PoC 있음, CVSS {score:.1f}")
    if why:
        return 2, why
    if score is not None and score >= 7:
        why.append(f"CVSS {score:.1f}: 높음 이상")
    if epss is not None and epss >= 0.1:
        why.append(f"EPSS {epss*100:.0f}%: 10% 이상")
    if poc:
        why.append("공개 PoC 있음(SSVC)")
    if why:
        return 3, why
    if score is None and not ssvc:
        return 0, ["CVSS와 SSVC 평가가 아직 없음"]
    return 4, ["악용 징후와 높은 심각도가 확인되지 않음"]


# ---------- 확인일 ----------

def load_seen():
    """등급에 처음 오른 날짜 기록. 캐시가 없으면 공개된 사이트에서 되살린다."""
    try:
        return json.loads((CACHE / "seen.json").read_text("utf-8"))
    except Exception:
        try:
            return json.loads(fetch("https://patch.securenomad.kr/data/seen.json", tries=1, timeout=30))
        except Exception as e:
            print("[seen] 이전 기록이 없어 공개일로 시작:", type(e).__name__)
            return {}


def confirmed(cid, pri, kev_added, pubk, seen, has_history, today):
    """한국 날짜로 이 CVE가 즉시·우선 대상이 된 날.

    - KEV: CISA는 미국 낮, 즉 한국의 다음 날 새벽에 올리므로 등재일 + 1일(오늘을 넘지 않음)
    - 그 밖: 처음 그 등급에 오른 날. 기록을 시작하기 전 항목은 공개일
    """
    if pri not in (1, 2):
        return ""
    mine = seen.setdefault(cid, {})
    if str(pri) not in mine:
        mine[str(pri)] = today if has_history else pubk
    if kev_added:
        return min(str(date.fromisoformat(kev_added) + timedelta(days=1)), today)
    return min(mine[str(pri)] or pubk, today)


# ---------- 실행 ----------

def run(name, label, fn, status, optional=True):
    path = CACHE / f"{name}.json.gz"
    prev = None
    if path.exists():
        try:
            prev = json.loads(gzip.decompress(path.read_bytes()))
        except Exception as e:
            print(f"[{name}] 캐시 읽기 실패: {e}")
    t0 = time.time()
    try:
        data = fn(prev)
        data["fetchedAt"] = iso(now())
        CACHE.mkdir(exist_ok=True)
        path.write_bytes(gzip.compress(json.dumps(data, ensure_ascii=False).encode(), 5))
        state = "ok"
    except Exception as e:
        print(f"::warning::[{name}] 수집 실패: {type(e).__name__}: {e}")
        data, state = prev, "stale" if prev else "missing"
    print(f"[{name}] {state} {len((data or {}).get('items', {}))}건 {time.time()-t0:.0f}초")
    status.append({"id": name, "name": label, "state": state,
                   "asOf": (data or {}).get("asOf"), "fetchedAt": (data or {}).get("fetchedAt")})
    if not data and not optional:
        sys.exit(f"필수 소스 {name}을(를) 받지 못했고 직전 데이터도 없어 중단합니다.")
    return data or {"items": {}}


def dump(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, ensure_ascii=False, separators=(",", ":")), "utf-8")


def main():
    today = now().date()
    since = str(today - timedelta(days=WINDOW_DAYS - 1))
    st = []
    kev = run("kev", "CISA KEV", get_kev, st, optional=False)
    news = run("news", "SecureNomad News", get_news, st)
    wanted = set(kev["items"]) | set(news["items"])
    cve = run("cve", "CVE Program · CISA Vulnrichment", lambda p: get_cve(p, wanted, since), st, optional=False)
    ids = set(cve["items"]) | set(kev["items"])
    epss = run("epss", "FIRST EPSS", lambda p: get_epss(p, ids), st)
    nvd = run("nvd", "NVD", lambda p: get_nvd(p, ids, since), st)
    build(today, since, st, kev, news, cve, epss, nvd)


def target(vendor, product):
    """화면의 target()과 같은 규칙: 벤더와 제품의 첫 단어가 같으면 제품만 쓴다."""
    if not vendor or not product:
        return product or vendor
    same = product.lower().split()[0] == vendor.lower().split()[0]
    return product if same else f"{vendor} {product}"


def build(today, since, st, kev, news, cve, epss, nvd):
    if OUT.exists():
        shutil.rmtree(OUT)
    rows, details = [], defaultdict(dict)
    seen, kst_today = load_seen(), str(now().astimezone(KST).date())
    has_history = bool(seen)
    posts = news.get("posts", [])
    for cid in sorted(set(cve["items"]) | set(kev["items"])):
        c, k = cve["items"].get(cid), kev["items"].get(cid)
        c = c or {"pub": "", "upd": "", "cna": "", "title": "", "desc": k["desc"], "aff": [],
                  "affMore": 0, "cwes": [], "cvss": [], "ssvc": None, "refs": []}
        if not k and cid not in news["items"] and c["pub"] < since:
            continue  # 직전 데이터를 쓸 때 기간을 벗어난 항목
        n = nvd["items"].get(cid) or {"status": "", "cvss": []}
        scores = c["cvss"] + n["cvss"]
        m = main_cvss(scores)
        score = m["score"] if m else None
        e = epss["items"].get(cid)
        pr, why = priority(k, c["ssvc"], e[0] if e else None, score)
        cwes = (k or {}).get("cwes") or c["cwes"]
        typ = next((CWE_KO[w] for w in cwes if w in CWE_KO), "")
        vendor = k["vendor"] if k else next((a[0] for a in c["aff"] if a[0]), "")
        product = k["product"] if k else next((a[1] for a in c["aff"] if a[1]), "")
        title = c["title"] or (k["name"] if k else "") or c["desc"][:140]
        flags = ((1 if k else 0) | (2 if k and k["ransom"] else 0) | (4 if k and k["triage"] else 0)
                 | (8 if c["ssvc"] and c["ssvc"][0] == "poc" else 0)
                 | (16 if cid in news["items"] else 0))
        rows.append([cid, c["pub"], vendor[:60], product[:80], typ, title[:140], score, severity(score),
                     e[0] if e else None, pr, flags, k["added"] if k else "", k["due"] if k else ""])
        sn = confirmed(cid, pr, k["added"] if k else "", c.get("pubk") or c["pub"], seen, has_history, kst_today)
        rows[-1].append(sn)
        d = {"sn": sn, "p": c["pub"], "u": c["upd"], "by": c["cna"], "v": vendor, "pr": product, "ty": typ,
             "t": title, "ds": c["desc"], "af": c["aff"], "am": c["affMore"], "cw": cwes,
             "cv": scores, "m": [m["src"], m["ver"]] if m else None, "sv": c["ssvc"], "ep": e,
             "ns": n["status"], "rf": c["refs"], "pi": pr, "wy": why}
        if k:
            d["k"] = {x: k[x] for x in ("name", "added", "due", "desc", "action", "ransom", "triage")}
        if cid in news["items"]:
            d["nw"] = [posts[i] for i in news["items"][cid]]
        _, y, num = cid.split("-")
        details[f"{y}/{int(num)//200}"][cid] = d

    # 한글 번역: 조치 대상 먼저, TRANSLATE_ALL=1이면 최근 90일 나머지까지
    def is_main(r):
        return r[9] in (1, 2) or r[10] & 17

    was = epss.get("week", {})

    def is_shown(r):  # 대시보드의 EPSS 급상승에 나올 수 있는 항목도 포함
        return is_main(r) or (r[8] is not None and r[8] - was.get(r[0], 9) >= 0.02)

    every = os.environ.get("TRANSLATE_ALL") == "1"
    order = sorted(rows, key=lambda r: (bool(is_shown(r)), r[11] or r[1]), reverse=True)
    by_id = {cid: d for b in details.values() for cid, d in b.items()}
    texts = []
    for r in order:
        if is_shown(r) or every:
            d = by_id[r[0]]
            texts += [d["t"], d.get("k", {}).get("desc", ""), d["ds"]]
    ko, state = translate.run(texts, CACHE / "ko.json.gz")
    for r in rows:
        d = by_id[r[0]]
        tk, dk = ko.get(translate.key(d["t"])), ko.get(translate.key(d["ds"]))
        r.append(tk[:140] if tk else "")
        if tk:
            d["tk"] = tk
        if dk:
            d["dk"] = dk
        if "k" in d and ko.get(translate.key(d["k"]["desc"])):
            d["k"]["ko"] = ko[translate.key(d["k"]["desc"])]
    if state:
        st.append({"id": "ko", "name": "한글 번역", "state": state, "asOf": iso(now()), "fetchedAt": iso(now())})
    dump(OUT / "ko.json", ko)
    content.export(dump, OUT)

    # 상세: 200번 단위 묶음
    for b, v in details.items():
        dump(OUT / "d" / f"{b}.json", v)

    # 목록: 조치 대상(1·2등급, KEV, News)은 한 파일, 나머지는 공개 월별
    cols = ["id", "pub", "vendor", "product", "type", "title", "score", "sev", "epss", "pri", "flags", "added", "due", "seen", "ko"]
    main_rows, months = [], defaultdict(list)
    for r in rows:
        if is_main(r):
            main_rows.append(r)
        else:
            months[r[1][:7]].append(r)
    main_rows.sort(key=lambda r: (r[9], r[11] or r[1]), reverse=True)
    dump(OUT / "list" / "main.json", {"cols": cols, "rows": main_rows})
    for mth, rs in months.items():
        rs.sort(key=lambda r: r[1], reverse=True)
        dump(OUT / "list" / f"{mth}.json", {"cols": cols, "rows": rs})

    seen = {k: v for k, v in seen.items() if k in by_id}
    CACHE.mkdir(exist_ok=True)
    (CACHE / "seen.json").write_text(json.dumps(seen), "utf-8")
    dump(OUT / "seen.json", seen)

    # 대시보드
    month_ago = str(now().astimezone(KST).date() - timedelta(days=31))
    fresh = sorted((r for r in rows if r[13] >= month_ago), key=lambda r: (-r[9], r[13], r[8] or 0), reverse=True)
    recent = [r for r in rows if r[1] >= since]
    daily = {str(today - timedelta(days=i)): [0, 0, 0] for i in range(WINDOW_DAYS)}
    for r in recent:
        if r[1] in daily:
            daily[r[1]][0] += 1
            daily[r[1]][1] += r[7] == "C"
            daily[r[1]][2] += r[7] == "H"
    kevs = sorted((r for r in rows if r[10] & 1), key=lambda r: (r[11], r[0]), reverse=True)
    kev90 = [r for r in kevs if r[11] >= since]
    monthly = Counter(r[11][:7] for r in kevs)

    def weekly(rs):  # 오늘로 끝나는 7일 묶음 12개, 오래된 것부터
        out = [0] * 12
        for r in rs:
            w = (today - date.fromisoformat(r[11])).days // 7
            if 0 <= w < 12:
                out[11 - w] += 1
        return out

    top_vendors = [v for v, _ in Counter(r[2] for r in kevs if (today - date.fromisoformat(r[11])).days < 84).most_common(7)]
    ms, y, mo = [], today.year, today.month
    for _ in range(13):
        ms.append(f"{y}-{mo:02d}")
        y, mo = (y - 1, 12) if mo == 1 else (y, mo - 1)
    week = epss.get("week", {})
    rising = sorted(((r[8] - week[r[0]], r) for r in rows if r[8] is not None and r[0] in week
                     and r[8] - week[r[0]] >= 0.02), key=lambda x: x[0], reverse=True)[:8]
    top = [r for r in recent if r[9] in (1, 2)]
    points = [[r[0], target(r[2], r[3]), r[6], r[8], r[9]] for r in top if r[6] is not None and r[8] is not None]
    sev = Counter(r[7] for r in recent)
    horizon = str(today - timedelta(days=14))
    queue = sorted((r for r in kevs if r[12] >= horizon), key=lambda r: (r[12], r[0]))
    d7 = str(today - timedelta(days=6))
    watch = sorted((r for r in recent if r[9] == 2), key=lambda r: (r[8] or 0, r[6] or 0), reverse=True)
    dump(OUT / "dash.json", {
        "generatedAt": iso(now()), "since": since, "days": WINDOW_DAYS, "sources": st, "cols": cols,
        "totals": {"window": len(recent), "new7": sum(r[1] >= d7 for r in recent),
                   "kev": len(kevs), "kev7": sum(r[11] >= d7 for r in kevs),
                   "kev7prev": sum(str(today - timedelta(days=13)) <= r[11] < d7 for r in kevs),
                   "kev90": len(kev90), "ransom90": sum(bool(r[10] & 2) for r in kev90), "list": len(rows), "main": len(main_rows)},
        "months": [{"m": k, "n": len(v)} for k, v in sorted(months.items(), reverse=True)],
        "daily": [[k, *v] for k, v in sorted(daily.items())],
        "priority": [sum(r[9] == p for r in recent) for p in (1, 2, 3, 4, 0)],
        "kevMonthly": [[m, monthly.get(m, 0)] for m in reversed(ms)],
        "kevWeeks": weekly(kevs),
        "vendorWeeks": [[v, weekly([r for r in kevs if r[2] == v])] for v in top_vendors],
        "queue": queue, "fresh": fresh, "watch": watch[:8],
        "rising": [[round(d, 4), week[r[0]], r] for d, r in rising], "points": points,
        "severity": [sev[k] for k in ("C", "H", "M", "L", "N", "")],
        "types": Counter(r[4] for r in top if r[4]).most_common(7),
        "newVendors": Counter(r[2] for r in recent if r[2]).most_common(7),
        "news": [{**p, "n": sum(i in v for v in news["items"].values())} for i, p in enumerate(posts[:5])],
    })
    print("목록", len(rows), "조치 대상", len(main_rows), "등급", Counter(r[9] for r in recent))


if __name__ == "__main__":
    main()
