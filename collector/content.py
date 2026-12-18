"""수동으로 쓰는 요약 리포트(content/)를 검사하고 사이트 데이터로 내보낸다.

- content/reports/YYYY-MM-DD.json: 리포트 하나에 파일 하나. 같은 날 또 쓰면 YYYY-MM-DD-2.json
- content/terms.json: 관련 지식. 리포트는 열쇠로 불러 쓰므로 한 번 쓴 설명은 다음 리포트에서 다시 쓴다
"""
import json, re
from pathlib import Path

DIR = Path(__file__).resolve().parent.parent / "content"
CVE = re.compile(r"CVE-\d{4}-\d{4,}$")
DAY = re.compile(r"\d{4}-\d{2}-\d{2}$")
BLOCK = re.compile(r"exploit-db|packetstorm|sploitus|/poc\b|proof-of-concept|/exploits?/|github\.com/[^/]+/(?:CVE-|.*exploit)", re.I)


def load():
    terms = json.loads((DIR / "terms.json").read_text("utf-8"))
    return terms, [json.loads(p.read_text("utf-8")) | {"file": p.stem} for p in sorted((DIR / "reports").glob("*.json"))]


def problems(terms, reports):
    """잘못 쓴 곳을 문장으로 돌려준다. 비어 있으면 정상."""
    bad = []
    for k, t in terms.items():
        bad += [f"terms {k}: {f} 없음" for f in ("name", "what", "why") if not t.get(f)]
    for r in reports:
        say = lambda m: bad.append(f"{r['file']}: {m}")
        if r["id"] != r["file"] or not r["id"].startswith(r["date"]):
            say("파일 이름, id, date가 서로 다름")
        ids = [c for i in r["items"] for c in i["cves"]] + [x[0] for x in r["rest"]]
        if len(ids) != len(set(ids)):
            say("같은 CVE가 두 번 나옴")
        if not 3 <= len(r["summary"]) <= 5:
            say("summary는 대시보드에 나오므로 3~5줄이어야 함")
        bad_ids = [c for c in ids if not CVE.match(c)]
        if bad_ids:
            say(f"CVE 번호 형식 {bad_ids}")
        for i in r["items"]:
            missing = [f for f in ("name", "line", "fix", "what", "who", "do", "check", "terms", "src") if not i.get(f)]
            if missing:
                say(f"{i['name']}: {missing} 비어 있음")
        carry = r.get("carry", [])
        names = {x["file"] for x in reports}
        for c in carry:
            if not c.get("name") or not c.get("note") or not c.get("cves"):
                say(f"이어서 볼 항목에 name, note, cves가 비어 있음: {c.get('name')}")
            if c.get("report") and c["report"] not in names:
                say(f"이어서 볼 항목이 없는 리포트를 가리킴: {c['report']}")
            bad_c = [x for x in c.get("cves", []) if not CVE.match(x) or x in ids]
            if bad_c:
                say(f"이어서 볼 항목의 CVE가 잘못됐거나 본문과 겹침: {bad_c}")
        for d in [i.get("due") for i in r["items"]] + [x[4] for x in r["rest"]] + [c.get("due") for c in carry]:
            if d and not DAY.match(d):
                say(f"기한 형식 {d}")
        for t in [t for i in r["items"] for t in i["terms"]] + [x[5] for x in r["rest"] if x[5]]:
            if t not in terms:
                say(f"terms.json에 없는 관련 지식 {t}")
        for _, u in [s for i in r["items"] for s in i["src"]] + r["src"]:
            if not u.startswith("https://") or BLOCK.search(u):
                say(f"쓸 수 없는 출처 {u}")
    return bad


def export(dump, out):
    terms, reports = load()
    bad = problems(terms, reports)
    if bad:
        raise SystemExit("리포트 내용 오류:\n" + "\n".join(bad))
    for r in reports:
        used = {t for i in r["items"] for t in i["terms"]} | {x[5] for x in r["rest"] if x[5]}
        dump(out / "reports" / f"{r['id']}.json", {**r, "termsMap": {k: terms[k] for k in terms if k in used}})
    dump(out / "reports" / "index.json", {
        "reports": [{"id": r["id"], "date": r["date"], "from": r["from"], "to": r["to"], "title": r["title"], "summary": r["summary"],
                     "names": [i["name"] for i in r["items"]],
                     "cves": [c for i in r["items"] for c in i["cves"]] + [x[0] for x in r["rest"]]} for r in reversed(reports)],
        "terms": terms})
