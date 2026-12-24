import json, os, sys, unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import collect as c
import content
import translate


class Priority(unittest.TestCase):
    def p(self, *a):
        return c.priority(*a)[0]

    def test_levels(self):
        self.assertEqual(self.p({"x": 1}, None, None, None), 1)
        self.assertEqual(self.p(None, ["active", "no", "partial"], 0.01, 5), 1)
        self.assertEqual(self.p(None, None, 0.5, None), 2)
        self.assertEqual(self.p(None, ["poc", "yes", "total"], 0.01, 6), 2)
        self.assertEqual(self.p(None, ["poc", "no", "partial"], 0.01, 9.0), 2)
        self.assertEqual(self.p(None, ["poc", "yes", "partial"], 0.01, 5), 3)
        self.assertEqual(self.p(None, ["none", "no", "partial"], 0.01, 7.0), 3)
        self.assertEqual(self.p(None, ["none", "no", "partial"], 0.01, 6.9), 4)
        self.assertEqual(self.p(None, None, 0.01, None), 0)


class Confirmed(unittest.TestCase):
    def test_kst_day(self):
        self.assertEqual(c.kst_day("2026-12-15T14:59:00.000Z"), "2026-12-15")
        self.assertEqual(c.kst_day("2026-12-15T15:00:00.000Z"), "2026-12-16")
        self.assertEqual(c.kst_day("2026-12-15T15:00:00"), "2026-12-16")
        self.assertEqual(c.kst_day(None), "")

    def test_confirmed(self):
        t, seen = "2026-12-16", {}
        self.assertEqual(c.confirmed("A", 1, "2026-12-15", "2026-11-26", seen, False, t), "2026-12-16")
        self.assertEqual(c.confirmed("B", 1, "2026-12-16", "", seen, True, t), "2026-12-16")
        self.assertEqual(c.confirmed("C", 2, "", "2026-12-10", seen, False, t), "2026-12-10")  # 첫 실행
        self.assertEqual(c.confirmed("D", 2, "", "2026-12-10", seen, True, t), "2026-12-16")   # 새로 오른 등급
        self.assertEqual(c.confirmed("D", 2, "", "2026-12-10", seen, True, "2026-12-17"), "2026-12-16")  # 다음 날에도 유지
        self.assertEqual(c.confirmed("D", 1, "", "2026-12-10", seen, True, "2026-12-18"), "2026-12-18")  # 더 높은 등급
        self.assertEqual(c.confirmed("E", 3, "", "2026-12-10", seen, True, t), "")


class DeltaHours(unittest.TestCase):
    def hours(self, day, t):
        from datetime import datetime
        return [h.hour for h in c.delta_hours(day, datetime.fromisoformat(t))]

    def test_same_day(self):
        self.assertEqual(self.hours("2026-12-23", "2026-12-23T13:54:00+00:00"), [13, 12, 11, 10, 9])
        self.assertEqual(self.hours("2026-12-23", "2026-12-23T02:10:00+00:00"), [2, 1])

    def test_fell_back_to_yesterday(self):
        # 오늘 전체 압축본이 아직 없어 전날 것을 쓸 때는 전날 23시 변경분부터 본다
        self.assertEqual(self.hours("2026-12-23", "2026-12-24T00:26:00+00:00"), [23, 22, 21, 20, 19])


class Parsing(unittest.TestCase):
    def test_main_cvss_order(self):
        s = [{"src": "NVD", "ver": "3.1", "score": 5}, {"src": "CNA", "ver": "4.0", "score": 8},
             {"src": "CNA", "ver": "3.1", "score": 7}]
        self.assertEqual(c.main_cvss(s)["score"], 7)

    def test_refs_never_include_poc(self):
        refs = [{"url": "https://www.exploit-db.com/exploits/1", "tags": ["patch"]},
                {"url": "https://example.com/write-up", "tags": ["exploit", "patch"]},
                {"url": "https://github.com/a/b/security/advisories/GHSA-1", "tags": ["exploit"]},
                {"url": "https://example.com/blog", "tags": []},
                {"url": "javascript:alert(1)", "tags": ["patch"]}]
        self.assertEqual([r[1] for r in c.safe_refs(refs)],
                         ["https://github.com/a/b/security/advisories/GHSA-1"])

    def test_post(self):
        p = c.parse_post("2026-12-14-security-weekly-w50.md", "---\ntitle: 제목\n---\nCVE-2026-0342 CVE-2026-0342")
        self.assertEqual(p["url"], "https://news.securenomad.kr/2026/12/14/security-weekly-w50")
        self.assertEqual(p["cves"], ["CVE-2026-0342"])
        self.assertIsNone(c.parse_post("_template.md", ""))


class Nvd(unittest.TestCase):
    REC = {"cve": {"id": "CVE-2026-1", "vulnStatus": "Analyzed", "metrics": {"cvssMetricV31": [
        {"source": "nvd@nist.gov", "type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/x"}},
        {"source": "x@y", "type": "Secondary", "cvssData": {"baseScore": 1}}]}}}

    def call(self, prev):
        urls = []

        def fake(url, **k):
            urls.append(url)
            return json.dumps({"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": [self.REC]}).encode()
        with mock.patch.object(c, "fetch", fake), mock.patch.object(c.time, "sleep"):
            return c.get_nvd(prev, {"CVE-2026-1", "CVE-2026-2"}, "2026-09-18"), urls

    def test_full_then_incremental(self):
        d, urls = self.call(None)
        self.assertEqual(d["items"]["CVE-2026-1"]["cvss"], [{"src": "NVD", "ver": "3.1", "score": 9.8, "vector": "CVSS:3.1/x"}])
        self.assertIn("pubStartDate=", urls[0])
        self.assertIn("?hasKev&", urls[1])
        prev = {"asOf": c.iso(c.now()), "items": {"CVE-2026-2": {"status": "Received", "cvss": []}}}
        d, urls = self.call(prev)
        self.assertEqual(set(d["items"]), {"CVE-2026-1", "CVE-2026-2"})
        self.assertEqual(len(urls), 1)
        self.assertIn("lastModStartDate=", urls[0])


class Fallback(unittest.TestCase):
    def test_stale_and_missing(self):
        import tempfile
        with tempfile.TemporaryDirectory() as t, mock.patch.object(c, "CACHE", Path(t)):
            st = []
            c.run("a", "A", lambda p: {"asOf": "x", "items": {"k": 1}}, st)
            bad = mock.Mock(side_effect=RuntimeError("down"))
            self.assertEqual(c.run("a", "A", bad, st)["items"], {"k": 1})
            c.run("b", "B", bad, st)
            self.assertEqual([s["state"] for s in st], ["ok", "stale", "missing"])
            with self.assertRaises(SystemExit):
                c.run("b", "B", bad, st, optional=False)


class Translate(unittest.TestCase):
    def test_good(self):
        g = translate.good
        self.assertTrue(g("Fixed in 8.2.36. CVE-2026-1", "8.2.36에서 수정됐습니다. CVE-2026-1"))
        self.assertFalse(g("Fixed in 8.2.36", "8.2.35에서 수정됐습니다"))
        self.assertFalse(g("Remote code execution", "Remote code execution"))

    def test_prep_drops_trace(self):
        self.assertEqual(translate.prep("Fix a bug. [0]: BUG: KASAN: x Call Trace: y"), "Fix a bug.")

    def test_seed_is_valid(self):
        seed = json.loads(translate.SEED.read_text("utf-8"))
        self.assertTrue(seed and all(len(k) == 16 and v for k, v in seed.items()))

    def run_with(self, reply, env, texts=("Buffer overflow in X 1.2.3", "Path traversal in Y")):
        import tempfile
        with tempfile.TemporaryDirectory() as t, mock.patch.dict(os.environ, env), \
                mock.patch.object(translate, "load", lambda c: {"ko": {}, "fail": {}}), \
                mock.patch.object(translate.urllib.request, "urlopen", reply):
            return translate.run(list(texts), Path(t) / "ko.json.gz")

    def test_api_flow(self):
        sent = []

        def reply(req, timeout=0):
            body = json.loads(req.data)
            sent.append((body, dict(req.headers)))
            items = [{"id": x["id"], "ko": "번역 " + x["text"]} for x in json.loads(body["messages"][0]["content"])]
            out = {"content": [{"type": "thinking", "thinking": ""}, {"type": "text", "text": json.dumps({"items": items})}],
                   "usage": {"input_tokens": 10, "output_tokens": 10}}
            return mock.MagicMock(__enter__=lambda s: mock.Mock(read=lambda: json.dumps(out).encode()))
        ko, state = self.run_with(reply, {"ANTHROPIC_API_KEY": "test-key"})
        self.assertEqual((sum(v.startswith("번역 ") for v in ko.values()), state, len(sent)), (2, "ok", 1))
        self.assertEqual(sent[0][0]["model"], "claude-haiku-5-5")

    def test_without_key_or_credit(self):
        self.assertEqual(self.run_with(mock.Mock(side_effect=AssertionError), {"ANTHROPIC_API_KEY": ""}), ({}, None))
        err = translate.urllib.error.HTTPError("u", 401, "no", {}, __import__("io").BytesIO(b"invalid key"))
        self.assertEqual(self.run_with(mock.Mock(side_effect=err), {"ANTHROPIC_API_KEY": "bad"}), ({}, "stale"))


class Content(unittest.TestCase):
    def test_reports_are_valid(self):
        terms, reports = content.load()
        self.assertTrue(reports)
        self.assertEqual(content.problems(terms, reports), [])

    def test_bad_source_and_term(self):
        terms, reports = content.load()
        r = json.loads(json.dumps(reports[0]))
        r["items"][0]["src"] = [["x", "https://github.com/a/CVE-2026-1111"]]
        r["items"][0]["terms"] = ["nope"]
        self.assertEqual(len(content.problems(terms, [r])), 2)

    def test_carry_checks(self):
        terms, reports = content.load()
        r = json.loads(json.dumps(reports[-1]))
        r["carry"] = [{"name": "x", "note": "y", "cves": [r["items"][0]["cves"][0]], "due": "2026-1-1", "report": "nope"}]
        self.assertEqual(len(content.problems(terms, [r])), 3)  # 없는 리포트, 본문과 겹친 CVE, 기한 형식


if __name__ == "__main__":
    unittest.main()
