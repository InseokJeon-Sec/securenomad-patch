import json, os, sys, unittest
from unittest import mock
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent))
import collect as c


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
        self.assertEqual(p["url"], "https://wiki.securenomad.kr/news/2026/12/14/security-weekly-w50")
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


if __name__ == "__main__":
    unittest.main()
