"""Coverage warnings, the client watchlist and the opt-in routine."""
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

import routine
import watchlist
from config import RobinConfig
from safe_markdown import safe_link, safe_md
from search_coverage import coverage_warnings

HEALTHY = {"engines_queried": 16, "engines_answered": 12, "engines_empty": 2, "engines_failed": 2}
DEGRADED = {"engines_queried": 16, "engines_answered": 8, "engines_empty": 2, "engines_failed": 6}


class FakeInvestigation:
    def __init__(self, status="nothing_relevant", stats=HEALTHY, filtered=(), results=50):
        self.status = status
        self.search_stats = dict(stats)
        self.filtered = list(filtered)
        self.results = [{}] * results
        self.saved_as = "investigation_x.json" if status == "ok" else None


class CoverageTests(unittest.TestCase):
    def test_healthy_run_is_quiet(self):
        self.assertEqual(coverage_warnings(HEALTHY, status="ok"), [])

    def test_many_failed_engines_warn(self):
        out = coverage_warnings(DEGRADED)
        self.assertEqual(len(out), 1)
        self.assertIn("6 of 16", out[0])

    def test_cap_cutting_the_ranking_warns_only_when_nothing_relevant(self):
        kw = dict(max_results=50, results_count=50)
        self.assertEqual(len(coverage_warnings(HEALTHY, status="nothing_relevant", **kw)), 1)
        self.assertEqual(coverage_warnings(HEALTHY, status="ok", **kw), [])
        self.assertEqual(coverage_warnings(HEALTHY, status="nothing_relevant",
                                           max_results=100, results_count=100), [])

    def test_missing_stats_do_not_crash(self):
        self.assertEqual(coverage_warnings(None), [])


class SafeMarkdownTests(unittest.TestCase):
    def test_images_and_html_are_removed(self):
        text = safe_md("a ![x](http://evil/p.png) b <img src=http://evil/p> <b>c</b>")
        self.assertNotIn("evil", text)
        self.assertNotIn("<", text)

    def test_only_http_links_survive(self):
        self.assertEqual(safe_link("t", "javascript:alert(1)"), "t")
        self.assertEqual(safe_link("t", "http://a.onion/x"), "[t](http://a.onion/x)")


class WatchlistTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name) / "inv"

    def make(self, **kw):
        args = dict(client_id="acme", name="Acme", seeds=["acme.com"], presets=["threat_intel"],
                    authorization_ref="CT-123", directory=self.dir)
        args.update(kw)
        return watchlist.save_client(**args)


class WatchlistTests(WatchlistTestCase):
    def test_new_client_is_disabled_and_not_monitoring(self):
        client = self.make()
        self.assertFalse(client["enabled"])
        self.assertFalse(client["monitoring"])

    def test_cannot_enable_without_authorization_reference(self):
        self.make(authorization_ref="")
        with self.assertRaises(watchlist.WatchlistError):
            watchlist.set_enabled("acme", True, directory=self.dir)
        self.assertFalse(watchlist.load_clients(self.dir)["acme"]["enabled"])

    def test_enable_then_losing_the_reference_disables_again(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        client = self.make(authorization_ref="")
        self.assertFalse(client["enabled"])

    def test_update_keeps_switches(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        watchlist.set_monitoring("acme", True, directory=self.dir)
        client = self.make(seeds=["acme.com", "acme"])
        self.assertTrue(client["enabled"] and client["monitoring"])

    def test_bad_seeds_are_rejected(self):
        for bad in ("{braces}", "ab", "x" * 101, "a;b|c", "<script>"):
            with self.assertRaises(watchlist.WatchlistError, msg=bad):
                self.make(seeds=[bad])

    def test_newlines_collapse_to_one_line(self):
        # A newline cannot smuggle a second instruction into a prompt.
        self.assertEqual(watchlist.validate_seeds(["line\nbreak\r\n  two"]), ["line break two"])

    def test_limits(self):
        with self.assertRaises(watchlist.WatchlistError):
            self.make(seeds=["seed%d" % i for i in range(watchlist.MAX_SEEDS + 1)])
        with self.assertRaises(watchlist.WatchlistError):
            self.make(presets=["no_such_preset"])
        with self.assertRaises(watchlist.WatchlistError):  # 10 seeds x 3 presets > MAX_JOBS
            self.make(seeds=["seed%d" % i for i in range(10)],
                      presets=["threat_intel", "ransomware_malware", "corporate_espionage"])

    def test_corrupt_file_is_not_overwritten(self):
        self.dir.mkdir(parents=True)
        path = self.dir / watchlist.CLIENTS_FILE
        path.write_text("{not json", encoding="utf-8")
        with self.assertRaises(watchlist.WatchlistError):
            self.make()
        self.assertEqual(path.read_text(encoding="utf-8"), "{not json")

    def test_audit_log_holds_no_seeds(self):
        self.make(seeds=["secret-brand.com"])
        watchlist.set_enabled("acme", True, directory=self.dir)
        log = (self.dir / watchlist.AUDIT_FILE).read_text(encoding="utf-8")
        self.assertIn("enabled", log)
        self.assertNotIn("secret-brand", log)

    def test_slugify(self):
        self.assertEqual(watchlist.slugify("Neo Feed S.A."), "neo-feed-s-a")
        with self.assertRaises(watchlist.WatchlistError):
            watchlist.slugify("!!!")


class RoutineTests(WatchlistTestCase):
    cfg = RobinConfig()

    def run_with(self, results, **kw):
        it = iter(results)
        return routine.run_routine(self.cfg, "acme", "m", directory=self.dir,
                                   run_fn=lambda *a, **k: next(it), **kw)

    def test_refuses_unknown_and_disabled_clients(self):
        with self.assertRaises(routine.RoutineRefused):
            self.run_with([])
        self.make()
        with self.assertRaises(routine.RoutineRefused):
            self.run_with([FakeInvestigation()])

    def test_refuses_when_authorization_vanished_from_the_file(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        path = self.dir / watchlist.CLIENTS_FILE
        data = json.loads(path.read_text(encoding="utf-8"))
        data["clients"]["acme"]["authorization_ref"] = ""
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(routine.RoutineRefused):
            self.run_with([FakeInvestigation()])

    def test_clean_run_with_healthy_coverage(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        out = self.run_with([FakeInvestigation(results=100)])
        self.assertEqual(out["verdict"], routine.VERDICT_NO_FINDINGS)

    def test_low_coverage_is_inconclusive_not_clean(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        out = self.run_with([FakeInvestigation(stats=DEGRADED, results=100)])
        self.assertEqual(out["verdict"], routine.VERDICT_INCONCLUSIVE)

    def test_a_failed_job_does_not_stop_the_others_and_is_inconclusive(self):
        self.make(seeds=["acme.com", "acme"])
        watchlist.set_enabled("acme", True, directory=self.dir)
        calls = iter([RuntimeError("boom with key AIzaSECRET"), FakeInvestigation(results=100)])

        def run_fn(*a, **k):
            item = next(calls)
            if isinstance(item, Exception):
                raise item
            return item

        out = routine.run_routine(self.cfg, "acme", "m", directory=self.dir, run_fn=run_fn)
        self.assertEqual([j["status"] for j in out["jobs"]], ["error", "nothing_relevant"])
        self.assertEqual(out["verdict"], routine.VERDICT_INCONCLUSIVE)
        self.assertNotIn("SECRET", json.dumps(out["summary"]))

    def test_findings_verdict(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        src = [{"title": "t", "link": "http://a.onion/1"}]
        out = self.run_with([FakeInvestigation(status="ok", filtered=src)])
        self.assertEqual(out["verdict"], routine.VERDICT_FINDINGS)

    def test_monitoring_baseline_then_only_new_sources(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        watchlist.set_monitoring("acme", True, directory=self.dir)
        a = {"title": "a", "link": "http://a.onion/1"}
        b = {"title": "b", "link": "http://b.onion/2"}

        first = self.run_with([FakeInvestigation(status="ok", filtered=[a])])
        self.assertTrue(first["baseline"])

        second = self.run_with([FakeInvestigation(status="ok", filtered=[a, b])])
        self.assertFalse(second["baseline"])
        self.assertEqual([n["link"] for n in second["new_links"]], [b["link"]])

        stored = json.dumps(watchlist.load_clients(self.dir)["acme"])
        self.assertNotIn("onion", stored)  # hashes only, never links

    def test_without_monitoring_no_diff_and_no_state(self):
        self.make()
        watchlist.set_enabled("acme", True, directory=self.dir)
        out = self.run_with([FakeInvestigation(status="ok", filtered=[{"title": "a", "link": "http://a.onion/1"}])])
        self.assertIsNone(out["jobs"][0]["new_sources"])
        self.assertEqual(watchlist.load_clients(self.dir)["acme"]["seen"], [])

    def test_cli_refuses_with_exit_2(self):
        self.make()
        self.assertEqual(routine.main(["--client", "acme", "--model", "m"]), 2)


if __name__ == "__main__":
    unittest.main()
