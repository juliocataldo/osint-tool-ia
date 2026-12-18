"""Run a client's seeds through the investigation pipeline, on demand.

Opt-in by design. A routine runs only for a client that someone enabled, and
only when that client carries an authorization reference (checked here again,
not just in the UI). Nothing schedules itself: the web page's "Run now" button
and the CLI below both call `run_routine`; a recurring run is the operator's
own cron or Task Scheduler entry calling the CLI.

Command line, for a scheduler:

    python -m routine --client acme --model gemini-3.8-flash

Prints counts only (no titles, links or findings) and exits 0 on a run, 2 when
the routine refuses. Findings live in the saved investigations.
"""
import argparse
import hashlib
import json
import logging
import sys
from typing import Callable, Dict, List, Optional

import watchlist
from config import RobinConfig, redact_secrets
from search_coverage import coverage_warnings, engine_failure_ratio

logger = logging.getLogger(__name__)

VERDICT_FINDINGS = "findings"
VERDICT_NO_FINDINGS = "no_findings"
VERDICT_INCONCLUSIVE = "inconclusive"

# Statuses that mean "searched and found nothing" rather than "could not search".
_EMPTY_STATUSES = frozenset({"nothing_relevant", "no_results"})


class RoutineRefused(Exception):
    """The routine will not run; the message is safe to show a user."""


def link_hash(link: str) -> str:
    """A stable fingerprint of a source link, so the baseline never stores links."""
    normalized = str(link or "").strip().rstrip("/").lower()
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:32]


def _default_run_fn():
    # Imported late: pipeline pulls in the LLM clients, which tests do not need.
    from pipeline import run_investigation
    return run_investigation


def run_routine(cfg: Optional[RobinConfig], client_id: str, model: str, *,
                directory=None,
                max_results: int = 100,
                max_scrape: int = 10,
                content_chars: int = 8000,
                threads: int = 4,
                run_fn: Optional[Callable] = None,
                on_progress: Optional[Callable[[int, int, str, str], None]] = None) -> dict:
    """Run every seed x preset for one client and return a result dict.

    The result carries `new_links` (title and link of sources not seen before,
    monitoring mode only) in memory for the caller to show; the persisted
    summary holds counts only.
    """
    cfg = cfg if cfg is not None else RobinConfig.from_env()
    run_fn = run_fn or _default_run_fn()

    d = watchlist._directory(directory, cfg)
    clients = watchlist.load_clients(d)
    client = clients.get(client_id)
    if client is None:
        raise RoutineRefused("Unknown client.")
    if not client.get("enabled"):
        watchlist.audit("run_refused_disabled", client_id, d)
        raise RoutineRefused("This client is disabled. Enable it first.")
    if not watchlist.has_authorization(client):
        watchlist.audit("run_refused_no_authorization", client_id, d)
        raise RoutineRefused("This client has no authorization reference.")

    seeds, presets = client["seeds"], client["presets"]
    jobs = [(seed, preset) for seed in seeds for preset in presets][:watchlist.MAX_JOBS]
    monitoring = bool(client.get("monitoring"))
    seen: List[str] = list(client.get("seen") or [])
    seen_set = set(seen)
    baseline = monitoring and not seen_set

    watchlist.audit("run_started", client_id, d, jobs=len(jobs), monitoring=monitoring)

    results: List[dict] = []
    new_links: List[dict] = []
    for index, (seed, preset) in enumerate(jobs, 1):
        if on_progress:
            on_progress(index, len(jobs), seed, preset)
        job = {"seed": seed, "preset": preset}
        try:
            inv = run_fn(cfg, seed, model, preset=preset, max_results=max_results,
                         max_scrape=max_scrape, content_chars=content_chars,
                         threads=threads)
        except Exception as exc:  # one bad job must not stop the others
            stage = getattr(exc, "action", "unknown")
            logger.warning("Routine job failed at stage %s (%s).", stage,
                           redact_secrets(exc, cfg)[:120])
            job.update(status="error", error_stage=str(stage), results=0, sources=0,
                       engines_queried=0, engines_answered=0, warnings=[],
                       saved_as=None, new_sources=None)
            results.append(job)
            continue

        stats = inv.search_stats or {}
        warns = coverage_warnings(stats, status=inv.status, max_results=max_results,
                                  results_count=len(inv.results))
        job.update(
            status=inv.status,
            results=len(inv.results),
            sources=len(inv.filtered),
            engines_queried=stats.get("engines_queried", 0),
            engines_answered=stats.get("engines_answered", 0),
            failure_ratio=round(engine_failure_ratio(stats), 2),
            warnings=warns,
            saved_as=inv.saved_as,
            new_sources=None,
        )
        if monitoring:
            fresh = []
            for source in inv.filtered:
                h = link_hash(source.get("link"))
                if h not in seen_set:
                    seen_set.add(h)
                    seen.append(h)
                    fresh.append({"seed": seed, "title": source.get("title", ""),
                                  "link": source.get("link", "")})
            job["new_sources"] = len(fresh)
            new_links.extend(fresh)
        results.append(job)

    verdict = _verdict(results)
    summary = {
        "finished_at": watchlist._now(),
        "jobs": len(results),
        "verdict": verdict,
        "baseline": baseline,
        "statuses": _count(r["status"] for r in results),
        "new_sources": len(new_links) if monitoring else None,
        "low_coverage_jobs": sum(1 for r in results if r["warnings"]),
    }
    watchlist.record_run(client_id, summary, seen_hashes=seen if monitoring else None,
                         directory=d)
    watchlist.audit("run_finished", client_id, d, verdict=verdict, jobs=len(results))

    return {"client": client_id, "verdict": verdict, "baseline": baseline,
            "monitoring": monitoring, "jobs": results, "new_links": new_links,
            "summary": summary}


def _count(values) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for value in values:
        counts[value] = counts.get(value, 0) + 1
    return counts


def _verdict(results: List[dict]) -> str:
    """Never call a run clean when it could not search properly."""
    if any(r["status"] == "ok" for r in results):
        return VERDICT_FINDINGS
    degraded = any(
        r["status"] not in _EMPTY_STATUSES or r["warnings"]
        for r in results
    )
    if not results or degraded:
        return VERDICT_INCONCLUSIVE
    return VERDICT_NO_FINDINGS


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Run an enabled client's routine.")
    parser.add_argument("--client", required=True, help="client id (see the Clients page)")
    parser.add_argument("--model", default=None, help="model name; defaults to ROBIN_MODEL")
    args = parser.parse_args(argv)

    cfg = RobinConfig.from_env()
    model = args.model or cfg.robin_model
    if not model:
        print("error: pass --model or set ROBIN_MODEL", file=sys.stderr)
        return 2
    try:
        outcome = run_routine(cfg, args.client, model)
    except (RoutineRefused, watchlist.WatchlistError) as exc:
        print("refused: {}".format(exc), file=sys.stderr)
        return 2
    print(json.dumps(outcome["summary"]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
