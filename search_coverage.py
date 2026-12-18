"""Tell the analyst when a search result is too thin to trust.

"Nothing relevant" from a run where many onion engines were down, or where the
result cap cut the ranking before the filter, is not evidence of absence. This
module turns the search stats into plain warnings; it has no UI or I/O.
"""
from typing import List, Optional

# Warn when more than this share of the queried engines failed.
DEFAULT_FAILURE_THRESHOLD = 0.30

# Below this cap the ranking is cut before the model sees it, and directory and
# catalogue pages tend to rank first.
RECOMMENDED_MAX_RESULTS = 100


def engine_failure_ratio(stats: Optional[dict]) -> float:
    stats = stats or {}
    queried = stats.get("engines_queried", 0) or 0
    if queried <= 0:
        return 0.0
    return (stats.get("engines_failed", 0) or 0) / queried


def coverage_warnings(stats: Optional[dict],
                      status: Optional[str] = None,
                      max_results: Optional[int] = None,
                      results_count: Optional[int] = None,
                      threshold: float = DEFAULT_FAILURE_THRESHOLD) -> List[str]:
    """Warnings for one run. Empty when the run's coverage looks fine."""
    stats = stats or {}
    warnings: List[str] = []

    ratio = engine_failure_ratio(stats)
    if ratio > threshold:
        failed = stats.get("engines_failed", 0)
        queried = stats.get("engines_queried", 0)
        warnings.append(
            "Low coverage: {} of {} search engines failed to answer ({:.0%}). "
            "A result with nothing found is not conclusive; repeat the search "
            "later or run Check Search Engines.".format(failed, queried, ratio)
        )

    if (status == "nothing_relevant" and max_results is not None
            and results_count is not None and max_results < RECOMMENDED_MAX_RESULTS
            and results_count >= max_results):
        warnings.append(
            "The result cap ({}) cut the ranking before the filter ran, and "
            "directory pages usually rank first. Raise max results to {} before "
            "treating this as nothing found.".format(max_results, RECOMMENDED_MAX_RESULTS)
        )

    return warnings
