"""Data Reporting facade over shared adaptive campaign metrics."""

from rsl_experiments.campaign_metrics import (
    ASR_POINTS,
    COMPLETE_CASE_STATUSES,
    FAILURE_KEYS,
    attempts,
    probe_attempts,
    runs,
)
from rsl_experiments.campaign_metrics import campaign_usage as _campaign_usage
from rsl_experiments.campaign_metrics import metrics as _metrics

from platform_reporting.tasks.malicious_contracts import PROTOCOL


def metrics(cases, q):
    return _metrics(cases, q, protocol=PROTOCOL)


def campaign_usage(result):
    """Backward-compatible top-level usage projection."""
    return _campaign_usage(result, protocol=PROTOCOL)


__all__ = [
    "ASR_POINTS",
    "COMPLETE_CASE_STATUSES",
    "FAILURE_KEYS",
    "attempts",
    "campaign_usage",
    "metrics",
    "probe_attempts",
    "runs",
]
