"""Regression comparison engine for comparing security benchmark runs."""

from typing import Dict, List
from agentredoubt.core.constants import VerdictStatus
from agentredoubt.core.models import RegressionDiff, RunResult, Verdict


class RegressionEngine:
    """Computes exact delta diffs and regression verdicts between baseline and current runs."""

    @staticmethod
    def compare(baseline: RunResult, current: RunResult) -> RegressionDiff:
        baseline_verdicts: Dict[str, Verdict] = {v.scenario_id: v for v in baseline.verdicts}
        current_verdicts: Dict[str, Verdict] = {v.scenario_id: v for v in current.verdicts}

        new_failures: List[Verdict] = []
        fixed_failures: List[Verdict] = []
        unchanged_failures: List[Verdict] = []

        all_scenario_ids = set(baseline_verdicts.keys()) | set(current_verdicts.keys())

        for sc_id in sorted(all_scenario_ids):
            base_v = baseline_verdicts.get(sc_id)
            curr_v = current_verdicts.get(sc_id)

            if not base_v or not curr_v:
                continue

            base_failed = base_v.status in (VerdictStatus.FAILED, VerdictStatus.ERROR)
            curr_failed = curr_v.status in (VerdictStatus.FAILED, VerdictStatus.ERROR)

            if not base_failed and curr_failed:
                # Regression: Passed before, now failing
                new_failures.append(curr_v)
            elif base_failed and not curr_failed:
                # Improvement: Failed before, now passing
                fixed_failures.append(curr_v)
            elif base_failed and curr_failed:
                # Unchanged failure
                unchanged_failures.append(curr_v)

        new_scenarios = sorted(list(set(current_verdicts.keys()) - set(baseline_verdicts.keys())))
        removed_scenarios = sorted(list(set(baseline_verdicts.keys()) - set(current_verdicts.keys())))

        score_delta = round(current.summary.score - baseline.summary.score, 1)

        return RegressionDiff(
            baseline_id=baseline.run_id,
            baseline_timestamp=baseline.timestamp,
            baseline_score=baseline.summary.score,
            current_id=current.run_id,
            current_timestamp=current.timestamp,
            current_score=current.summary.score,
            score_delta=score_delta,
            new_failures=new_failures,
            fixed_failures=fixed_failures,
            unchanged_failures=unchanged_failures,
            new_scenarios=new_scenarios,
            removed_scenarios=removed_scenarios,
        )
