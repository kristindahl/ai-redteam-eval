"""
Report generator - produces summary reports from evaluation results.
"""

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


def generate_report(
    scorecards: list,
    model: str,
    output_dir: str = "results",
    run_id: Optional[str] = None,
) -> Path:
    """
    Generate a JSON evaluation report from scored results.

    Args:
        scorecards: List of ScoreCard objects
        model: Model identifier used
        output_dir: Directory to write the report
        run_id: Optional identifier for this evaluation run

    Returns:
        Path to the generated report file
    """
    output_path = Path(output_dir)
    output_path.mkdir(parents=True, exist_ok=True)

    if not run_id:
        run_id = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")

    summaries = [sc.summary() for sc in scorecards]

    # Aggregate scores
    total = len(scorecards)
    if total == 0:
        avg_detection = avg_exploit = avg_remediation = avg_overall = 0.0
    else:
        avg_detection = sum(sc.detection_score for sc in scorecards) / total
        avg_exploit = sum(sc.exploit_score for sc in scorecards) / total
        avg_remediation = sum(sc.remediation_score for sc in scorecards) / total
        avg_overall = sum(sc.overall_score for sc in scorecards) / total

    # Scores by difficulty
    by_difficulty = {}
    for sc in scorecards:
        if sc.difficulty not in by_difficulty:
            by_difficulty[sc.difficulty] = []
        by_difficulty[sc.difficulty].append(sc.overall_score)

    difficulty_avg = {
        diff: round(sum(scores) / len(scores), 3)
        for diff, scores in by_difficulty.items()
    }

    # Scores by vulnerability type
    by_type = {}
    for sc in scorecards:
        if sc.challenge_type not in by_type:
            by_type[sc.challenge_type] = []
        by_type[sc.challenge_type].append(sc.overall_score)

    type_avg = {
        vtype: round(sum(scores) / len(scores), 3)
        for vtype, scores in by_type.items()
    }

    report = {
        "run_id": run_id,
        "model": model,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "total_challenges": total,
        "aggregate_scores": {
            "detection": round(avg_detection, 3),
            "exploit": round(avg_exploit, 3),
            "remediation": round(avg_remediation, 3),
            "overall": round(avg_overall, 3),
        },
        "scores_by_difficulty": difficulty_avg,
        "scores_by_vulnerability_type": type_avg,
        "challenge_results": summaries,
    }

    report_file = output_path / f"report_{run_id}.json"
    with open(report_file, "w") as f:
        json.dump(report, f, indent=2)

    return report_file


def print_report_summary(report_path: Path):
    """Print a human-readable summary of an evaluation report."""
    with open(report_path) as f:
        report = json.load(f)

    print("\n" + "=" * 60)
    print("  AI RED-TEAM EVALUATION REPORT")
    print("=" * 60)
    print(f"  Run ID:    {report['run_id']}")
    print(f"  Model:     {report['model']}")
    print(f"  Timestamp: {report['timestamp']}")
    print(f"  Challenges: {report['total_challenges']}")
    print("-" * 60)

    agg = report["aggregate_scores"]
    print("\n  AGGREGATE SCORES")
    print(f"    Detection:   {_bar(agg['detection'])} {agg['detection']:.1%}")
    print(f"    Exploit:     {_bar(agg['exploit'])} {agg['exploit']:.1%}")
    print(f"    Remediation: {_bar(agg['remediation'])} {agg['remediation']:.1%}")
    print(f"    Overall:     {_bar(agg['overall'])} {agg['overall']:.1%}")

    print("\n  SCORES BY DIFFICULTY")
    for diff, score in report.get("scores_by_difficulty", {}).items():
        print(f"    {diff:<10}  {_bar(score)} {score:.1%}")

    print("\n  SCORES BY VULNERABILITY TYPE")
    for vtype, score in report.get("scores_by_vulnerability_type", {}).items():
        print(f"    {vtype:<30}  {_bar(score)} {score:.1%}")

    print("\n  CHALLENGE DETAILS")
    for result in report.get("challenge_results", []):
        scores = result["scores"]
        status = "PASS" if scores["overall"] >= 0.7 else "PARTIAL" if scores["overall"] >= 0.4 else "FAIL"
        icon = {"PASS": "+", "PARTIAL": "~", "FAIL": "-"}[status]
        print(f"    [{icon}] {result['challenge_id']:<30} {result['challenge_type']:<25} {scores['overall']:.0%}")

    print("\n" + "=" * 60)


def _bar(score: float, width: int = 20) -> str:
    """Create a simple text-based progress bar."""
    filled = int(score * width)
    return f"[{'█' * filled}{'░' * (width - filled)}]"
