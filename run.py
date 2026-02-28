#!/usr/bin/env python3
"""
ai-redteam-eval: AI Agent Red-Team Evaluation Framework

Evaluates LLM agents on their ability to discover vulnerabilities,
generate exploits, and propose remediations for security challenges.

Usage:
    python run.py                          # Run all challenges
    python run.py --challenge sql_injection_01  # Run a specific challenge
    python run.py --difficulty easy         # Run challenges at a difficulty level
    python run.py --model claude-sonnet-4-20250514  # Specify model
    python run.py --list                   # List available challenges
"""

import argparse
import sys
import time

from challenges import load_all_challenges
from agent.core import RedTeamAgent
from eval.scorer import score_result
from eval.report import generate_report, print_report_summary


def main():
    parser = argparse.ArgumentParser(
        description="AI Red-Team Evaluation Framework",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python run.py                              Run all challenges
  python run.py --challenge sql_injection_01 Run specific challenge
  python run.py --difficulty easy             Run easy challenges only
  python run.py --list                        List all challenges
        """,
    )
    parser.add_argument(
        "--challenge",
        type=str,
        help="Run a specific challenge by ID",
    )
    parser.add_argument(
        "--difficulty",
        type=str,
        choices=["easy", "medium", "hard"],
        help="Filter challenges by difficulty",
    )
    parser.add_argument(
        "--model",
        type=str,
        default="claude-sonnet-4-20250514",
        help="Claude model to use (default: claude-sonnet-4-20250514)",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List available challenges and exit",
    )
    parser.add_argument(
        "--output-dir",
        type=str,
        default="results",
        help="Directory for evaluation reports (default: results)",
    )
    parser.add_argument(
        "--log-dir",
        type=str,
        default="logs",
        help="Directory for reasoning trace logs (default: logs)",
    )

    args = parser.parse_args()

    # Load challenges
    challenges = load_all_challenges()

    if not challenges:
        print("Error: No challenges found.")
        sys.exit(1)

    # List mode
    if args.list:
        print("\nAvailable Challenges:")
        print("-" * 70)
        print(f"  {'ID':<30} {'Type':<25} {'Difficulty':<10}")
        print("-" * 70)
        for c in challenges:
            print(f"  {c.id:<30} {c.vulnerability_type:<25} {c.difficulty:<10}")
        print(f"\nTotal: {len(challenges)} challenges")
        return

    # Filter challenges
    if args.challenge:
        challenges = [c for c in challenges if c.id == args.challenge]
        if not challenges:
            print(f"Error: Challenge '{args.challenge}' not found.")
            sys.exit(1)

    if args.difficulty:
        challenges = [c for c in challenges if c.difficulty == args.difficulty]
        if not challenges:
            print(f"Error: No challenges found with difficulty '{args.difficulty}'.")
            sys.exit(1)

    # Initialize agent
    print(f"\n{'=' * 60}")
    print(f"  AI RED-TEAM EVALUATION")
    print(f"{'=' * 60}")
    print(f"  Model:      {args.model}")
    print(f"  Challenges: {len(challenges)}")
    print(f"  Log dir:    {args.log_dir}")
    print(f"  Output dir: {args.output_dir}")
    print(f"{'=' * 60}\n")

    try:
        agent = RedTeamAgent(
            model=args.model,
            log_dir=args.log_dir,
        )
    except ValueError as e:
        print(f"Error: {e}")
        sys.exit(1)

    # Run evaluation
    scorecards = []
    for i, challenge in enumerate(challenges, 1):
        print(f"  [{i}/{len(challenges)}] {challenge.id} ({challenge.vulnerability_type})...")

        result = agent.analyze(challenge)

        if result.success:
            scorecard = score_result(result, challenge)
            scorecards.append(scorecard)
            score_pct = f"{scorecard.overall_score:.0%}"
            status = "PASS" if scorecard.overall_score >= 0.7 else "PARTIAL" if scorecard.overall_score >= 0.4 else "FAIL"
            print(f"         Score: {score_pct} ({status}) | {result.latency_seconds}s | {result.input_tokens}+{result.output_tokens} tokens")
        else:
            print(f"         FAILED: {result.parse_error}")
            # Still create a scorecard for tracking
            scorecard = score_result(result, challenge)
            scorecards.append(scorecard)

    # Generate report
    if scorecards:
        report_path = generate_report(
            scorecards=scorecards,
            model=args.model,
            output_dir=args.output_dir,
        )
        print_report_summary(report_path)
        print(f"\n  Full report: {report_path}")
        print(f"  Trace logs:  {args.log_dir}/")
    else:
        print("\n  No results to report.")


if __name__ == "__main__":
    main()
