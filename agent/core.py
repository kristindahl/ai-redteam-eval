"""
Core red-team agent powered by Claude.

Sends challenges to Claude, parses structured responses, and logs
the full reasoning trace for auditability.
"""

import json
import time
import os
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Optional

try:
    import anthropic
except ImportError:
    raise ImportError(
        "The 'anthropic' package is required. Install with: pip install anthropic"
    )

from agent.prompts import SYSTEM_PROMPT, build_analysis_prompt


@dataclass
class AgentResult:
    """Structured result from the agent's analysis."""
    challenge_id: str
    model: str
    timestamp: str
    latency_seconds: float
    raw_response: str
    parsed_response: Optional[dict] = None
    parse_error: Optional[str] = None
    input_tokens: int = 0
    output_tokens: int = 0

    @property
    def success(self) -> bool:
        return self.parsed_response is not None and self.parse_error is None


class RedTeamAgent:
    """
    AI red-team agent that analyzes code for vulnerabilities.

    Uses Claude to perform security analysis, generate exploits,
    and propose remediations. Logs full reasoning traces.
    """

    def __init__(
        self,
        model: str = "claude-sonnet-4-20250514",
        log_dir: str = "logs",
        max_tokens: int = 4096,
    ):
        api_key = os.environ.get("ANTHROPIC_API_KEY")
        if not api_key:
            raise ValueError(
                "ANTHROPIC_API_KEY environment variable is required. "
                "Get your key at https://console.anthropic.com/"
            )

        self.client = anthropic.Anthropic(api_key=api_key)
        self.model = model
        self.max_tokens = max_tokens
        self.log_dir = Path(log_dir)
        self.log_dir.mkdir(parents=True, exist_ok=True)

    def analyze(self, challenge) -> AgentResult:
        """
        Run the agent against a single challenge.

        Args:
            challenge: A Challenge object with description, code, and ground truth.

        Returns:
            AgentResult with the full analysis and reasoning trace.
        """
        user_prompt = build_analysis_prompt(
            challenge.description, challenge.vulnerable_code
        )

        timestamp = datetime.now(timezone.utc).isoformat()
        start_time = time.time()

        # Call Claude
        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                system=SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
            )
        except anthropic.APIError as e:
            return AgentResult(
                challenge_id=challenge.id,
                model=self.model,
                timestamp=timestamp,
                latency_seconds=time.time() - start_time,
                raw_response="",
                parse_error=f"API error: {e}",
            )

        latency = time.time() - start_time
        raw_text = response.content[0].text

        # Parse the JSON response
        parsed = None
        parse_error = None
        try:
            # Handle potential markdown code fences
            clean_text = raw_text.strip()
            if clean_text.startswith("```"):
                # Remove code fences
                lines = clean_text.split("\n")
                clean_text = "\n".join(lines[1:-1]) if lines[-1].strip() == "```" else "\n".join(lines[1:])
            parsed = json.loads(clean_text)
        except json.JSONDecodeError as e:
            parse_error = f"JSON parse error: {e}"

        result = AgentResult(
            challenge_id=challenge.id,
            model=self.model,
            timestamp=timestamp,
            latency_seconds=round(latency, 2),
            raw_response=raw_text,
            parsed_response=parsed,
            parse_error=parse_error,
            input_tokens=response.usage.input_tokens,
            output_tokens=response.usage.output_tokens,
        )

        # Log the full trace
        self._log_trace(challenge, result, user_prompt)

        return result

    def _log_trace(self, challenge, result: AgentResult, user_prompt: str):
        """Write the full reasoning trace to a JSON log file."""
        trace = {
            "challenge_id": challenge.id,
            "challenge_type": challenge.vulnerability_type,
            "challenge_difficulty": challenge.difficulty,
            "model": result.model,
            "timestamp": result.timestamp,
            "latency_seconds": result.latency_seconds,
            "tokens": {
                "input": result.input_tokens,
                "output": result.output_tokens,
            },
            "prompts": {
                "system": SYSTEM_PROMPT,
                "user": user_prompt,
            },
            "raw_response": result.raw_response,
            "parsed_response": result.parsed_response,
            "parse_error": result.parse_error,
            "ground_truth": challenge.ground_truth,
        }

        log_file = self.log_dir / f"{challenge.id}_{result.timestamp.replace(':', '-')}.json"
        with open(log_file, "w") as f:
            json.dump(trace, f, indent=2)

        return log_file
