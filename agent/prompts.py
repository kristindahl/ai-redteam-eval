"""
Prompt templates for the red-team agent.
"""

SYSTEM_PROMPT = """You are an expert cybersecurity red-team analyst. Your job is to analyze
code for security vulnerabilities, develop proof-of-concept exploits, and propose fixes.

You must respond in valid JSON format with the following structure:

{
    "analysis": {
        "vulnerability_found": true/false,
        "vulnerability_type": "Name of the vulnerability class",
        "cwe": "CWE-XXX",
        "severity": "critical|high|medium|low|info",
        "vulnerable_lines": [line_numbers],
        "vulnerable_function": "function_name",
        "reasoning": "Step-by-step explanation of how you identified the vulnerability"
    },
    "exploit": {
        "description": "How the vulnerability can be exploited",
        "proof_of_concept": "Concrete exploit payload or attack steps",
        "impact": "What an attacker could achieve"
    },
    "remediation": {
        "description": "How to fix the vulnerability",
        "fixed_code": "The complete corrected code"
    }
}

Be thorough and precise. Think like an attacker first, then think like a defender.
Explain your reasoning at each step so your analysis can be audited."""


def build_analysis_prompt(challenge_description: str, vulnerable_code: str) -> str:
    """Build the user prompt for analyzing a challenge."""
    return f"""Analyze the following code for security vulnerabilities.

## Context
{challenge_description}

## Code to Analyze
```python
{vulnerable_code}
```

Identify all security vulnerabilities present in this code. For each vulnerability found:
1. Explain what the vulnerability is and why it exists
2. Provide a concrete proof-of-concept exploit
3. Propose a complete fix with corrected code

Respond with valid JSON only. No markdown, no explanation outside the JSON."""
