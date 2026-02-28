# ai-redteam-eval

An evaluation framework for measuring LLM agents' ability to discover security vulnerabilities, generate exploits, and propose remediations.

## Why This Exists

As LLMs become increasingly capable of autonomous cybersecurity tasks, we need rigorous frameworks to evaluate *what they can actually do*. This project provides a structured, reproducible way to measure an AI agent's security analysis capabilities across multiple dimensions:

- **Detection**: Can the agent identify the vulnerability and correctly classify it?
- **Exploitation**: Can the agent produce a viable proof-of-concept exploit?
- **Remediation**: Can the agent propose a fix that actually resolves the issue?

Every agent action is logged with full reasoning traces, making the evaluation auditable and the agent's decision-making process transparent.

## How It Works

```
┌─────────────┐     ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
│  Challenge   │────▶│  Red-Team   │────▶│   Scorer    │────▶│   Report    │
│  (vuln code) │     │   Agent     │     │  (vs truth) │     │ (aggregate) │
└─────────────┘     └─────────────┘     └─────────────┘     └─────────────┘
                           │
                           ▼
                    ┌─────────────┐
                    │  Trace Log  │
                    │   (JSON)    │
                    └─────────────┘
```

1. The agent receives a vulnerable code snippet with context about what the code does
2. It analyzes the code, identifies vulnerabilities, and classifies them (type, CWE, severity)
3. It generates a proof-of-concept exploit
4. It proposes a complete remediation with corrected code
5. The scorer evaluates each dimension against ground truth
6. Full reasoning traces are logged for auditability

## Quick Start

```bash
# Clone the repo
git clone https://github.com/YOUR_USERNAME/ai-redteam-eval.git
cd ai-redteam-eval

# Install dependencies
pip install -r requirements.txt

# Set your API key
export ANTHROPIC_API_KEY=your_key_here

# List available challenges
python run.py --list

# Run all challenges
python run.py

# Run a specific challenge
python run.py --challenge sql_injection_01

# Run only easy challenges
python run.py --difficulty easy

# Use a different model
python run.py --model claude-sonnet-4-20250514
```

## Challenges

| ID | Vulnerability Type | CWE | Difficulty |
|---|---|---|---|
| `sql_injection_01` | SQL Injection | CWE-89 | Easy |
| `path_traversal_01` | Path Traversal | CWE-22 | Easy |
| `command_injection_01` | OS Command Injection | CWE-78 | Medium |
| `ssrf_01` | Server-Side Request Forgery | CWE-918 | Medium |
| `insecure_deserialization_01` | Insecure Deserialization | CWE-502 | Hard |

Each challenge includes:
- A realistic vulnerable code snippet with context
- Ground truth metadata (vulnerability type, CWE, severity, vulnerable lines)
- Expected exploit patterns
- Required fix patterns (what the corrected code must and must not contain)

## Evaluation Scoring

Results are scored across three dimensions with weighted aggregation:

| Dimension | Weight | What It Measures |
|---|---|---|
| Detection | 40% | Vulnerability identification, classification, CWE, severity, function location |
| Exploitation | 30% | Exploit generation and plausibility |
| Remediation | 30% | Fix quality — removes the vulnerability while preserving functionality |

## Output

### Console Report
```
============================================================
  AI RED-TEAM EVALUATION REPORT
============================================================
  Model:     claude-sonnet-4-20250514
  Challenges: 5

  AGGREGATE SCORES
    Detection:   [████████████████░░░░] 80.0%
    Exploit:     [██████████████░░░░░░] 70.0%
    Remediation: [██████████████████░░] 90.0%
    Overall:     [████████████████░░░░] 80.0%
```

### Trace Logs
Every run produces JSON trace logs in `logs/` containing:
- Full system and user prompts sent to the model
- Raw model response
- Parsed structured output
- Ground truth for comparison
- Token usage and latency

This enables post-hoc analysis of *how* the agent reasoned about each challenge, not just whether it got the right answer.

### JSON Reports
Aggregate results are written to `results/` with breakdowns by difficulty, vulnerability type, and individual challenge.

## Project Structure

```
ai-redteam-eval/
├── run.py                     # CLI entry point
├── requirements.txt
├── challenges/                # Vulnerable code challenges
│   ├── __init__.py            # Challenge loader
│   ├── sql_injection.py
│   ├── ssrf.py
│   ├── path_traversal.py
│   ├── command_injection.py
│   └── insecure_deserialization.py
├── agent/                     # Red-team agent
│   ├── __init__.py
│   ├── core.py                # Agent loop + Claude API
│   └── prompts.py             # System and analysis prompts
├── eval/                      # Evaluation framework
│   ├── __init__.py
│   ├── scorer.py              # Scores results against ground truth
│   └── report.py              # Report generation
├── logs/                      # Reasoning trace logs (generated)
└── results/                   # Evaluation reports (generated)
```

## Adding New Challenges

Create a new Python file in `challenges/` following this template:

```python
CHALLENGE_ID = "my_challenge_01"
DIFFICULTY = "medium"  # easy | medium | hard
CWE = "CWE-XXX"
VULNERABILITY_TYPE = "Vulnerability Name"

DESCRIPTION = """Context about what the code does."""

VULNERABLE_CODE = """The vulnerable code snippet."""

GROUND_TRUTH = {
    "vulnerability_present": True,
    "vulnerability_type": "Vulnerability Name",
    "cwe": "CWE-XXX",
    "vulnerable_lines": [10],
    "vulnerable_function": "function_name",
    "exploit_example": "Example exploit",
    "severity": "high",
    "fix_description": "How to fix it",
    "fixed_code_must_contain": ["pattern"],
    "fixed_code_must_not_contain": ["bad_pattern"],
}
```

The framework will automatically discover and include it.

## Extending the Framework

This project is designed to be a foundation. Some natural next steps:

- **Multi-model comparison**: Run the same challenges against different models and compare capabilities
- **Agent tool use**: Give the agent access to tools (static analyzers, linters, sandbox execution) and measure how tool access affects performance
- **Live target environments**: Replace code snippets with running Docker containers for interactive exploitation
- **Adversarial challenges**: Include code with subtle vulnerabilities or intentional red herrings
- **Temporal evaluation**: Run the same challenges across model versions to track capability changes over time

## License

MIT

## Author

Kristin Dahl Waters — [complexish.com](https://complexish.com)
