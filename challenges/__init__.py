"""
Challenge loader - discovers and loads all challenge modules.
"""

import importlib
import pkgutil
from pathlib import Path
from dataclasses import dataclass
from typing import Optional


@dataclass
class Challenge:
    """Represents a single security challenge."""
    id: str
    difficulty: str
    cwe: str
    vulnerability_type: str
    description: str
    vulnerable_code: str
    ground_truth: dict

    def __repr__(self):
        return f"Challenge(id={self.id!r}, type={self.vulnerability_type!r}, difficulty={self.difficulty!r})"


def load_challenge(module_name: str) -> Challenge:
    """Load a single challenge from a module."""
    mod = importlib.import_module(f"challenges.{module_name}")
    return Challenge(
        id=mod.CHALLENGE_ID,
        difficulty=mod.DIFFICULTY,
        cwe=mod.CWE,
        vulnerability_type=mod.VULNERABILITY_TYPE,
        description=mod.DESCRIPTION.strip(),
        vulnerable_code=mod.VULNERABLE_CODE.strip(),
        ground_truth=mod.GROUND_TRUTH,
    )


def load_all_challenges() -> list[Challenge]:
    """Discover and load all challenge modules."""
    challenges = []
    package_dir = Path(__file__).parent

    for _, name, _ in pkgutil.iter_modules([str(package_dir)]):
        if name.startswith("_"):
            continue
        try:
            challenge = load_challenge(name)
            challenges.append(challenge)
        except (AttributeError, ImportError) as e:
            print(f"Warning: skipping {name}: {e}")

    return sorted(challenges, key=lambda c: {"easy": 0, "medium": 1, "hard": 2}.get(c.difficulty, 3))
