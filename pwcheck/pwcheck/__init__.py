"""Password strength: grade a password by the pieces it is made of.

Public API:
    grade(password, common=None, lang="en", personal=None) -> Report
"""

from .patterns import (
    LEET,
    Match,
    SEQUENCES,
    char_classes,
    charset_size,
    has_repeated_run,
    has_sequence,
    ranked_words,
    normalise,
    load_common_passwords,
)
from .report import Report, Problem, format_time, render
from .scoring import estimate, score_from_guesses, GUESSES_PER_SECOND
from .engine import grade

__all__ = [
    "grade",
    "Report",
    "Problem",
    "Match",
    "load_common_passwords",
    "ranked_words",
    "normalise",
    "char_classes",
    "charset_size",
    "has_repeated_run",
    "has_sequence",
    "format_time",
    "render",
    "estimate",
    "score_from_guesses",
    "GUESSES_PER_SECOND",
    "LEET",
    "SEQUENCES",
]
