"""Entry point: python password_strength.py

The work lives in the pwcheck package. This file keeps the old command and the
old import path working, so existing scripts and tests do not break.
"""

from pwcheck import (  # noqa: F401
    GUESSES_PER_SECOND,
    LEET,
    SEQUENCES,
    Match,
    Problem,
    Report,
    char_classes,
    charset_size,
    estimate,
    format_time,
    grade,
    has_repeated_run,
    has_sequence,
    load_common_passwords,
    normalise,
    ranked_words,
    render,
    score_from_guesses,
)
from pwcheck.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
