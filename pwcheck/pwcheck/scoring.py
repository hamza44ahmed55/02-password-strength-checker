"""How many guesses a password really costs.

The old version multiplied the character set by the length, which is wrong the
moment a password is made of words: "Harbour2026!" is not 95 to the power of 13,
it is a word, a year and a symbol. This module searches every way of splitting
the password into the pieces patterns.py found and keeps the cheapest one, which
is the way an attacker actually works.
"""

from __future__ import annotations

import math
from collections import defaultdict

from .patterns import Match, char_classes, charset_size, bruteforce_guesses

GUESSES_PER_SECOND = 10_000_000_000


def estimate(password, matches):
    """Return (log10 guesses, the matches that make up the cheapest split)."""
    length = len(password)
    best = [math.inf] * (length + 1)
    best[0] = 0.0
    choice = [None] * (length + 1)

    by_end = defaultdict(list)
    for match in matches:
        by_end[match.end].append(match)

    # An attacker does not know which characters sit in which position, so a
    # stretch that matches no pattern is priced against the whole password's
    # character set, not against the few characters that happen to be there.
    charset = charset_size(char_classes(password)) if password else 1

    for end in range(1, length + 1):
        for start in range(end):
            if best[start] == math.inf:
                continue
            # Priced in log space: charset ** length overflows a float for a
            # long password with a wide character set, and the answer is the log anyway.
            cost = (end - start) * math.log10(charset)
            if best[start] + cost < best[end]:
                best[end] = best[start] + cost
                choice[end] = ("bruteforce", start, password[start:end])
        for match in by_end[end]:
            if best[match.start] == math.inf:
                continue
            cost = math.log10(max(match.guesses, 1.0))
            if best[match.start] + cost < best[match.end]:
                best[match.end] = best[match.start] + cost
                choice[end] = match

    if best[length] == math.inf:
        return math.log10(max(bruteforce_guesses(password), 1.0)), []

    used = []
    position = length
    while position > 0:
        step = choice[position]
        if step is None:
            break
        if isinstance(step, Match):
            used.append(step)
            position = step.start
        else:
            _, start, span = step
            used.append(Match(start, position, "bruteforce", span, bruteforce_guesses(span)))
            position = start
    used.reverse()

    # Every extra unexplained stretch is another guess the attacker had to make
    # about where the next pattern starts.
    unexplained = sum(1 for match in used if match.kind == "bruteforce")
    return best[length] + math.log10(math.factorial(max(unexplained, 1))), used


def score_from_log(log_guesses):
    """0 to 4, from the size of the search space alone. Rules cap it afterwards."""
    if log_guesses <= 0:
        return 0
    for limit, score in ((8, 0), (11, 1), (14, 2), (17, 3)):
        if log_guesses < limit:
            return score
    return 4


def score_from_guesses(guesses):
    """The old public name, kept so existing callers keep working."""
    if not guesses:
        return 0
    return score_from_log(math.log10(guesses))
