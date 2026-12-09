"""The pieces a password is made of.

A password is not one thing, it is a string of small things: a dictionary word,
a year, a keyboard run, a repeat, and a few characters nobody can guess. This
module finds those pieces and says what each one would cost an attacker to try.
"""

from __future__ import annotations

import math
import os
import re
import unicodedata
from dataclasses import dataclass

HERE = os.path.dirname(os.path.abspath(__file__))
COMMON_PATH = os.path.join(os.path.dirname(HERE), "data", "common_passwords.txt")

LEET = {
    "@": "a", "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t",
    "$": "s", "!": "i", "8": "b", "2": "z", "9": "g", "6": "b", "+": "t",
}
_SEQUENCES = (
    "abcdefghijklmnopqrstuvwxyz",
    "0123456789",
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    # The Arabic keyboard rows: an Arabic speaker's "qwerty" is these.
    "ضصثقفغعهخحجد",
    "شسيبلاتنمك",
    "ئءؤرلاىةوزظ",
)
_YEAR = re.compile(r"(19|20)[0-9]{2}")
_REVERSED_SEQUENCES = tuple(sequence[::-1] for sequence in _SEQUENCES)
SEQUENCES = _SEQUENCES


class RankedWords(frozenset):
    """A word set that remembers each word's rank, so 123456 can cost less than cairo123."""

    __slots__ = ("ranks",)

    def __new__(cls, words, ranks):
        self = super().__new__(cls, words)
        self.ranks = ranks
        return self

    def rank_of(self, word):
        return self.ranks.get(word)


@dataclass(frozen=True)
class Match:
    start: int
    end: int
    kind: str
    token: str
    guesses: float
    code: str = ""
    detail: str = ""


def load_common_passwords(path=COMMON_PATH):
    """Load the list in file order: earlier lines are more common, so cheaper to guess."""
    ranks = {}
    with open(path, encoding="utf-8") as handle:
        for line in handle:
            word = line.strip().lower()
            if word and not word.startswith("#") and word not in ranks:
                ranks[word] = len(ranks) + 1
    return RankedWords(ranks.keys(), ranks)


FALLBACK_WORDS = (
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "123123", "baseball", "abc123", "football",
    "monkey", "letmein", "shadow", "master", "666666", "qwertyuiop", "123321",
    "mustang", "1234567890", "michael", "654321", "superman", "1qaz2wsx",
    "7777777", "121212", "000000", "iloveyou", "admin", "welcome", "cairo",
    "egypt", "ahmed", "mohamed",
)


def fallback_words():
    """A short list to grade with when the data file is missing, so the tool still runs."""
    ranks = {word: index + 1 for index, word in enumerate(FALLBACK_WORDS)}
    return RankedWords(ranks.keys(), ranks)


def ranked_words(common=None):
    """Accept the public word set (or a plain iterable) and return one with ranks."""
    if common is None:
        try:
            return load_common_passwords()
        except OSError:
            return fallback_words()
    if isinstance(common, RankedWords):
        return common
    words = list(common)
    return RankedWords(words, {word: index + 1 for index, word in enumerate(words)})


def normalise(password):
    """Lowercase and undo the usual symbol swaps, so P@ssw0rd reads as password."""
    return password.lower().translate(str.maketrans(LEET))


# How many characters an attacker would have to try for each kind of character.
# A password written in Arabic is not drawn from the 33 ASCII symbols: it is drawn
# from an alphabet of its own, and pricing it as symbols understates it badly.
POOL_SIZES = {
    "lower": 26,
    "upper": 26,
    "digit": 10,
    "symbol": 33,
    "arabic": 36,
    "other_letter": 100,
    "other_digit": 10,
    "other_symbol": 200,
}

ARABIC_RANGES = ((0x0600, 0x06FF), (0x0750, 0x077F), (0x0870, 0x089F), (0x08A0, 0x08FF), (0xFB50, 0xFDFF), (0xFE70, 0xFEFF))


def is_arabic_letter(char):
    code = ord(char)
    return any(low <= code <= high for low, high in ARABIC_RANGES)


def char_classes(password):
    """The kinds of character in the password, by the pool each one is drawn from."""
    found = set()
    for char in password:
        code = ord(char)
        if code < 128:
            if char.islower():
                found.add("lower")
            elif char.isupper():
                found.add("upper")
            elif char.isdigit():
                found.add("digit")
            elif not char.isspace():
                found.add("symbol")
            continue
        category = unicodedata.category(char)
        if category == "Mn":
            # Harakat and other combining marks add no guessing work; counting them
            # as symbols would hand out a bigger score for free.
            continue
        if category.startswith("L"):
            found.add("arabic" if is_arabic_letter(char) else "other_letter")
        elif category.startswith("N"):
            found.add("other_digit")
        else:
            found.add("other_symbol")
    return found


def charset_size(classes):
    return sum(POOL_SIZES.get(name, 0) for name in classes) or 1


def has_repeated_run(password, run=3):
    for start in range(len(password) - run + 1):
        if len(set(password[start:start + run])) == 1:
            return True
    return False


def _counting_run(chunk):
    """abc, 123 and their reverses. Only ASCII: consecutive Arabic letters are not a run."""
    codes = [ord(char) for char in chunk]
    if any(code < 32 or code > 126 for code in codes):
        return False
    if all(b - a == 1 for a, b in zip(codes, codes[1:])):
        return True
    return all(a - b == 1 for a, b in zip(codes, codes[1:]))


def has_sequence(password, span=3):
    low = password.lower()
    for start in range(len(low) - span + 1):
        chunk = low[start:start + span]
        if _is_keyboard_run(chunk):
            return True
        if _counting_run(chunk):
            return True
    return False


def has_year(password):
    return _YEAR.search(password) is not None


def bruteforce_guesses(span):
    """Guesses for a random stretch, clamped so a long one cannot overflow."""
    if not span:
        return 1.0
    log_guesses = len(span) * math.log10(charset_size(char_classes(span)))
    return 10.0 ** min(log_guesses, 300.0)


def _forms(token):
    """The dictionary forms of a token, with the multiplier for each disguise."""
    low = token.lower()
    de_leeted = low.translate(str.maketrans(LEET))
    forms = [(low, 1.0)]
    if de_leeted != low:
        forms.append((de_leeted, 2.0))
    forms.append((low[::-1], 2.0))
    if de_leeted != low:
        forms.append((de_leeted[::-1], 4.0))
    return forms


def dictionary_matches(password, words, personal=()):
    """Every span of the password that is a known word, a name, or one wearing a disguise."""
    matches = []
    lowered = password.lower()
    personal_ranks = {token.lower(): index + 1 for index, token in enumerate(personal) if token}
    for start in range(len(password)):
        for end in range(start + 3, len(password) + 1):
            span = password[start:end]
            case_cost = 2.0 if any(char.isupper() for char in span[1:]) else 1.0
            best = None
            for form, disguise in _forms(span):
                rank = personal_ranks.get(form)
                if rank is not None:
                    guesses = rank * 10.0 * disguise * case_cost
                    candidate = Match(start, end, "personal", span, guesses, "personal", form)
                else:
                    rank = words.rank_of(form)
                    if rank is None:
                        continue
                    guesses = rank * disguise * case_cost
                    candidate = Match(start, end, "dictionary", span, guesses, "", form)
                if best is None or candidate.guesses < best.guesses:
                    best = candidate
            if best is not None:
                matches.append(best)
    return matches


def sequence_matches(password):
    """abc, 123, qwerty and their reverses, as maximal runs."""
    matches = []
    low = password.lower()
    start = 0
    while start < len(low) - 2:
        end = start + 3
        while end < len(low) and _is_run(low[start:end + 1]):
            end += 1
        if _is_run(low[start:end]):
            span = password[start:end]
            matches.append(Match(start, end, "sequence", span, 10.0 * len(span), "sequence", span))
            start = end
        else:
            start += 1
    return matches


def _is_keyboard_run(chunk):
    """A stretch of a keyboard row, in either direction: qwer, rewq."""
    return any(chunk in sequence for sequence in _SEQUENCES) or any(
        chunk in sequence for sequence in _REVERSED_SEQUENCES
    )


def _is_run(chunk):
    if _is_keyboard_run(chunk):
        return True
    return _counting_run(chunk.lower())


def repeat_matches(password):
    """aaaa, ababab: the whole span is one small unit repeated."""
    matches = []
    length = len(password)
    for start in range(length):
        for unit in range(1, min(32, (length - start) // 2) + 1):
            end = start + unit
            while end + unit <= length and password[end:end + unit] == password[start:start + unit]:
                end += unit
                span = password[start:end]
                if len(span) >= 3:
                    unit_cost = bruteforce_guesses(password[start:start + unit])
                    matches.append(
                        Match(start, end, "repeat", span, unit_cost * (len(span) // unit), "repeat", span)
                    )
    return matches


def date_matches(password):
    """Years and short date shapes, which an attacker tries first."""
    matches = []
    for hit in _YEAR.finditer(password):
        matches.append(
            Match(hit.start(), hit.end(), "date", hit.group(0), 5000.0, "year", hit.group(0))
        )
    for start in range(len(password)):
        for end in range(start + 4, min(len(password), start + 8) + 1):
            span = password[start:end]
            if re.fullmatch(r"[0-9]{1,2}[/\-._][0-9]{1,2}[/\-._][0-9]{2,4}", span):
                matches.append(Match(start, end, "date", span, 36500.0, "year", span))
    return matches


def all_matches(password, words, personal=()):
    matches = []
    matches.extend(dictionary_matches(password, words, personal))
    matches.extend(sequence_matches(password))
    matches.extend(repeat_matches(password))
    matches.extend(date_matches(password))
    return matches
