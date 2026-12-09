"""Put the pieces together: find what the password is made of, price it, and grade it."""

from __future__ import annotations

import math
import re
import unicodedata

from .patterns import (
    all_matches,
    sequence_matches,
    char_classes,
    charset_size,
    has_repeated_run,
    has_sequence,
    has_year,
    normalise,
    ranked_words,
)
from .report import LABELS, Problem, Report, format_time
from .scoring import GUESSES_PER_SECOND, estimate, score_from_log

MAX_LENGTH = 128


def _candidates(password):
    """The forms a common-password list should be asked about.

    Both the plain lowercase form and the symbol-swapped form are tried,
    because the swaps turn digits into letters: password123 normalises to
    passwordl2e, and only the plain form still has digits to strip.
    """
    forms = []
    for base in (normalise(password), password.lower()):
        if base not in forms:
            forms.append(base)
        stripped = re.sub(r"[0-9]+$", "", base)
        if stripped and stripped not in forms:
            forms.append(stripped)
        year = re.match(r"^(.*?)(?:19|20)[0-9]{2}[^a-z]*$", base)
        if year and year.group(1) and year.group(1) not in forms:
            forms.append(year.group(1))
    return forms


def grade(password, common=None, lang="en", personal=None):
    if not isinstance(password, str):
        raise TypeError("password must be a string")
    # Composed and decomposed Arabic grade the same way, as they read the same.
    password = unicodedata.normalize("NFC", password)
    # Harakat and other combining marks add no guessing work. Left in, they would
    # count towards the length and a row of identical marks would trip the repeat
    # rule, which caps a strong password at 1 for characters nobody has to guess.
    if any(unicodedata.category(char) == "Mn" for char in password):
        password = "".join(char for char in password if unicodedata.category(char) != "Mn")
    if len(password) > MAX_LENGTH:
        raise ValueError(f"password is longer than {MAX_LENGTH} characters")

    words = ranked_words(common)
    personal = [token for token in (personal or []) if isinstance(token, str) and len(token) >= 3]
    problems = []
    caps = []
    length = len(password)
    classes = char_classes(password)

    if length == 0:
        problems.append(Problem("length", "There is no password at all.", "لا توجد كلمة مرور.", "blocker"))
        caps.append(0)
    elif length < 8:
        problems.append(
            Problem(
                "length",
                f"Only {length} characters; twelve is the practical minimum.",
                f"{length} حرفاً فقط؛ الحد العملي اثنا عشر حرفاً.",
                "blocker",
            )
        )
        caps.append(0)
    elif length < 12:
        problems.append(
            Problem(
                "length-hint",
                "It clears the minimum, but twelve characters is where guessing stops being practical.",
                "تتجاوز الحد الأدنى، لكن اثني عشر حرفاً هي حيث يصبح التخمين غير عملي.",
                "warning",
            )
        )
    if password and any(form in words for form in _candidates(password)):
        problems.append(
            Problem(
                "common",
                "This is one of the most common passwords, or a common one with digits or symbols swapped in.",
                "هذه من أشهر كلمات المرور، أو واحدة شائعة مع تبديل أرقام أو رموز.",
                "blocker",
            )
        )
        caps.append(0)

    if password and has_repeated_run(password):
        problems.append(
            Problem("repeat", "One character repeats three times in a row.", "حرف واحد مكرر ثلاث مرات متتالية.", "blocker")
        )
        caps.append(1)

    longest_run = max((match.end - match.start for match in sequence_matches(password)), default=0)
    if longest_run >= 4 and longest_run * 2 >= length:
        problems.append(
            Problem(
                "sequence",
                "Most of it walks a counting or keyboard sequence: abc, 123, qwerty.",
                "معظمها تسير في تسلسل عد أو لوحة مفاتيح: abc أو 123 أو qwerty.",
                "blocker",
            )
        )
        caps.append(1)
    elif longest_run >= 3:
        # "student" contains "stu". A short run is worth saying, but it is not a
        # reason to call a whole password weak; the estimate prices it anyway.
        problems.append(
            Problem(
                "sequence-hint",
                "It contains a short run like abc or 123, which is cheap to guess.",
                "تحتوي على تسلسل قصير مثل abc أو 123، وهو سهل التخمين.",
                "warning",
            )
        )

    if length and len(classes) < 3:
        # Advice about capitals is useless to someone typing Arabic, so a password
        # outside ASCII gets the plain version of the same rule.
        outside_ascii = bool(classes & {"arabic", "other_letter", "other_digit", "other_symbol"})
        problems.append(
            Problem(
                "variety",
                "Mix at least three kinds of character: letters, digits, symbols."
                if outside_ascii
                else "Use at least three of: lowercase, capitals, digits, symbols.",
                "اخلط ثلاثة أنواع على الأقل من المحارف: حروف وأرقام ورموز."
                if outside_ascii
                else "استخدم ثلاثة على الأقل من: حروف صغيرة، حروف كبيرة، أرقام، رموز.",
                "warning",
            )
        )

    if password and has_year(password):
        problems.append(
            Problem("year", "It contains a year, which an attacker tries first.", "تحتوي على سنة، والمهاجم يجربها أولاً.", "warning")
        )

    matches = all_matches(password, words, personal) if password else []
    if personal and password:
        hits = [match for match in matches if match.kind == "personal"]
        if hits:
            problems.append(
                Problem(
                    "personal",
                    "It contains your own name or email, which anyone who knows you tries first.",
                    "تحتوي على اسمك أو بريدك، وأي شخص يعرفك يجربها أولاً.",
                    "blocker",
                )
            )

    log_guesses, used = estimate(password, matches) if password else (0.0, [])
    if not password:
        guesses = 0.0
    elif log_guesses > 30:
        guesses = float("inf")
    else:
        guesses = 10.0 ** log_guesses
    seconds = guesses / GUESSES_PER_SECOND if guesses else 0.0

    score = score_from_log(log_guesses)
    for cap in caps:
        score = min(score, cap)
    score = max(0, min(4, score))

    label_en, label_ar = LABELS[score]
    return Report(
        score=score,
        label_en=label_en,
        label_ar=label_ar,
        problems=problems,
        guesses=guesses,
        crack_time_en=format_time(seconds, "en"),
        crack_time_ar=format_time(seconds, "ar"),
        length=length,
        charset=charset_size(classes) if length else 0,
        pieces=[
            {"kind": match.kind, "token": match.token, "guesses": match.guesses}
            for match in used
            if match.kind != "bruteforce"
        ],
    )
