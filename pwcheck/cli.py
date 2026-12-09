"""The command line: grade one password, or audit a list of them."""

from __future__ import annotations

import csv
import json
import sys

from .engine import MAX_LENGTH, grade
from .report import render

USAGE = """Grade a password by the rules it fails, or audit a list of accounts.

  echo -n 'your password' | python password_strength.py [--json] [--lang ar|en]
  python password_strength.py                (asks without echoing)

  --json                  print the full report as JSON
  --lang ar|en            language of the sentences (default en)
  --min-score N           exit 1 when the password scores below N, for a form gate
  --personal a,b,c        words an attacker would try on this person: name, email, city
  --wordlist FILE         grade against a bigger list of passwords, one per line,
                          earlier lines counted as more common (a rockyou export works)
  --audit accounts.csv    grade every account in a CSV and print a ranked summary,
                          worst first. Passwords are never printed.

The password is read from standard input or typed at the prompt. It is never
taken as a command-line argument, where other users can read it in the process
list, and it is never written anywhere.
"""

USERNAME_HEADERS = {"user", "username", "user_name", "login", "email", "e-mail", "account", "mail"}
PASSWORD_HEADERS = {"password", "pass", "passwd", "pwd", "secret"}


def _fail(message, code=2):
    print(message, file=sys.stderr)
    return code


def _load_wordlist(path):
    from .patterns import RankedWords

    ranks = {}
    with open(path, encoding="utf-8", errors="replace") as handle:
        for line in handle:
            word = line.strip().lower()
            if word and not word.startswith("#") and word not in ranks:
                ranks[word] = len(ranks) + 1
    return RankedWords(ranks.keys(), ranks)


def _read_password():
    if sys.stdin.isatty():
        import getpass

        return getpass.getpass("Password (not shown, not saved): ")
    raw = sys.stdin.buffer.readline()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError("the input is not valid UTF-8; pass the password as UTF-8 text")
    return text.rstrip("\r\n")


def _columns(header):
    lower = [cell.strip().lower() for cell in header]
    user = next((index for index, cell in enumerate(lower) if cell in USERNAME_HEADERS), None)
    password = next((index for index, cell in enumerate(lower) if cell in PASSWORD_HEADERS), None)
    if user is None and password is None:
        return 0, 1, True
    return user, password, False


def _audit(path, lang, personal, as_json):
    try:
        with open(path, encoding="utf-8", newline="") as handle:
            rows = list(csv.reader(handle))
    except OSError as error:
        return _fail(f"cannot read {path}: {error.strerror}")

    if not rows:
        return _fail(f"{path} is empty")

    user_index, password_index, headerless = _columns(rows[0])
    if password_index is None:
        looked_for = ", ".join(sorted(PASSWORD_HEADERS))
        return _fail(
            f"{path}: the first row looks like a header but has no password column "
            f"(looked for: {looked_for})"
        )
    body = rows if headerless else rows[1:]
    accounts = []
    skipped = 0
    for row in body:
        widest = max(index for index in (user_index, password_index) if index is not None)
        if len(row) <= widest:
            skipped += 1
            continue
        account = row[user_index].strip() if user_index is not None else ""
        password = row[password_index]
        if not password:
            skipped += 1
            continue
        if not account:
            account = f"row {len(accounts) + skipped + 1}"
        try:
            report = grade(password, lang=lang, personal=personal + [account.split("@")[0]])
        except ValueError:
            skipped += 1
            continue
        accounts.append(
            {
                "account": account,
                "score": report.score,
                "label": report.label_ar if lang == "ar" else report.label_en,
                "codes": [problem.code for problem in report.problems],
                "crack_time": report.crack_time_ar if lang == "ar" else report.crack_time_en,
            }
        )

    accounts.sort(key=lambda item: (item["score"], item["account"]))
    if as_json:
        print(json.dumps({"accounts": accounts, "skipped": skipped}, ensure_ascii=False, indent=2))
        return 0

    arabic = lang == "ar"
    print(f"accounts graded: {len(accounts)}, rows skipped: {skipped}" if not arabic else f"الحسابات: {len(accounts)}، الصفوف المتجاهلة: {skipped}")
    print()
    header = ("الحساب", "الدرجة", "التقييم", "ما يجب تغييره") if arabic else ("account", "score", "rating", "what to change")
    print("{:<34} {:<6} {:<12} {}".format(*header))
    for item in accounts:
        print(
            "{:<34} {:<6} {:<12} {}".format(
                item["account"][:33], f"{item['score']}/4", item["label"], ", ".join(item["codes"]) or "-"
            )
        )
    return 0


def main(argv=None):
    args = list(sys.argv[1:] if argv is None else argv)
    lang, as_json, min_score, audit, personal, wordlist = "en", False, None, None, [], None
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--json":
            as_json = True
        elif arg == "--lang":
            index += 1
            lang = args[index] if index < len(args) else ""
        elif arg == "--min-score":
            index += 1
            try:
                min_score = int(args[index])
            except (IndexError, ValueError):
                return _fail("--min-score takes a number from 0 to 4")
        elif arg == "--personal":
            index += 1
            if index >= len(args):
                return _fail("--personal takes a comma-separated list of words")
            personal = [word.strip() for word in args[index].split(",") if word.strip()]
        elif arg == "--wordlist":
            index += 1
            wordlist = args[index] if index < len(args) else None
            if not wordlist:
                return _fail("--wordlist takes a file")
        elif arg == "--audit":
            index += 1
            audit = args[index] if index < len(args) else None
            if not audit:
                return _fail("--audit takes a CSV file")
        elif arg in ("-h", "--help"):
            print(USAGE)
            return 0
        elif arg.startswith("-"):
            return _fail(f"unknown option {arg}. Run with --help to see the options.")
        else:
            return _fail(
                "Passwords are not taken on the command line: other users can read them "
                "in the process list. Pipe the password on standard input instead, for "
                "example: echo -n 'secret' | python password_strength.py"
            )
        index += 1

    if lang not in ("en", "ar"):
        return _fail("--lang takes en or ar")

    if audit:
        return _audit(audit, lang, personal, as_json)

    words = None
    if wordlist:
        try:
            words = _load_wordlist(wordlist)
        except OSError as error:
            return _fail(f"cannot read {wordlist}: {error.strerror}")

    try:
        password = _read_password()
        report = grade(password, common=words, lang=lang, personal=personal)
    except ValueError as error:
        return _fail(str(error))

    if as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(render(report, lang))
    if min_score is not None and report.score < min_score:
        return 1
    return 0
