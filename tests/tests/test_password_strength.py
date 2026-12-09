"""Tests for the password grader.

Run them with:  python -m unittest discover -s tests -v
"""

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from password_strength import (  # noqa: E402
    char_classes,
    charset_size,
    grade,
    has_repeated_run,
    has_sequence,
    load_common_passwords,
    normalise,
)

COMMON = load_common_passwords()
STRONG = "Tq7#vLm2!xR9p"


def codes(report):
    return {problem.code for problem in report.problems}


class CommonPasswordTests(unittest.TestCase):
    def test_plain_common_password_scores_zero(self):
        report = grade("password", COMMON)
        self.assertEqual(report.score, 0)
        self.assertIn("common", codes(report))

    def test_symbol_swaps_do_not_hide_a_common_password(self):
        self.assertIn("common", codes(grade("P@ssw0rd", COMMON)))

    def test_trailing_digits_do_not_hide_a_common_password(self):
        self.assertIn("common", codes(grade("password123", COMMON)))

    def test_a_year_on_the_end_does_not_hide_a_common_password(self):
        self.assertIn("common", codes(grade("cairo2026", COMMON)))

    def test_a_rare_password_is_not_called_common(self):
        self.assertNotIn("common", codes(grade("Tram7!nile", COMMON)))

    def test_normalise_undoes_the_usual_swaps(self):
        self.assertEqual(normalise("P@ssw0rd"), "password")


class ShapeTests(unittest.TestCase):
    def test_repeated_characters_are_caught(self):
        self.assertTrue(has_repeated_run("aaabbb"))
        self.assertFalse(has_repeated_run("aabb"))
        self.assertIn("repeat", codes(grade("aaaaaaaaaa", COMMON)))

    def test_sequences_are_caught(self):
        for password in ("abcdefghij", "1234567890", "qwertyuiop", "zyxwvuts"):
            with self.subTest(password=password):
                self.assertTrue(has_sequence(password))
                self.assertIn("sequence", codes(grade(password, COMMON)))

    def test_ordinary_words_are_not_called_sequences(self):
        self.assertFalse(has_sequence("harbour"))
        self.assertFalse(has_sequence("nile!Delta"))

    def test_short_password_is_blocked(self):
        report = grade("Tq7#", COMMON)
        self.assertEqual(report.score, 0)
        self.assertIn("length", codes(report))

    def test_empty_password_is_reported_not_crashed(self):
        report = grade("", COMMON)
        self.assertEqual(report.score, 0)
        self.assertEqual(report.guesses, 0.0)
        self.assertIn("length", codes(report))

    def test_character_classes_are_counted(self):
        self.assertEqual(char_classes("aZ9!"), {"lower", "upper", "digit", "symbol"})
        self.assertEqual(charset_size(char_classes("aZ9!")), 95)


class ScoringTests(unittest.TestCase):
    def test_a_strong_password_clears_the_bar(self):
        report = grade(STRONG, COMMON)
        self.assertGreaterEqual(report.score, 3)
        self.assertEqual(report.problems, [])

    def test_adding_a_character_never_lowers_the_score(self):
        for base in ("harbour", "Tram7line", "nile!Delta", "Cairo2026"):
            for extra in ("Z", "9", "#", "q"):
                with self.subTest(base=base, extra=extra):
                    self.assertGreaterEqual(
                        grade(base + extra, COMMON).score, grade(base, COMMON).score
                    )

    def test_labels_are_translated(self):
        for password in ("", "password", "harbour", "Tram7line", STRONG):
            report = grade(password, COMMON)
            self.assertTrue(report.label_en)
            self.assertTrue(report.label_ar)
            self.assertNotEqual(report.label_en, report.label_ar)

    def test_every_problem_carries_arabic(self):
        report = grade("password", COMMON)
        self.assertTrue(report.problems)
        for problem in report.problems:
            self.assertTrue(problem.ar)
            self.assertNotEqual(problem.ar, problem.en)

    def test_score_and_crack_time_tell_the_same_story(self):
        for password in ("password", "harbour", "Tram7!nile", "Cairo2026", STRONG, "aaaaaaaaaa"):
            with self.subTest(password=password):
                report = grade(password, COMMON)
                if report.score >= 3:
                    self.assertNotIn("second", report.crack_time_en.split()[0])
                    self.assertNotIn("less than a second", report.crack_time_en)

    def test_it_never_says_weak_with_nothing_to_change(self):
        for password in ("harbour", "Tram7!nile", "Cairo2026", "nile!Delta", "password123"):
            with self.subTest(password=password):
                report = grade(password, COMMON)
                if report.score < 3:
                    self.assertTrue(report.problems, "a low score must come with advice")

    def test_crack_time_is_a_readable_sentence(self):
        self.assertEqual(grade("password", COMMON).crack_time_en, "less than a second")
        self.assertNotEqual(grade(STRONG, COMMON).crack_time_en, "less than a second")
        self.assertTrue(grade(STRONG, COMMON).crack_time_ar)

    def test_report_is_json_ready(self):
        data = grade(STRONG, COMMON).to_dict()
        self.assertEqual(data["score"], grade(STRONG, COMMON).score)
        self.assertIsInstance(json.dumps(data), str)


class EngineTests(unittest.TestCase):
    def test_a_word_plus_a_year_is_priced_as_word_plus_year(self):
        report = grade("Harbour2026!", COMMON)
        self.assertLess(report.guesses, float(charset_size(char_classes("Harbour2026!")) ** 12))

    def test_a_name_the_person_brought_is_caught(self):
        report = grade("hamza2026!", COMMON, personal=["hamza", "hamzaahmedhamed321"])
        self.assertIn("personal", codes(report))
        self.assertLessEqual(report.score, 1)

    def test_the_same_password_without_personal_context_is_not_called_personal(self):
        self.assertNotIn("personal", codes(grade("hamza2026!", COMMON)))

    def test_pieces_are_reported(self):
        report = grade("Harbour2026!", COMMON)
        self.assertTrue(report.pieces)
        self.assertTrue(all("kind" in piece for piece in report.pieces))

    def test_a_password_longer_than_the_limit_is_refused(self):
        with self.assertRaises(ValueError):
            grade("x" * 200, COMMON)

    def test_a_missing_word_list_falls_back_instead_of_crashing(self):
        from pwcheck.patterns import fallback_words

        report = grade("password", fallback_words())
        self.assertEqual(report.score, 0)


class CommandLineTests(unittest.TestCase):
    def run_cli(self, args, stdin=""):
        return subprocess.run(
            [sys.executable, str(ROOT / "password_strength.py"), *args],
            input=stdin,
            capture_output=True,
            text=True,
            timeout=60,
        )

    def test_json_output_parses(self):
        done = self.run_cli(["--json"], stdin="password\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        data = json.loads(done.stdout)
        self.assertEqual(data["score"], 0)
        self.assertEqual(data["length"], 8)

    def test_password_never_appears_in_the_output(self):
        done = self.run_cli(["--json"], stdin=STRONG + "\n")
        self.assertNotIn(STRONG, done.stdout + done.stderr)

    def test_arabic_output_is_arabic(self):
        done = self.run_cli(["--lang", "ar"], stdin="password\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("شائعة", done.stdout)

    def test_min_score_gate_fails_a_weak_password(self):
        self.assertEqual(self.run_cli(["--min-score", "3"], stdin="harbour\n").returncode, 1)
        self.assertEqual(self.run_cli(["--min-score", "3"], stdin=STRONG + "\n").returncode, 0)

    def test_password_on_the_command_line_is_refused(self):
        done = self.run_cli(["hunter2"])
        self.assertEqual(done.returncode, 2)
        self.assertNotIn("hunter2", done.stdout)

    def test_bad_language_is_refused(self):
        self.assertEqual(self.run_cli(["--lang", "fr"], stdin="x\n").returncode, 2)

    def test_personal_words_change_the_verdict(self):
        plain = json.loads(self.run_cli(["--json"], stdin="hamza2026!\n").stdout)
        personal = json.loads(
            self.run_cli(["--json", "--personal", "hamza,ahmed"], stdin="hamza2026!\n").stdout
        )
        self.assertLessEqual(personal["score"], plain["score"])
        self.assertIn("personal", [problem["code"] for problem in personal["problems"]])

    def test_audit_ranks_accounts_and_never_prints_passwords(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "accounts.csv"
            path.write_text(
                "username,password\n"
                "hamza@example.com,password\n"
                "sara@example.com,Tq7#vLm2!xR9p\n"
                "broken-row\n",
                encoding="utf-8",
            )
            done = self.run_cli(["--audit", str(path), "--json"])
            self.assertEqual(done.returncode, 0, done.stderr)
            data = json.loads(done.stdout)
            self.assertEqual(len(data["accounts"]), 2)
            self.assertEqual(data["skipped"], 1)
            self.assertEqual(data["accounts"][0]["account"], "hamza@example.com")
            self.assertNotIn("Tq7#vLm2!xR9p", done.stdout)
            self.assertNotIn("password", done.stdout.replace("password\\n", ""))

    def test_a_missing_audit_file_is_reported_not_crashed(self):
        done = self.run_cli(["--audit", "/nope/missing.csv"])
        self.assertEqual(done.returncode, 2)
        self.assertIn("cannot read", done.stderr)

    def test_a_wordlist_can_be_supplied(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "words.txt"
            path.write_text("harbour\ncairo\n", encoding="utf-8")
            flagged = self.run_cli(["--json", "--wordlist", str(path)], stdin="harbour2026\n")
            self.assertEqual(flagged.returncode, 0, flagged.stderr)
            self.assertIn("dictionary", json.dumps(json.loads(flagged.stdout)["pieces"]))


class ParityTests(unittest.TestCase):
    """The browser version must grade exactly like the command line."""

    def test_python_and_javascript_agree(self):
        if shutil.which("node") is None:
            self.skipTest("node is not installed here")
        passwords = [
            "password", "P@ssw0rd", "password123", "qwerty123456", "aaaaaaaaaa",
            "abcdefghij", "Tram7!nile", "Cairo2026", "Harbour2026!",
            "Tq7#vLm2!xR9p", "correct-horse-battery-staple", "nile!Delta9", "",
            "كلمةالمرور", "كلمة المرور", "كلمةالمرورالطويلةجدا١٢٣٤٥", "مصر2026",
            "student123", "harbour2026", "firstpower", "a" * 120 + "T7!x",
        ]
        script = (
            "const s=require('./docs/strength.js');const C=require('./docs/common-passwords.js');"
            "const out={};"
            + "".join(
                f"out[{json.dumps(pw)}]=s.grade({json.dumps(pw)},'en',C).score;"
                for pw in passwords
            )
            + "console.log(JSON.stringify(out));"
        )
        done = subprocess.run(
            ["node", "-e", script], cwd=str(ROOT), capture_output=True, text=True, timeout=120
        )
        self.assertEqual(done.returncode, 0, done.stderr)
        browser = json.loads(done.stdout)
        for password in passwords:
            with self.subTest(password=password):
                self.assertEqual(browser[password], grade(password, COMMON).score)


class NonAsciiTests(unittest.TestCase):
    """Arabic and other non-ASCII passwords are priced by their own alphabet."""

    def test_arabic_letters_get_their_own_pool(self):
        self.assertEqual(char_classes("كلمةالمرور"), {"arabic"})
        self.assertEqual(charset_size({"arabic"}), 36)

    def test_arabic_letters_are_not_a_counting_sequence(self):
        # ك ل م are consecutive code points, which is not a keyboard or counting run.
        self.assertFalse(has_sequence("كلمةالمرور"))
        self.assertFalse(has_sequence("كلم"))

    def test_the_arabic_word_for_password_is_common(self):
        report = grade("كلمةالمرور", COMMON)
        self.assertEqual(report.score, 0)
        self.assertIn("common", codes(report))

    def test_arabic_password_gets_advice_that_makes_sense_in_arabic(self):
        report = grade("كلمةالمرور", COMMON, lang="ar")
        variety = [problem for problem in report.problems if problem.code == "variety"][0]
        self.assertIn("حروف", variety.ar)
        self.assertNotIn("حروف كبيرة", variety.ar)

    def test_emoji_are_priced_and_do_not_crash(self):
        self.assertEqual(char_classes("🐍"), {"other_symbol"})
        report = grade("🐍🐍🐍🐍🐍🐍🐍🐍", COMMON)
        self.assertGreaterEqual(report.score, 0)
        self.assertEqual(report.charset, 200)


class ArgumentTests(unittest.TestCase):
    def run_cli(self, args, stdin=""):
        return subprocess.run(
            [sys.executable, str(ROOT / "password_strength.py")] + args,
            input=stdin,
            capture_output=True,
            text=True,
        )

    def test_an_unknown_option_is_named(self):
        done = self.run_cli(["--jsn"], "harbour\n")
        self.assertEqual(done.returncode, 2)
        self.assertIn("unknown option --jsn", done.stderr)

    def test_a_password_in_the_argument_list_is_refused(self):
        done = self.run_cli(["harbour"])
        self.assertEqual(done.returncode, 2)
        self.assertIn("standard input", done.stderr)

    def test_json_output_is_parseable_and_holds_no_password(self):
        done = self.run_cli(["--json"], "Tram7!nile\n")
        self.assertEqual(done.returncode, 0)
        self.assertNotIn("Tram7!nile", done.stdout)
        self.assertIn("score", json.loads(done.stdout))



class CombiningMarkTests(unittest.TestCase):
    """Harakat are invisible and cost an attacker nothing, so they must not be graded."""

    def test_repeated_harakat_do_not_cap_a_strong_password(self):
        strong = "Tq7#Lm9$wR"
        plain = grade(strong)
        marked = grade(strong + "\u064e" * 10)
        self.assertEqual(plain.score, 4)
        self.assertEqual(marked.score, plain.score)
        self.assertEqual(marked.length, plain.length)

    def test_a_password_of_marks_alone_is_an_empty_password(self):
        self.assertEqual(grade("\u064e" * 5).score, 0)


class ReversedSequenceTests(unittest.TestCase):
    def test_a_reversed_keyboard_row_is_a_sequence(self):
        from pwcheck.patterns import has_sequence

        self.assertTrue(has_sequence("poiuytrewq"))
        self.assertTrue(has_sequence("qwertyuiop"))
        self.assertEqual(grade("poiuytrewq").score, grade("qwertyuiop").score)

    def test_arabic_extended_letters_use_the_arabic_pool(self):
        self.assertIn("arabic", char_classes("\u08a0"))


class AuditHeaderTests(unittest.TestCase):
    def run_cli(self, args, stdin=""):
        return subprocess.run(
            [sys.executable, str(ROOT / "password_strength.py")] + args,
            input=stdin,
            capture_output=True,
            text=True,
        )

    def test_a_header_with_no_password_column_is_reported_not_crashed(self):
        with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False, encoding="utf-8") as handle:
            handle.write("user,notes\nahmed,x\n")
            path = handle.name
        try:
            done = self.run_cli(["--audit", path])
        finally:
            Path(path).unlink()
        self.assertEqual(done.returncode, 2)
        self.assertIn("password column", done.stderr)
        self.assertNotIn("Traceback", done.stderr)


if __name__ == "__main__":
    unittest.main()
