# Password strength checker

Turns a password into the exact rules it fails, in Arabic and English, with a plain sentence about how long it would take to guess.

**One idea:** a password is not one thing, it is a string of small things, and an attacker guesses the cheapest way to split it. Find the pieces (a dictionary word, a year, a keyboard run, a few random characters), price each piece, keep the cheapest split, and the score falls out of that number instead of being a rule of thumb. That is why "Harbour2026!" is not 95 to the power of 13: it is a word, a year and a symbol, and it is worth a few hours.

**Where it would be used for real:** signup and password-reset forms, and IT onboarding checks, where the person needs one specific instruction they can act on right now, and an auditor needs to grade a whole account list without ever seeing the passwords.

## The problem

People do not choose weak passwords because they want weak passwords. They choose `P@ssw0rd` because it looks clever, and it is defeated in under a second by a list that already contains it. A meter that only says "weak" gives them nothing to change. This one names the failing rule and says what to do about it.

It also refuses to be fooled by the usual tricks:

- `P@ssw0rd` is read as `password` and caught as common
- `password123` and `cairo2026` are caught as common passwords with digits or a year on the end
- `aaaaaaaaaa` is caught as a repeated run
- `qwertyuiop` and `1234567890` are caught as sequences
- `كلمةالمرور` (the Arabic word for "password") is caught as common, not treated as eleven exotic characters

## Use it

```bash
# from standard input, never from the command line
echo -n 'your password' | python password_strength.py

# machine readable: score, crack time, the problems, and the pieces it was split into
echo -n 'your password' | python password_strength.py --json

# in Arabic
echo -n 'your password' | python password_strength.py --lang ar

# as a gate in a form: exit code 1 when the password scores below 3
echo -n 'your password' | python password_strength.py --min-score 3

# words an attacker would try on this person, because they know the name already
echo -n 'hamza2026!' | python password_strength.py --personal hamza,hamza@example.com,cairo

# grade against a bigger list, one per line, earlier lines counted as more common
echo -n 'letmein42' | python password_strength.py --wordlist rockyou.txt

# audit a whole account list, worst first, passwords never printed
python password_strength.py --audit accounts.csv
python password_strength.py --audit accounts.csv --json
```

Run it with no input and it asks at the prompt without echoing. A password passed as a command-line argument is refused: other users on the machine can read it in the process list.

Output, for `password`:

```
Score: 0/4 (very weak)
Time to guess: less than a second at ten billion guesses a second
What to change:
  - This is one of the most common passwords, or a common one with digits or symbols swapped in.
  - Use at least three of: lowercase, capitals, digits, symbols.
```

`--audit` reads a CSV with a username and a password column (any of `user`, `username`, `login`, `email`, `account` and `password`, `pass`, `passwd`, `pwd`, `secret`; a file with no header is read as the first two columns), grades every row, and prints them worst first with the failing rules. Each username is also tried as a personal word against its own password, so `ahmed` with `ahmed1988` is caught as both common and personal. Rows it cannot grade are counted, not silently dropped.

## How it grades

1. Find every piece in the password: dictionary words and names in their leet and reversed forms, repeats, sequences, years and short dates.
2. Price each piece in guesses. A word costs its rank in the list (so `123456` is cheaper than `cairo123`), a repeat costs its unit repeated, a year costs 5000, a random character costs the size of the character pool.
3. Search every way of splitting the password and keep the cheapest, because that is how an attacker works. Each unexplained stretch adds a guess about where the next piece starts.
4. Score from the size of that search space, then let the rules that mean "someone will get this" put a ceiling on it.

| Code | What it catches | Effect |
| --- | --- | --- |
| `length` | under 8 characters, or empty | caps the score at 0 |
| `common` | on the common list, including after `@ 0 1 3 4 5 7 $ ! 8` swaps, a trailing year, or in Arabic | caps at 0 |
| `personal` | contains a word you passed with `--personal`, or the account name in `--audit` | caps at 0 |
| `repeat` | one character or one short unit repeated (`aaaaaa`, `ababab`) | caps at 1 |
| `sequence` | `abc`, `123`, `qwerty` and their reverses, as maximal runs | caps at 1 |
| `length-hint` | under 12 characters | advice only |
| `variety` | fewer than three kinds of character | advice only |
| `year` | any `19xx` or `20xx` | advice only |

Score 0 to 4: 0 very weak, 1 weak, 2 fair, 3 strong, 4 very strong. The advice rules no longer cap the score: a twelve-character passphrase of unrelated words is genuinely strong even without a capital and a digit, and the old version was wrong to say otherwise.

`--json` also returns `pieces`: the split it settled on, with each piece and what it cost. That is the part a reviewer can argue with.

## Arabic and other scripts

A password written in Arabic is drawn from an Arabic alphabet, not from 33 ASCII symbols:

- Arabic letters are priced as their own pool of 36 characters, Arabic-Indic digits as digits, other scripts and emoji as their own pools.
- Harakat and other combining marks are ignored: they add no guessing work, so a row of them neither lengthens the password nor trips the repeat rule that caps a score at 1.
- Consecutive Arabic letters are no longer mistaken for a counting sequence. `ك ل م` are consecutive code points, which is not a keyboard run, and the old version warned about it.
- The advice drops "use capitals" for a password that has no case, and says "mix letters, digits and symbols" instead.
- The common list carries Arabic-script entries: the Arabic word for password, common names, and Egyptian cities.

## Tests

```bash
python -m unittest discover -s tests -v      # 50 tests, standard library only
node tests/test_strength_js.js               # 51 checks, the browser version
```

The tests cover the tricks above, the empty and short cases, the length cap, invalid UTF-8, that repeated harakat do not change the score, that a reversed keyboard row is still a sequence, that a CSV header naming a username column but no password column is reported instead of crashing, every problem carrying both languages, that adding a character never lowers the score, that the password never appears in the output, the form-gate exit code, the audit CSV including a headerless one, the Arabic cases above, and that a password typed as an argument or an unknown option is refused with the right message. One test runs node and asserts the browser engine scores fourteen passwords exactly as Python does.

## Package layout

```
password_strength.py   the old entry point, still works: re-exports the public names
pwcheck/patterns.py    what a password is made of: words, repeats, runs, years, pools
pwcheck/scoring.py     the search over every split, and the score from it
pwcheck/report.py      the Report and Problem objects and the sentences
pwcheck/engine.py      grade(): rules, caps, and the report
pwcheck/cli.py         arguments, stdin, --audit, and the exit code
```

## Browser version

`docs/index.html` runs the same rules in the page, offline, and scores identically to the command line. Nothing is sent anywhere and nothing is stored: open it, type, read. The page shows the score and the label on one line, the bar, the time to guess, the list of what to change (hidden when there is nothing to change), an optional name or email field that does the same job as `--personal`, show/hide, and an Arabic/English switch with the Arabic layout right-to-left.

It is published at
https://hamza44ahmed55.github.io/02-password-strength-checker/

The common list is generated into `docs/common-passwords.js` from `data/common_passwords.txt` by `python scripts/build_common_js.py`, so the page and the tests can never grade against different lists.

## What it does not do

- It does not check whether a password has appeared in a breach. That needs a network call, and this stays offline on purpose.
- It does not store, log or transmit the password. There is no code path that writes it anywhere, and `--audit` prints accounts, never passwords.
- The crack-time sentence is an estimate at ten billion guesses a second against a fast hash. It is there to make the number concrete, not to promise anything, and a real service should be storing an Argon2id or bcrypt hash where that rate is far too high.
- It estimates. A long password of unrelated words now scores 4 even if a person looking at it would call it odd, because the estimate is the whole point and it is not a substitute for judgement.
- The browser version counts UTF-16 units, so an emoji counts as two characters there and one in Python. Latin and Arabic text are unaffected.

## License

MIT. See `LICENSE`.

---

فاحص قوة كلمة المرور: يفكك كلمة المرور إلى قطع، كلمة قاموس وسنة وتسلسل وحروف عشوائية، ويسعّر أرخص طريقة لتخمينها، ثم يقول بالعربية أي قاعدة فشلت وما يجب تغييره، بدل كلمة "ضعيفة" التي لا تخبر أحداً بشيء.
