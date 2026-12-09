"""Regenerate docs/common-passwords.js from data/common_passwords.txt.

One list, one source: the page and the tests read the generated file, so the
browser version can never quietly grade against a different list.
"""

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "data" / "common_passwords.txt"
TARGET = ROOT / "docs" / "common-passwords.js"


def main() -> int:
    words = [
        line.strip().lower()
        for line in SOURCE.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    body = json.dumps(words, ensure_ascii=False, indent=0).replace("\n", "")
    TARGET.write_text(
        "/* Generated from data/common_passwords.txt by scripts/build_common_js.py. Do not edit by hand. */\n"
        f"var COMMON_PASSWORDS = {body};\n"
        "if (typeof module !== 'undefined' && module.exports) module.exports = COMMON_PASSWORDS;\n",
        encoding="utf-8",
    )
    print(f"{len(words)} passwords written to {TARGET.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
