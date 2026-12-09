"""What the person is told, in Arabic and English."""

from __future__ import annotations

import math
from dataclasses import asdict, dataclass, field

LABELS = {
    0: ("very weak", "ضعيفة جدا"),
    1: ("weak", "ضعيفة"),
    2: ("fair", "متوسطة"),
    3: ("strong", "قوية"),
    4: ("very strong", "قوية جدا"),
}


@dataclass(frozen=True)
class Problem:
    code: str
    en: str
    ar: str
    severity: str


@dataclass
class Report:
    score: int
    label_en: str
    label_ar: str
    problems: list = field(default_factory=list)
    guesses: float = 0.0
    crack_time_en: str = ""
    crack_time_ar: str = ""
    length: int = 0
    charset: int = 0
    pieces: list = field(default_factory=list)

    def to_dict(self):
        return {
            "score": self.score,
            "label_en": self.label_en,
            "label_ar": self.label_ar,
            "problems": [asdict(problem) for problem in self.problems],
            # inf is not valid JSON, so a password beyond the horizon says null.
            "guesses": self.guesses if math.isfinite(self.guesses) else None,
            "crack_time_en": self.crack_time_en,
            "crack_time_ar": self.crack_time_ar,
            "length": self.length,
            "charset": self.charset,
            "pieces": self.pieces,
        }


def format_time(seconds, lang="en"):
    arabic = lang == "ar"
    if math.isinf(seconds):
        return "قرون" if arabic else "centuries"
    if seconds < 1:
        return "أقل من ثانية" if arabic else "less than a second"
    steps = (
        (60, ("second", "seconds", "ثانية", "ثوانٍ")),
        (60, ("minute", "minutes", "دقيقة", "دقائق")),
        (24, ("hour", "hours", "ساعة", "ساعات")),
        (30, ("day", "days", "يوم", "أيام")),
        (12, ("month", "months", "شهر", "أشهر")),
        (100, ("year", "years", "سنة", "سنوات")),
    )
    value = seconds
    for divisor, (one_en, many_en, one_ar, many_ar) in steps:
        if value < divisor:
            count = int(value)
            if arabic:
                return f"{count} {one_ar if count <= 1 else many_ar}"
            return f"{count} {one_en if count <= 1 else many_en}"
        value /= divisor
    return "قرون" if arabic else "centuries"


def render(report, lang="en"):
    arabic = lang == "ar"
    lines = []
    label = report.label_ar if arabic else report.label_en
    lines.append(f"النتيجة: {report.score}/4 ({label})" if arabic else f"Score: {report.score}/4 ({label})")
    crack = report.crack_time_ar if arabic else report.crack_time_en
    if arabic:
        lines.append(f"الوقت اللازم للتخمين: {crack} بمعدل عشرة مليارات محاولة في الثانية")
    else:
        lines.append(f"Time to guess: {crack} at ten billion guesses a second")
    if report.problems:
        lines.append("ما يجب تغييره:" if arabic else "What to change:")
        for problem in report.problems:
            lines.append(f"  - {problem.ar if arabic else problem.en}")
    else:
        lines.append("لا توجد ملاحظات." if arabic else "Nothing to change.")
    return "\n".join(lines)
