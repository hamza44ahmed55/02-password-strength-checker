/* The grading engine, the same rules and the same search as pwcheck/.
   Loaded by the page and by tests/test_strength_js.js. */
(function (root) {
  'use strict';

  var LABELS = [
    ['very weak', 'ضعيفة جدا'],
    ['weak', 'ضعيفة'],
    ['fair', 'متوسطة'],
    ['strong', 'قوية'],
    ['very strong', 'قوية جدا']
  ];
  var SEQUENCES = ['abcdefghijklmnopqrstuvwxyz', '0123456789', 'qwertyuiop', 'asdfghjkl', 'zxcvbnm',
    'ضصثقفغعهخحجد', 'شسيبلاتنمك', 'ئءؤرلاىةوزظ'];
  var LEET = { '@': 'a', '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '$': 's', '!': 'i', '8': 'b', '2': 'z', '9': 'g', '6': 'b', '+': 't' };
  var GUESSES_PER_SECOND = 1e10;
  var MAX_LENGTH = 128;

  function normalise(password) {
    var out = '';
    for (var i = 0; i < password.length; i++) {
      var c = password.charAt(i).toLowerCase();
      out += Object.prototype.hasOwnProperty.call(LEET, c) ? LEET[c] : c;
    }
    return out;
  }

  // How many characters an attacker has to try for each kind of character. A
  // password in Arabic comes from an alphabet of its own, not from ASCII symbols.
  var POOL_SIZES = {
    lower: 26, upper: 26, digit: 10, symbol: 33,
    arabic: 36, other_letter: 100, other_digit: 10, other_symbol: 200
  };

  function isArabicLetter(code) {
    return (code >= 0x0600 && code <= 0x06FF) || (code >= 0x0750 && code <= 0x077F) ||
      (code >= 0x0870 && code <= 0x089F) || (code >= 0x08A0 && code <= 0x08FF) ||
      (code >= 0xFB50 && code <= 0xFDFF) || (code >= 0xFE70 && code <= 0xFEFF);
  }

  function charClasses(password) {
    var found = {};
    var chars = Array.from(password);
    for (var i = 0; i < chars.length; i++) {
      var c = chars[i];
      var code = c.codePointAt(0);
      if (code < 128) {
        if (/[a-z]/.test(c)) found.lower = true;
        else if (/[A-Z]/.test(c)) found.upper = true;
        else if (/[0-9]/.test(c)) found.digit = true;
        else if (!/\s/.test(c)) found.symbol = true;
        continue;
      }
      if (/^\p{L}$/u.test(c)) {
        if (isArabicLetter(code)) found.arabic = true;
        else found.other_letter = true;
      } else if (/^\p{N}$/u.test(c)) {
        found.other_digit = true;
      } else {
        found.other_symbol = true;
      }
    }
    return Object.keys(found);
  }

  function charsetSize(classes) {
    var size = 0;
    for (var i = 0; i < classes.length; i++) size += POOL_SIZES[classes[i]] || 0;
    return size || 1;
  }

  function hasRepeatedRun(password, run) {
    run = run || 3;
    for (var start = 0; start + run <= password.length; start++) {
      var same = true;
      for (var i = 1; i < run; i++) {
        if (password.charAt(start + i) !== password.charAt(start)) { same = false; break; }
      }
      if (same) return true;
    }
    return false;
  }

  // abc, 123 and their reverses. ASCII only: consecutive Arabic letters are
  // consecutive code points too, and that is not a counting run.
  function isKeyboardRun(chunk) {
    for (var s = 0; s < SEQUENCES.length; s++) {
      if (SEQUENCES[s].indexOf(chunk) >= 0) return true;
      var reversed = SEQUENCES[s].split('').reverse().join('');
      if (reversed.indexOf(chunk) >= 0) return true;
    }
    return false;
  }

  function isRun(chunk) {
    if (isKeyboardRun(chunk)) return true;
    for (var k = 0; k < chunk.length; k++) {
      var code = chunk.charCodeAt(k);
      if (code < 32 || code > 126) return false;
    }
    var up = true, down = true;
    for (var i = 1; i < chunk.length; i++) {
      if (chunk.charCodeAt(i) - chunk.charCodeAt(i - 1) !== 1) up = false;
      if (chunk.charCodeAt(i - 1) - chunk.charCodeAt(i) !== 1) down = false;
    }
    return up || down;
  }

  function hasSequence(password, span) {
    span = span || 3;
    var low = password.toLowerCase();
    for (var start = 0; start + span <= low.length; start++) {
      if (isRun(low.substr(start, span))) return true;
    }
    return false;
  }

  function hasYear(password) { return /(19|20)[0-9]{2}/.test(password); }

  function forms(token) {
    var low = token.toLowerCase();
    var deLeeted = normalise(low);
    var out = [[low, 1]];
    if (deLeeted !== low) out.push([deLeeted, 2]);
    out.push([low.split('').reverse().join(''), 2]);
    if (deLeeted !== low) out.push([deLeeted.split('').reverse().join(''), 4]);
    return out;
  }

  function rankOf(word, common, personal) {
    var index = personal.indexOf(word);
    if (index >= 0) return { rank: index + 1, personal: true };
    index = common.indexOf(word);
    if (index >= 0) return { rank: index + 1, personal: false };
    return null;
  }

  function dictionaryMatches(password, common, personal) {
    var matches = [];
    for (var start = 0; start < password.length; start++) {
      for (var end = start + 3; end <= password.length; end++) {
        var span = password.substr(start, end - start);
        var caseCost = /[A-Z]/.test(span.slice(1)) ? 2 : 1;
        var best = null;
        var candidates = forms(span);
        for (var f = 0; f < candidates.length; f++) {
          var found = rankOf(candidates[f][0], common, personal);
          if (!found) continue;
          var guesses = found.rank * (found.personal ? 10 : 1) * candidates[f][1] * caseCost;
          if (!best || guesses < best.guesses) {
            best = {
              start: start, end: end, kind: found.personal ? 'personal' : 'dictionary',
              token: span, guesses: guesses
            };
          }
        }
        if (best) matches.push(best);
      }
    }
    return matches;
  }

  function sequenceMatches(password) {
    var matches = [];
    var low = password.toLowerCase();
    var start = 0;
    while (start < low.length - 2) {
      var end = start + 3;
      while (end < low.length && isRun(low.slice(start, end + 1))) end++;
      if (isRun(low.slice(start, end))) {
        var span = password.slice(start, end);
        matches.push({ start: start, end: end, kind: 'sequence', token: span, guesses: 10 * span.length });
        start = end;
      } else {
        start++;
      }
    }
    return matches;
  }

  function repeatMatches(password) {
    var matches = [];
    var length = password.length;
    for (var start = 0; start < length; start++) {
      for (var unit = 1; unit <= Math.min(32, Math.floor((length - start) / 2)); unit++) {
        var end = start + unit;
        while (end + unit <= length && password.slice(end, end + unit) === password.slice(start, start + unit)) {
          end += unit;
          var span = password.slice(start, end);
          if (span.length >= 3) {
            var unitCost = Math.pow(charsetSize(charClasses(password.slice(start, start + unit))), unit);
            matches.push({ start: start, end: end, kind: 'repeat', token: span, guesses: unitCost * (span.length / unit) });
          }
        }
      }
    }
    return matches;
  }

  function dateMatches(password) {
    var matches = [];
    var re = /(19|20)[0-9]{2}/g, hit;
    while ((hit = re.exec(password)) !== null) {
      matches.push({ start: hit.index, end: hit.index + 4, kind: 'date', token: hit[0], guesses: 5000 });
    }
    return matches;
  }

  function estimate(password, matches) {
    var length = password.length;
    var charset = charsetSize(charClasses(password)) || 1;
    var best = [0];
    var choice = [null];
    for (var i = 1; i <= length; i++) { best.push(Infinity); choice.push(null); }
    var byEnd = {};
    for (var m = 0; m < matches.length; m++) {
      var match = matches[m];
      if (!byEnd[match.end]) byEnd[match.end] = [];
      byEnd[match.end].push(match);
    }
    for (var end = 1; end <= length; end++) {
      for (var start = 0; start < end; start++) {
        if (best[start] === Infinity) continue;
        var cost = Math.log(Math.pow(charset, end - start)) / Math.LN10;
        if (best[start] + cost < best[end]) { best[end] = best[start] + cost; choice[end] = ['bruteforce', start]; }
      }
      var here = byEnd[end] || [];
      for (var k = 0; k < here.length; k++) {
        var cand = here[k];
        if (best[cand.start] === Infinity) continue;
        var c2 = Math.log(Math.max(cand.guesses, 1)) / Math.LN10;
        if (best[cand.start] + c2 < best[end]) { best[end] = best[cand.start] + c2; choice[end] = cand; }
      }
    }
    var used = [];
    var position = length;
    while (position > 0 && choice[position]) {
      var step = choice[position];
      if (step.kind) { used.push(step); position = step.start; }
      else { position = step[1]; }
    }
    used.reverse();
    var unexplained = 0;
    for (var u = 0; u < used.length; u++) if (used[u].kind === 'bruteforce') unexplained++;
    var factorial = 1;
    for (var f = 2; f <= Math.max(unexplained, 1); f++) factorial *= f;
    return { log: best[length] + Math.log(factorial) / Math.LN10, used: used };
  }

  function scoreFromLog(log) {
    if (log <= 0) return 0;
    var limits = [[8, 0], [11, 1], [14, 2], [17, 3]];
    for (var i = 0; i < limits.length; i++) if (log < limits[i][0]) return limits[i][1];
    return 4;
  }

  function formatTime(seconds, lang) {
    var ar = lang === 'ar';
    if (!isFinite(seconds)) return ar ? 'قرون' : 'centuries';
    if (seconds < 1) return ar ? 'أقل من ثانية' : 'less than a second';
    var steps = [
      [60, ['second', 'seconds', 'ثانية', 'ثوانٍ']],
      [60, ['minute', 'minutes', 'دقيقة', 'دقائق']],
      [24, ['hour', 'hours', 'ساعة', 'ساعات']],
      [30, ['day', 'days', 'يوم', 'أيام']],
      [12, ['month', 'months', 'شهر', 'أشهر']],
      [100, ['year', 'years', 'سنة', 'سنوات']]
    ];
    var value = seconds;
    for (var i = 0; i < steps.length; i++) {
      if (value < steps[i][0]) {
        var n = Math.floor(value);
        var names = steps[i][1];
        if (ar) return n + ' ' + (n <= 1 ? names[2] : names[3]);
        return n + ' ' + (n <= 1 ? names[0] : names[1]);
      }
      value = value / steps[i][0];
    }
    return ar ? 'قرون' : 'centuries';
  }

  function problem(code, severity, en, ar) { return { code: code, severity: severity, text: lang === 'ar' ? ar : en }; }

  var lang = 'en';

  function grade(password, language, common, personal) {
    lang = language || 'en';
    common = common || root.COMMON_PASSWORDS || [];
    personal = (personal || []).filter(function (word) { return word && word.length >= 3; });
    if (Array.from(password).length > MAX_LENGTH) throw new Error('password is longer than ' + MAX_LENGTH + ' characters');
    // Harakat and other combining marks add no guessing work. Left in, they would
    // count towards the length and a row of identical marks would trip the repeat
    // rule, capping a strong password at 1 for characters nobody has to guess.
    password = password.replace(/\p{Mn}/gu, '');

    var problems = [], caps = [], length = password.length, classes = charClasses(password);

    if (length === 0) {
      problems.push(problem('length', 'blocker', 'There is no password at all.', 'لا توجد كلمة مرور.'));
      caps.push(0);
    } else if (length < 8) {
      problems.push(problem('length', 'blocker',
        'Only ' + length + ' characters; twelve is the practical minimum.',
        length + ' حرفاً فقط؛ الحد العملي اثنا عشر حرفاً.'));
      caps.push(0);
    } else if (length < 12) {
      problems.push(problem('length-hint', 'warning',
        'It clears the minimum, but twelve characters is where guessing stops being practical.',
        'تتجاوز الحد الأدنى، لكن اثني عشر حرفاً هي حيث يصبح التخمين غير عملي.'));
    }

    var isCommon = false;
    if (length) {
      var formsList = [normalise(password), password.toLowerCase()];
      for (var i = 0; i < formsList.length; i++) {
        var base = formsList[i];
        var stripped = base.replace(/[0-9]+$/, '');
        var year = base.match(/^(.*?)(?:19|20)[0-9]{2}[^a-z]*$/);
        if (common.indexOf(base) >= 0 || (stripped && common.indexOf(stripped) >= 0) ||
            (year && year[1] && common.indexOf(year[1]) >= 0)) { isCommon = true; break; }
      }
    }
    if (isCommon) {
      problems.push(problem('common', 'blocker',
        'This is one of the most common passwords, or a common one with digits or symbols swapped in.',
        'هذه من أشهر كلمات المرور، أو واحدة شائعة مع تبديل أرقام أو رموز.'));
      caps.push(0);
    }
    if (length && hasRepeatedRun(password)) {
      problems.push(problem('repeat', 'blocker', 'One character repeats three times in a row.', 'حرف واحد مكرر ثلاث مرات متتالية.'));
      caps.push(1);
    }
    var longestRun = 0;
    if (length) {
      var runs = sequenceMatches(password);
      for (var r = 0; r < runs.length; r++) longestRun = Math.max(longestRun, runs[r].end - runs[r].start);
    }
    if (longestRun >= 4 && longestRun * 2 >= length) {
      problems.push(problem('sequence', 'blocker',
        'Most of it walks a counting or keyboard sequence: abc, 123, qwerty.',
        'معظمها تسير في تسلسل عد أو لوحة مفاتيح: abc أو 123 أو qwerty.'));
      caps.push(1);
    } else if (longestRun >= 3) {
      problems.push(problem('sequence-hint', 'warning',
        'It contains a short run like abc or 123, which is cheap to guess.',
        'تحتوي على تسلسل قصير مثل abc أو 123، وهو سهل التخمين.'));
    }
    if (length && classes.length < 3) {
      var outsideAscii = classes.indexOf('arabic') >= 0 || classes.indexOf('other_letter') >= 0 ||
        classes.indexOf('other_digit') >= 0 || classes.indexOf('other_symbol') >= 0;
      problems.push(problem('variety', 'warning',
        outsideAscii
          ? 'Mix at least three kinds of character: letters, digits, symbols.'
          : 'Use at least three of: lowercase, capitals, digits, symbols.',
        outsideAscii
          ? 'اخلط ثلاثة أنواع على الأقل من المحارف: حروف وأرقام ورموز.'
          : 'استخدم ثلاثة على الأقل من: حروف صغيرة، حروف كبيرة، أرقام، رموز.'));
    }
    if (length && hasYear(password)) {
      problems.push(problem('year', 'warning',
        'It contains a year, which an attacker tries first.',
        'تحتوي على سنة، والمهاجم يجربها أولاً.'));
    }

    var matches = length ? dictionaryMatches(password, common, personal)
      .concat(sequenceMatches(password), repeatMatches(password), dateMatches(password)) : [];
    if (length && personal.length) {
      for (var p = 0; p < matches.length; p++) {
        if (matches[p].kind === 'personal') {
          problems.push(problem('personal', 'blocker',
            'It contains your own name or email, which anyone who knows you tries first.',
            'تحتوي على اسمك أو بريدك، وأي شخص يعرفك يجربها أولاً.'));
          break;
        }
      }
    }

    var result = length ? estimate(password, matches) : { log: 0, used: [] };
    var guesses = !length ? 0 : (result.log > 30 ? Infinity : Math.pow(10, result.log));
    var seconds = guesses ? guesses / GUESSES_PER_SECOND : 0;

    var score = scoreFromLog(result.log);
    for (var c = 0; c < caps.length; c++) score = Math.min(score, caps[c]);
    score = Math.max(0, Math.min(4, score));

    return {
      score: score,
      label: LABELS[score][lang === 'ar' ? 1 : 0],
      labelEn: LABELS[score][0],
      labelAr: LABELS[score][1],
      problems: problems,
      guesses: guesses,
      crackTime: formatTime(seconds, lang),
      length: length,
      charset: length ? charsetSize(classes) : 0,
      pieces: result.used.map(function (m) { return { kind: m.kind, token: m.token }; })
    };
  }

  var api = { grade: grade, normalise: normalise, hasSequence: hasSequence, hasRepeatedRun: hasRepeatedRun, charClasses: charClasses, charsetSize: charsetSize };
  root.PasswordStrength = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
