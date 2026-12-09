/* The browser version must grade like the Python one.
   Run with:  node tests/test_strength_js.js  */
'use strict';

const assert = require('assert');
const path = require('path');

const strength = require(path.join(__dirname, '..', 'docs', 'strength.js'));
const COMMON = require(path.join(__dirname, '..', 'docs', 'common-passwords.js'));

const STRONG = 'Tq7#vLm2!xR9p';
let checks = 0;

function is(actual, expected, message) {
  assert.strictEqual(actual, expected, message);
  checks++;
}
function ok(value, message) {
  assert.ok(value, message);
  checks++;
}

function codes(report) {
  return report.problems.map((p) => p.code);
}

// the common list is the same one the Python side reads
ok(COMMON.indexOf('password') >= 0, 'password is in the generated list');
ok(COMMON.indexOf('cairo123') >= 0, 'cairo123 is in the generated list');

// common passwords, however they are dressed up
is(strength.grade('password', 'en', COMMON).score, 0, 'plain common password scores zero');
ok(codes(strength.grade('P@ssw0rd', 'en', COMMON)).indexOf('common') >= 0, 'symbol swaps are undone');
ok(codes(strength.grade('password123', 'en', COMMON)).indexOf('common') >= 0, 'trailing digits are undone');
ok(codes(strength.grade('Tram7!nile', 'en', COMMON)).indexOf('common') < 0, 'a rare password is not called common');

// shapes
ok(strength.hasRepeatedRun('aaabbb'), 'repeats are found');
ok(!strength.hasRepeatedRun('aabb'), 'two in a row is not a repeat run');
ok(strength.hasSequence('qwertyuiop'), 'keyboard runs are found');
ok(strength.hasSequence('1234567890'), 'counting runs are found');
ok(!strength.hasSequence('harbour'), 'an ordinary word is not a sequence');
is(strength.grade('', 'en', COMMON).score, 0, 'empty password is reported, not crashed');

// the bar
ok(strength.grade(STRONG, 'en', COMMON).score >= 3, 'a strong password scores 3 or more');
is(strength.grade(STRONG, 'en', COMMON).problems.length, 0, 'a strong password has nothing to fix');

// adding a character never lowers the score
['harbour', 'Tram7line', 'nile!Delta', 'Cairo2026'].forEach((base) => {
  ['Z', '9', '#', 'q'].forEach((extra) => {
    const before = strength.grade(base, 'en', COMMON).score;
    const after = strength.grade(base + extra, 'en', COMMON).score;
    ok(after >= before, 'adding ' + extra + ' to ' + base + ' lowered the score');
  });
});

// the score and the crack time tell the same story
['password', 'harbour', 'Tram7!nile', 'Cairo2026', STRONG, 'aaaaaaaaaa'].forEach((pw) => {
  const report = strength.grade(pw, 'en', COMMON);
  if (report.score >= 3) ok(report.crackTime !== 'less than a second', 'score ' + report.score + ' with ' + report.crackTime + ': ' + pw);
});

// it never says weak and leaves the person with nothing to change
['harbour', 'Tram7!nile', 'Cairo2026', 'nile!Delta', 'password123'].forEach((pw) => {
  const report = strength.grade(pw, 'en', COMMON);
  if (report.score < 3) ok(report.problems.length > 0, 'a low score must come with advice: ' + pw);
});

// both languages carry real text
const arabic = strength.grade('password', 'ar', COMMON);
ok(arabic.labelAr && arabic.labelEn && arabic.label !== arabic.labelEn, 'labels are translated');
ok(arabic.problems.every((p) => p.text && /[\u0600-\u06FF]/.test(p.text)), 'Arabic problems are Arabic');
ok(strength.grade(STRONG, 'ar', COMMON).crackTime !== strength.grade(STRONG, 'en', COMMON).crackTime, 'crack time is translated');
ok(strength.grade('password', 'en', COMMON).crackTime === 'less than a second', 'a common password falls at once');


// Arabic is priced as its own alphabet, and consecutive Arabic letters are not a run
is(strength.charClasses('كلمةالمرور').join(','), 'arabic', 'Arabic letters are one pool');
is(strength.charsetSize(['arabic']), 36, 'the Arabic pool is 36 characters');
is(strength.hasSequence('كلمةالمرور'), false, 'Arabic letters are not a counting sequence');
is(strength.grade('كلمةالمرور', 'en', COMMON, []).score, 0, 'the Arabic word for password is common');
is(strength.grade('كلمة المرور', 'en', COMMON, []).score, 0, 'the Arabic word with a space is common');
is(strength.grade('كلمةالمرور', 'ar', COMMON, []).problems.filter((p) => p.code === 'variety')[0].text.indexOf('حروف كبيرة'), -1, 'Arabic advice does not mention capitals');


// the length boundary the page depends on: 128 characters grades, 129 is refused by name
const atLimit = 'Tr4m!nile' + 'x'.repeat(119);
ok(atLimit.length === 128 && typeof strength.grade(atLimit, 'en', COMMON).score === 'number', '128 characters still grades');
let refused = false;
try { strength.grade(atLimit + 'x', 'en', COMMON); } catch (e) { refused = /128/.test(e.message); }
ok(refused, '129 characters is refused and the message names the limit');


// harakat cost nothing, and a reversed keyboard row is still a keyboard row
const strong = 'Tq7#Lm9$wR';
is(strength.grade(strong + '\u064e'.repeat(10), 'en', COMMON).score, strength.grade(strong, 'en', COMMON).score, 'harakat do not change the score');
is(strength.hasSequence('poiuytrewq'), true, 'a reversed keyboard row is a sequence');
is(strength.hasSequence('qwertyuiop'), true, 'a forward keyboard row is a sequence');
is(strength.grade('poiuytrewq', 'en', COMMON).score, strength.grade('qwertyuiop', 'en', COMMON).score, 'reversed and forward rows score alike');

console.log('js tests passed: ' + checks + ' checks');
