#!/usr/bin/env node
/**
 * checksums.test.mjs — self-contained assertion runner for src/checksums.mjs.
 *
 *   taskset -c 0-3 node checksums.test.mjs
 *
 * No dependencies, no test framework. Prints PASS/FAIL counts, the false-positive count on
 * the negative corpus, and measured throughput. Exits non-zero if any assertion fails.
 */

import {
  scanChecksummed,
  DOCUMENTATION_TEST_NUMBERS,
  KINDS,
} from '../src/checksums.mjs';

// ---------------------------------------------------------------------------------------
// tiny assertion harness
// ---------------------------------------------------------------------------------------

let passed = 0;
let failed = 0;
const failures = [];
let sectionName = '(none)';

function section(name) {
  sectionName = name;
}

function ok(cond, name, detail = '') {
  if (cond) {
    passed++;
  } else {
    failed++;
    failures.push(`[${sectionName}] ${name}${detail ? `\n      ${detail}` : ''}`);
  }
}

function eq(actual, expected, name) {
  ok(
    Object.is(actual, expected),
    name,
    `expected ${JSON.stringify(expected)}, got ${JSON.stringify(actual)}`,
  );
}

const CATEGORY = {
  card: 'account_number',
  iban: 'account_number',
  ssn: 'account_number',
  codice_fiscale: 'account_number',
};

const REASON = {
  card: 'luhn',
  iban: 'mod97',
  ssn: 'ssn-range',
  codice_fiscale: 'mod26',
};

/** Assert exactly one finding of `kind` with the expected value/span, plus invariants. */
function expectFound(kind, text, expectedValue, expectedStart = text.indexOf(expectedValue)) {
  const findings = scanChecksummed(text);
  const hits = findings.filter((f) => f.kind === kind);
  const tag = `${kind} ${JSON.stringify(text)}`;
  ok(hits.length === 1, `${tag}: exactly one ${kind}`, `got ${hits.length}: ${JSON.stringify(hits)}`);
  if (hits.length !== 1) return;

  const f = hits[0];
  eq(f.value, expectedValue, `${tag}: value`);
  ok(
    f.start === expectedStart && f.end === expectedStart + expectedValue.length,
    `${tag}: span ${expectedStart}..${expectedStart + expectedValue.length}`,
    `got ${f.start}..${f.end}`,
  );
  ok(text.slice(f.start, f.end) === f.value, `${tag}: slice(start,end) === value`);
  eq(f.label, CATEGORY[kind], `${tag}: label`);
  eq(f.reason, REASON[kind], `${tag}: reason`);
  for (const g of findings) {
    ok(text.slice(g.start, g.end) === g.value, `${tag}: every finding honours its span (${g.kind})`);
  }
}

/** Assert no finding of `kind` (other kinds may legitimately fire). */
function expectAbsent(kind, text) {
  const findings = scanChecksummed(text);
  const hits = findings.filter((f) => f.kind === kind);
  ok(
    hits.length === 0,
    `${kind} must reject ${JSON.stringify(text)}`,
    `got ${JSON.stringify(hits)}`,
  );
  for (const g of findings) {
    ok(text.slice(g.start, g.end) === g.value, `${kind} reject ${JSON.stringify(text)}: span invariant`);
  }
}

/** Assert the text produces no findings at all. */
function expectNoFindings(text, name = JSON.stringify(text)) {
  const findings = scanChecksummed(text);
  ok(findings.length === 0, `${name}: no findings`, `got ${JSON.stringify(findings)}`);
}

// ---------------------------------------------------------------------------------------
// 0. API surface
// ---------------------------------------------------------------------------------------

section('api');
eq(
  JSON.stringify(KINDS),
  JSON.stringify(['card', 'iban', 'ssn', 'codice_fiscale']),
  'KINDS is exactly the four supported kinds',
);
eq(DOCUMENTATION_TEST_NUMBERS.length, 5, 'five documentation card numbers are allow-listed');
ok(Object.isFrozen(DOCUMENTATION_TEST_NUMBERS), 'documentation allow-list is frozen');
expectNoFindings('', 'empty string');
expectNoFindings('the quick brown fox jumps over the lazy dog', 'plain prose');

let threw = null;
try {
  scanChecksummed(42);
} catch (e) {
  threw = e;
}
ok(threw instanceof TypeError, 'non-string input throws TypeError');

threw = null;
try {
  scanChecksummed('x', { kinds: 'card' });
} catch (e) {
  threw = e;
}
ok(threw instanceof TypeError, 'non-array opts.kinds throws TypeError');
eq(scanChecksummed('x', { kinds: [] }).length, 0, 'empty kinds array yields no findings');

// ---------------------------------------------------------------------------------------
// 1. cards
// ---------------------------------------------------------------------------------------

section('card valid');
const VALID_CARDS = [
  '4012185296307413', // Visa, 16
  '4024 1852 9630 7419', // Visa, spaces
  '5105-1852-9630-7418', // Mastercard, dashes
  '2221185296307414', // Mastercard 2-series lower bound
  '2720185296307410', // Mastercard 2-series upper bound
  '345618529630744', // Amex 34, 15 digits
  '370018529630745', // Amex 37
  '6011185296307419', // Discover 6011
  '6500185296307417', // Discover 65
  '6440185296307410', // Discover 644-649
  '3528185296307412', // JCB 35
  '30001852963075', // Diners 300, 14 digits
  '36001852963079', // Diners 36
  '38001852963077', // Diners 38
  '4000185296304', // Visa, 13 digits
  '4900185296307418523', // Visa, 19 digits
];
for (const card of VALID_CARDS) expectFound('card', card, card);

section('card invalid');
const INVALID_CARDS = [
  // documentation allow-list (structurally valid on purpose)
  '4111111111111111',
  '4111 1111 1111 1111',
  '4242424242424242',
  '5555555555554444',
  '378282246310005',
  '6011111111111117',
  // Luhn failures / near misses
  '4111111111111112',
  '4012185296307414',
  '4012185296307412',
  '411111111111111',
  '1234567890123456',
  // Luhn-valid but unsupported issuer prefix
  '6200185296307410',
  '5018185296307414',
  // lengths outside 13..19
  '411111111111',
  '40001852963074185',
  '40121852963074130',
  // separators / runs that must not be split into a card
  '4012-1852 9630-7413',
  '4111-1111 1111-1111',
  '12345678901234567890', // 20 digits, no 13..19 window passes Luhn
  '45327066824288284866', // 20 digits with a Visa prefix, still no valid window
  // embedded in an identifier / token
  'x4012185296307413',
  '4012185296307413abc',
  // repeated digits (Luhn-valid Visa placeholder)
  '4444444444444444',
];
for (const card of INVALID_CARDS) expectAbsent('card', card);

section('card allow-list');
for (const number of DOCUMENTATION_TEST_NUMBERS) {
  expectNoFindings(number, `documentation number ${number}`);
}
const GROUPED_DOC_NUMBERS = [
  '4111 1111 1111 1111',
  '4242 4242 4242 4242',
  '5555 5555 5555 4444',
  '3782 822463 10005',
  '6011 1111 1111 1117',
];
for (const number of GROUPED_DOC_NUMBERS) {
  expectNoFindings(number, `grouped documentation number ${number}`);
}
// End-trimming must not resurface a documentation number's fixture prefix as a card.
for (const number of DOCUMENTATION_TEST_NUMBERS) {
  expectNoFindings(`${number} 2026`, `documentation number ${number} followed by a year`);
  expectNoFindings(`${number} 2024`, `documentation number ${number} followed by a year`);
}

section('card offsets');
const cardSentence = 'Payment card: 4012 1852 9630 7413 expires 12/25. Thank you.';
expectFound('card', cardSentence, '4012 1852 9630 7413', cardSentence.indexOf('4012'));
expectFound('card', 'card 4012 1852 9630 7413 12/25', '4012 1852 9630 7413', 5);
expectFound('card', '4012185296307413,', '4012185296307413', 0);

// Long clusters: anchored at the first digit, longest Luhn+issuer window wins, trimming
// only from the end (data dumps put a card next to a year/amount/next column).
section('card long clusters');
expectFound('card', '4532015112830366,2026', '4532015112830366', 0);
expectFound('card', '4532015112830366 2024', '4532015112830366', 0);
expectFound('card', '4532 0151 1283 0366 | 2024', '4532 0151 1283 0366', 0);
expectFound('card', '40121852963074135555', '4012185296307413', 0); // 20 digits -> 16
expectFound('card', '4012185296307413848686268', '4012185296307413', 0); // 25 digits, only 16 valid
expectFound('card', '45320151128303660052', '4532015112830366005', 0); // longest window is 19
expectFound('card', '4012 1852 9630 7413 7890', '4012 1852 9630 7413 7', 0); // 17-digit prefix is Luhn-valid
expectAbsent('card', '4532000000000002098447360'); // 25 digits, no valid 13..19 window
expectAbsent('card', '12345678901234567890'); // 20 digits, not a card
expectAbsent('card', '40121852963074135555abc'); // still an identifier, not a card

// ---------------------------------------------------------------------------------------
// 2. IBAN
// ---------------------------------------------------------------------------------------

section('iban valid');
const VALID_IBANS = [
  'IT60X0542811101000000123456',
  'DE89370400440532013000',
  'FR1420041010050500013M02606',
  'GB82WEST12345698765432',
  'ES9121000418450200051332',
  'NL91ABNA0417164300',
  'BE68539007547034',
  'CH9300762011623852957',
  'AT611904300234573201',
  'PT50000201231234567890154',
  'IE29AIBK93115212345678',
  'PL61109010140000071219812874',
  'SE4550000000058398257466',
  'NO9386011117947',
  'DK5000400440116243',
  'FI2112345600000785',
];
for (const iban of VALID_IBANS) expectFound('iban', iban, iban);

section('iban formatted');
expectFound('iban', 'IT60 X054 2811 1010 0000 0123 456', 'IT60 X054 2811 1010 0000 0123 456');
expectFound('iban', 'DE89 3704 0044 0532 0130 00', 'DE89 3704 0044 0532 0130 00');
expectFound('iban', 'GB82 WEST 1234 5698 7654 32', 'GB82 WEST 1234 5698 7654 32');
// An IBAN glued to a following column exceeds 34 chars: anchored, trimmed from the end.
expectFound(
  'iban',
  'DE89370400440532013000ABCDEFGHIJKLM',
  'DE89370400440532013000',
  0,
);
const ibanSentence = 'Bonifico su IBAN: IT60 X054 2811 1010 0000 0123 456 entro venerdì.';
expectFound(
  'iban',
  ibanSentence,
  'IT60 X054 2811 1010 0000 0123 456',
  ibanSentence.indexOf('IT60'),
);

section('iban invalid');
const INVALID_IBANS = [
  'IT60X0542811101000000123457', // bad check digits (last digit changed)
  'DE89370400440532013001',
  'GB82WEST1234569876543', // too short for GB
  'NO938601111794', // 14 chars, below minimum
  'it60x0542811101000000123456', // lowercase (uppercase-only by design)
  'IT60X054-2811-0100-0000-0123-456', // dashes are not IBAN group separators
  'IT60 X054 28111 0100 0000 0123 456', // irregular 5-char group
  'IT60X0542811101000000123456X', // trailing alphanumeric -> part of a longer token
  'xIT60X0542811101000000123456', // leading alphanumeric
  'IT60X05428111010000001234', // too short
  'IT00X0542811101000000123456', // invalid check digits 00
  '1T60X0542811101000000123456', // digit in country code
  'IT6AX0542811101000000123456', // letter in check digits
  'IT60X054 2811 1010 0000 0123 4567', // wrong BBAN length
];
for (const iban of INVALID_IBANS) expectAbsent('iban', iban);

// ---------------------------------------------------------------------------------------
// 3. US SSN
// ---------------------------------------------------------------------------------------

section('ssn valid');
const VALID_SSNS = [
  '078-05-1120',
  '219-09-9999',
  '457-55-5462',
  '101-01-0001',
  '123-45-6789',
  '555-55-5555',
  '001-01-0001',
  '899-99-9999',
  '650-01-0001',
  '300-88-9999',
];
for (const ssn of VALID_SSNS) expectFound('ssn', ssn, ssn);

section('ssn invalid');
const INVALID_SSNS = [
  '000-12-3456', // area 000
  '666-12-3456', // area 666
  '900-12-3456', // area 900-999
  '999-12-3456',
  '123-00-4567', // group 00
  '123-45-0000', // serial 0000
  '123456789', // no separators
  '123-456-789', // wrong group length
  '12-34-5678', // wrong area length
  '123.45.6789', // dots, not dashes
  '123-45-67890', // extra digit
  '1234-56-7890', // shifted grouping
  'x123-45-6789', // embedded in a token
];
for (const ssn of INVALID_SSNS) expectAbsent('ssn', ssn);
const ssnSentence = 'SSN on file: 078-05-1120 (verified).';
expectFound('ssn', ssnSentence, '078-05-1120', ssnSentence.indexOf('078'));

// ---------------------------------------------------------------------------------------
// 4. Italian codice fiscale
// ---------------------------------------------------------------------------------------

section('codice fiscale valid');
const VALID_CFS = [
  'RSSMRA85T10A562S', // well-known example
  'MRTMTT25D09F205Z', // well-known example
  'BNCLGU80A01F205D',
  'VRDGPP65D12L219Z',
  'DLGLCU70A41H501H',
  'FRNGNN90C15H501T',
  'CHRSTN85D52F839Y',
  'PLLMRA75T20L424E',
  'GRGNNI60A01L219M',
  'LNDGNN80B41F839E',
];
for (const cf of VALID_CFS) expectFound('codice_fiscale', cf, cf);
const cfSentence = 'Codice fiscale: RSSMRA85T10A562S, rilasciato a Milano.';
expectFound('codice_fiscale', cfSentence, 'RSSMRA85T10A562S', cfSentence.indexOf('RSS'));

section('codice fiscale invalid');
const INVALID_CFS = [
  'RSSMRA85T10A562X', // wrong check letter (S expected)
  'RSSMRA85T10A562Q',
  'MRTMTT25D09F205Y', // wrong check letter (Z expected)
  'RSSMRA85T10A563S', // inner digit changed -> checksum fails
  'RSSMRA85T10A56ZS', // inner letter substituted
  'RSSMRA85T10A562', // 15 chars
  'RSSMRA85T10A562SS', // 17 chars
  'RSSMRA85T10A5621', // check character is a digit
  'rssmra85t10a562s', // lowercase (codice fiscale is printed uppercase)
  'RSSMRA85T10A562!', // malformed
  'xRSSMRA85T10A562S', // embedded in a token
  'RSSMRA85T10A562S1', // trailing digit
];
for (const cf of INVALID_CFS) expectAbsent('codice_fiscale', cf);

// ---------------------------------------------------------------------------------------
// 5. multi-line, CRLF, non-ASCII offsets
// ---------------------------------------------------------------------------------------

section('multi-line / CRLF');
const crlf = [
  'header line',
  'username: alice',
  'card: 4012 1852 9630 7413',
  'IBAN: DE89370400440532013000',
  'SSN: 078-05-1120',
  'CF: RSSMRA85T10A562S',
  'footer',
].join('\r\n');
{
  const findings = scanChecksummed(crlf);
  eq(findings.length, 4, 'CRLF document yields four findings');
  const byKind = new Map(findings.map((f) => [f.kind, f]));
  for (const [kind, value] of [
    ['card', '4012 1852 9630 7413'],
    ['iban', 'DE89370400440532013000'],
    ['ssn', '078-05-1120'],
    ['codice_fiscale', 'RSSMRA85T10A562S'],
  ]) {
    const f = byKind.get(kind);
    ok(Boolean(f), `CRLF: ${kind} found`);
    if (!f) continue;
    eq(f.value, value, `CRLF: ${kind} value`);
    eq(f.start, crlf.indexOf(value), `CRLF: ${kind} start`);
    ok(crlf.slice(f.start, f.end) === value, `CRLF: ${kind} slice invariant`);
    ok(!/[\r\n]/.test(f.value), `CRLF: ${kind} value contains no newline`);
  }
  let sorted = true;
  for (let i = 1; i < findings.length; i++) {
    if (findings[i - 1].end > findings[i].start) sorted = false;
  }
  ok(sorted, 'CRLF: findings are sorted and non-overlapping');
}

section('non-ASCII');
const unicode = 'Città di Milano 🏙️ — ☃ “carta”: 4012 1852 9630 7413; IBAN IT60X0542811101000000123456; username: giovanni.rossi; CF: RSSMRA85T10A562S; SSN 078-05-1120; fine.';
{
  const findings = scanChecksummed(unicode);
  eq(findings.length, 4, 'non-ASCII document yields four findings');
  for (const f of findings) {
    eq(f.start, unicode.indexOf(f.value), `non-ASCII: ${f.kind} start equals indexOf(value)`);
    ok(unicode.slice(f.start, f.end) === f.value, `non-ASCII: ${f.kind} slice invariant`);
  }
  const card = findings.find((f) => f.kind === 'card');
  ok(Boolean(card) && card.value === '4012 1852 9630 7413', 'non-ASCII: card value intact');
}

section('sorting / non-overlap');
{
  const doc = 'alice username: alice, card 4012 1852 9630 7413, ssn 078-05-1120, IBAN DE89370400440532013000, CF RSSMRA85T10A562S.';
  const findings = scanChecksummed(doc);
  eq(findings.length, 4, 'mixed document yields four findings');
  for (let i = 1; i < findings.length; i++) {
    ok(findings[i - 1].start <= findings[i].start, `mixed: starts sorted at ${i}`);
    ok(findings[i - 1].end <= findings[i].start, `mixed: no overlap at ${i}`);
  }
}

// ---------------------------------------------------------------------------------------
// 7. negative corpus — zero false positives
// ---------------------------------------------------------------------------------------

section('negative corpus');
const NEGATIVE_CORPUS = [
  'order id: ORD-2026-00417',
  'invoice INV/2026/000123',
  'sku ABC-123-XYZ-99',
  'ticket# 884422',
  'session 9f8e7d6c5b4a39281706f5e4d3c2b1a0',
  'sha1 da39a3ee5e6b4b0d3255bfef95601890afd80709',
  'sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
  'md5 5d41402abc4b2a76b9719d911017c592',
  'commit 8ab2f1c9d4e5f60718293a4b5c6d7e8f90a1b2c3',
  'uuid 3f2504e0-4f89-11d3-9a0c-0305e82c3301',
  'uuid 550e8400-e29b-41d4-a716-446655440000',
  'base64 SGVsbG8sIFdvcmxkIQ==',
  'base64 eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U',
  'version 1.2.3',
  'version v2.14.0-rc.1',
  'semver 3.0.0-beta.4+build.567',
  'date 2026-10-25',
  'date 25/10/2026',
  'timestamp 2026-10-25T12:53:59.123Z',
  'time 12:53:59',
  'phone +39 02 1234 5678',
  'phone +1 (415) 555-2671',
  'phone 333 123 4567',
  'phone 0044 20 7946 0958',
  'hex 0xDEADBEEF',
  'hex 0xCAFEBABE',
  'hex 0xDEADBEEFCAFEBABE',
  'hex FFFF0000FFFF0000',
  'hex DEADBEEFCAFEBABE',
  'hex CAFEBABEDEADBEEF',
  'hex ABCDEF0123456789',
  'constant A1B2C3D4E5F60718',
  'constant DEADBEEFDEADBEEF',
  'color #FF00AA',
  'port 8080',
  'ip 192.168.1.10',
  'ipv6 2001:0db8:85a3:0000:0000:8a2e:0370:7334',
  'url https://example.com/orders/2026/10?id=884422&ref=abc123',
  'mail alice@example.com',
  'random 4829157360128475',
  'random 9384756102938475',
  'random 1029384756102938',
  'random 7462019485736291',
  'random 5839201746502938',
  'random 6283947561029384',
  'random 1827364510293847',
  'random 9182736455091827',
  'unix 1761393600',
  'isbn 978-3-16-148410-0',
  'ean 4006381333931',
  'codice pratica 2026-000417',
  'protocol TCP/IP',
  'user agent Mozilla/5.0',
  'css 1px solid #333333',
  'Lorem ipsum dolor sit amet, consectetur adipiscing elit.',
  'Città di Milano, 25 ottobre 2026 — delibera n. 417.',
  'Il codice fiscale è un codice alfanumerico di 16 caratteri.',
  'const ACCOUNT_ID = process.env.ACCOUNT_ID;',
  'SELECT * FROM invoices WHERE id = 884422;',
  '{"order":417,"total":129.9,"currency":"EUR"}',
  '0.0.0.0/0',
  'ratio 16:9',
  'lat 45.4642, lon 9.1900',
  'card-like 1234 5678 9012 3456',
  'card-like 1234567890123456',
  'card-like 9999 8888 7777 6666',
  'doc 4111111111111111',
  'doc 4111 1111 1111 1111',
  'doc 4242424242424242',
  'doc 5555555555554444',
  'doc 378282246310005',
  'doc 6011111111111117',
  'truncated IBAN IT60X054281110100000012345',
  'wrong IBAN DE89370400440532013001',
  'SSN-like 000-12-3456',
  'SSN-like 666-12-3456',
  'SSN-like 900-12-3456',
  'SSN-like 123-45-0000',
  'CF-like RSSMRA85T10A562X',
  'CF-like ABCDEFGHIJKLMNOP',
  'CF-like ZZ99ZZ99ZZ99ZZ99',
];
let corpusFindings = 0;
for (const line of NEGATIVE_CORPUS) {
  const findings = scanChecksummed(line);
  corpusFindings += findings.length;
  ok(
    findings.length === 0,
    `negative corpus: ${JSON.stringify(line)}`,
    `got ${JSON.stringify(findings)}`,
  );
}
// The whole corpus as one multi-line document must stay clean too.
const corpusBlob = NEGATIVE_CORPUS.join('\n');
{
  const findings = scanChecksummed(corpusBlob);
  corpusFindings += findings.length;
  ok(
    findings.length === 0,
    'negative corpus as one multi-line blob',
    `got ${JSON.stringify(findings)}`,
  );
}

// ---------------------------------------------------------------------------------------
// 8. throughput on 1 MiB
// ---------------------------------------------------------------------------------------

section('performance');
const PERF_PARAGRAPH = [
  'Il paziente ha fornito i dati richiesti allo sportello della ASL di Milano.',
  'La pratica è stata protocollata con numero 2026-000417 e assegnata al settore competente.',
  'Il sistema registra la richiesta, verifica la documentazione allegata e genera la ricevuta.',
  'Commit 8ab2f1c9d4e5f60718293a4b5c6d7e8f90a1b2c3; UUID 550e8400-e29b-41d4-a716-446655440000.',
  'Versione v2.14.0-rc.1, build 3.0.0-beta.4+build.567, data 2026-10-25T12:53:59Z.',
  'Telefono +39 02 1234 5678, email mario.rossi@example.com, URL https://example.com/a?id=884422.',
  'Carta 4012 1852 9630 7413, IBAN IT60X0542811101000000123456, CF RSSMRA85T10A562S.',
  'username: mario.rossi, login: mrossi, handle: @mrossi; SSN 078-05-1120.',
  'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt.',
].join('\n');
let perfText = '';
while (perfText.length < 1024 * 1024) perfText += PERF_PARAGRAPH + '\n';
const PERF_MIB = perfText.length / (1024 * 1024);

// warm-up then median of three timed runs
const perfFindings = scanChecksummed(perfText);
ok(perfFindings.length > 0, 'perf fixture produces findings');
ok(
  perfFindings.every((f) => perfText.slice(f.start, f.end) === f.value),
  'perf fixture: every finding honours its span',
);
const times = [];
for (let i = 0; i < 3; i++) {
  const t0 = performance.now();
  scanChecksummed(perfText);
  times.push(performance.now() - t0);
}
times.sort((a, b) => a - b);
const medianMs = times[1];
const mbPerSecond = PERF_MIB / (medianMs / 1000);
ok(medianMs < 5000, '1 MiB scan completes in under 5 s', `${medianMs.toFixed(1)} ms`);
ok(mbPerSecond > 0.5, 'throughput above 0.5 MB/s', `${mbPerSecond.toFixed(2)} MB/s`);

// ---------------------------------------------------------------------------------------
// username heuristic removed
// ---------------------------------------------------------------------------------------

section('username heuristic removed');
ok(!KINDS.includes('username'), 'username is not a supported kind');
for (const text of ['username: alice', 'user_name = bob', 'login: carol', 'handle: @dave', 'screen_name: erin']) {
  expectNoFindings(text, `username heuristic removed: ${text}`);
}
eq(scanChecksummed('username: alice', { kinds: ['username'] }).length, 0, 'unknown username kind is ignored');

// ---------------------------------------------------------------------------------------
// summary
// ---------------------------------------------------------------------------------------

console.log('');
if (failed > 0) {
  console.log(`FAILURES (${failed}):`);
  for (const f of failures) console.log(`  - ${f}`);
  console.log('');
}
console.log(`PASS ${passed}  FAIL ${failed}`);
console.log(
  `negative corpus: ${NEGATIVE_CORPUS.length} lines + 1 blob, ${corpusFindings} false positive(s)`,
);
console.log(
  `throughput: ${mbPerSecond.toFixed(1)} MB/s (${PERF_MIB.toFixed(2)} MiB, median ${medianMs.toFixed(1)} ms, ${perfFindings.length} findings)`,
);

process.exitCode = failed === 0 ? 0 : 1;
