// Fastest Log Secret Redactor: Mask PII & Keys
//
// Reads the single log in the input directory, replaces API keys, then
// email addresses, then 16-digit card sequences (in exactly that order,
// each pass seeing the previous pass's output), and writes the result to
// the output directory with every other byte unchanged.
//
// The file is handled as latin1 (one byte per character). Every character
// the three patterns name is ASCII, and every byte >= 0x80 is a non-word
// character just like the non-ASCII character it belongs to, so matching
// on the raw bytes gives byte-identical results to decoding UTF-8 first,
// while skipping the decode/encode of multi-byte text.
//
// Keys and cards use the brief's regular expressions directly; V8's
// regex engine finds those quickly. The email pattern is the expensive
// one as a regex (its local-part class matches almost every word, so the
// engine backtracks over the whole log), so emails use a scanner that
// hops from '@' to '@' with indexOf and checks each candidate in time
// proportional to its own length. It reproduces the regex
// /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g exactly:
//   - a match's local part is the maximal run of local-part characters
//     ending at its '@', cut at the previous match's end (a shorter
//     local part would succeed or fail together with the maximal one,
//     since the '@' and domain are the same);
//   - the domain is the maximal run of domain characters after the '@',
//     and the greedy pattern ends it at the rightmost dot in that run
//     that has at least two letters after it (with at least one domain
//     character before the dot), taking all consecutive letters there;
//   - matches are taken left to right and never overlap, resuming the
//     search right after each match, and a failed '@' cannot be part of
//     any later match because '@' is in neither character class.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character-class tables for the email scanner, indexed by byte value.
const LOCAL = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 48; c <= 57; c++) LOCAL[c] = DOMAIN[c] = 1; // 0-9
for (let c = 65; c <= 90; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // A-Z
for (let c = 97; c <= 122; c++) LOCAL[c] = DOMAIN[c] = LETTER[c] = 1; // a-z
LOCAL[46] = LOCAL[95] = LOCAL[37] = LOCAL[43] = LOCAL[45] = 1; // . _ % + -
DOMAIN[46] = DOMAIN[45] = 1; // . -

function replaceEmails(t: string): string {
  const n = t.length;
  let parts: string[] | null = null;
  let last = 0; // end of the previous match; text before it is settled
  let pos = 0; // search for the next '@' from here
  for (;;) {
    const at = t.indexOf('@', pos);
    if (at < 0) break;
    // Local part: maximal run of local characters ending at the '@',
    // not reaching back before the previous match.
    let s = at;
    while (s > last && LOCAL[t.charCodeAt(s - 1)]) s--;
    if (s === at) {
      pos = at + 1;
      continue;
    }
    // Domain run after the '@'.
    let e = at + 1;
    while (e < n && DOMAIN[t.charCodeAt(e)]) e++;
    // Rightmost dot in the run with >= 1 domain character before it and
    // >= 2 letters after it.
    let dot = -1;
    for (let p = e - 1; p >= at + 2; p--) {
      if (
        t.charCodeAt(p) === 46 && // '.'
        LETTER[t.charCodeAt(p + 1)] &&
        LETTER[t.charCodeAt(p + 2)]
      ) {
        dot = p;
        break;
      }
    }
    if (dot < 0) {
      // No match at this '@'; the next one cannot lie inside the domain
      // run (it holds no '@'), so resume at the run's end.
      pos = e;
      continue;
    }
    let end = dot + 1;
    while (end < n && LETTER[t.charCodeAt(end)]) end++;
    if (parts === null) parts = [];
    parts.push(t.slice(last, s), '[EMAIL]');
    last = end;
    pos = end;
  }
  if (parts === null) return t;
  parts.push(t.slice(last));
  return parts.join('');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';

const name = readdirSync(inDir)[0];
const text = readFileSync(inDir + '/' + name, 'latin1');

const out = replaceEmails(
  text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]'),
).replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');

writeFileSync(outDir + '/' + name.replace(/\.in$/, '.out'), out, 'latin1');
