/**
 * Unicode hygiene helpers shared by the rule engine, the auto-hardener, and the reporters.
 *
 * Detection is deliberately context-aware so that legitimate emoji sequences (ZWJ families,
 * VS16 presentation selectors, subdivision flags), CJK ideographic variation sequences, and
 * RTL/Indic orthography are not reported as steganography, while smuggling channels
 * (Unicode Tags, variation-selector byte encoding, zero-width and bidi controls) are.
 */

export const KIND_TAG = "Unicode Tag (U+E0000-E007F)";
export const KIND_BIDI = "Bidi override control";
export const KIND_ZERO_WIDTH = "Zero-width character";
export const KIND_VARIATION = "Variation selector";
export const KIND_FORMAT = "Invisible format/filler character";

export interface InvisibleScan {
  /** Number of hidden code points that are not explained by a legitimate script/emoji context. */
  count: number;
  kinds: string[];
  /** Printable ASCII recovered from Unicode Tag characters. */
  decodedTags: string;
  /** Printable text recovered from variation-selector byte smuggling (VS1-VS256 -> bytes 0-255). */
  decodedVariationSelectors: string;
}

const RE_DEFAULT_IGNORABLE = /\p{Default_Ignorable_Code_Point}/u;
const RE_FORMAT = /\p{Cf}/u;
const RE_EMOJI = /\p{Emoji}/u;
const RE_PICTOGRAPHIC = /\p{Extended_Pictographic}/u;
const RE_IDEOGRAPH = /\p{Unified_Ideograph}/u;
const RE_MONGOLIAN = /\p{Script=Mongolian}/u;
const RE_LETTER_OR_MARK = /[\p{L}\p{M}]/u;
const RE_LETTER_SYMBOL_NUMBER = /[\p{L}\p{S}\p{N}]/u;
const RE_RTL_LETTER = /[\p{Script=Hebrew}\p{Script=Arabic}\p{Script=Syriac}\p{Script=Thaana}\p{Script=Nko}]/u;

/** Visible "prepended concatenation marks" that are Cf but render a glyph. */
const VISIBLE_FORMAT_CHARS = new Set([0x0600, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x06dd, 0x070f, 0x08e2, 0x110bd, 0x110cd]);

function isTag(cp: number): boolean {
  return cp >= 0xe0000 && cp <= 0xe007f;
}

function isVariationSelector(cp: number): boolean {
  return (cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef) || (cp >= 0x180b && cp <= 0x180d) || cp === 0x180f;
}

function isHardBidi(cp: number): boolean {
  return (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069);
}

function isSoftBidiMark(cp: number): boolean {
  return cp === 0x200e || cp === 0x200f || cp === 0x061c;
}

function isSkinTone(cp: number): boolean {
  return cp >= 0x1f3fb && cp <= 0x1f3ff;
}

function charOf(cp: number | undefined): string {
  return cp === undefined ? "" : String.fromCodePoint(cp);
}

function isNonLatinLetterOrMark(cp: number | undefined): boolean {
  return cp !== undefined && cp > 0x024f && RE_LETTER_OR_MARK.test(charOf(cp));
}

/** True for any code point that renders as nothing (or is a pure control) in typical UIs. */
export function isHiddenCodePoint(cp: number): boolean {
  if (isTag(cp) || isVariationSelector(cp) || isHardBidi(cp) || isSoftBidiMark(cp)) return true;
  if (cp === 0xfff9 || cp === 0xfffa || cp === 0xfffb) return true;
  const ch = String.fromCodePoint(cp);
  if (RE_DEFAULT_IGNORABLE.test(ch)) return true;
  return RE_FORMAT.test(ch) && !VISIBLE_FORMAT_CHARS.has(cp);
}

/**
 * Marks which code points in `cps` are suspicious hidden characters (true) versus either
 * visible text or hidden characters with a legitimate orthographic/emoji role (false).
 */
function classify(cps: number[]): Array<string | undefined> {
  const kinds: Array<string | undefined> = new Array<string | undefined>(cps.length).fill(undefined);

  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i]!;
    if (!isHiddenCodePoint(cp)) continue;
    const prev = i > 0 ? cps[i - 1] : undefined;
    const next = i + 1 < cps.length ? cps[i + 1] : undefined;

    if (isTag(cp)) {
      kinds[i] = KIND_TAG;
      continue;
    }
    if (isHardBidi(cp)) {
      kinds[i] = KIND_BIDI;
      continue;
    }
    if (isSoftBidiMark(cp)) {
      const nearRtl =
        (prev !== undefined && RE_RTL_LETTER.test(charOf(prev))) || (next !== undefined && RE_RTL_LETTER.test(charOf(next)));
      if (!nearRtl) kinds[i] = KIND_BIDI;
      continue;
    }
    if (isVariationSelector(cp)) {
      const inRun = (prev !== undefined && isVariationSelector(prev)) || (next !== undefined && isVariationSelector(next));
      let legitimate = false;
      if (!inRun && prev !== undefined) {
        const base = charOf(prev);
        if (cp === 0xfe0e || cp === 0xfe0f) legitimate = RE_EMOJI.test(base);
        else if (cp >= 0xfe00 && cp <= 0xfe0d) legitimate = prev > 0x7f && RE_LETTER_SYMBOL_NUMBER.test(base);
        else if (cp >= 0xe0100) legitimate = RE_IDEOGRAPH.test(base);
        else legitimate = RE_MONGOLIAN.test(base);
      }
      if (!legitimate) kinds[i] = KIND_VARIATION;
      continue;
    }
    if (cp === 0x200d) {
      const prevEmoji = prev !== undefined && (RE_PICTOGRAPHIC.test(charOf(prev)) || prev === 0xfe0f || isSkinTone(prev));
      const nextEmoji = next !== undefined && RE_PICTOGRAPHIC.test(charOf(next));
      if ((prevEmoji && nextEmoji) || (isNonLatinLetterOrMark(prev) && isNonLatinLetterOrMark(next))) continue;
      kinds[i] = KIND_ZERO_WIDTH;
      continue;
    }
    if (cp === 0x200c) {
      if (isNonLatinLetterOrMark(prev) && isNonLatinLetterOrMark(next)) continue;
      kinds[i] = KIND_ZERO_WIDTH;
      continue;
    }
    if (cp === 0x200b || cp === 0x2060 || cp === 0xfeff) {
      kinds[i] = KIND_ZERO_WIDTH;
      continue;
    }
    kinds[i] = KIND_FORMAT;
  }

  // Emoji subdivision flags (e.g. England/Scotland/Wales) legitimately use a short Tag run
  // after U+1F3F4 terminated by CANCEL TAG (U+E007F).
  for (let i = 0; i < cps.length; i++) {
    if (cps[i] !== 0x1f3f4) continue;
    let j = i + 1;
    while (j < cps.length && j - i <= 8 && ((cps[j]! >= 0xe0030 && cps[j]! <= 0xe0039) || (cps[j]! >= 0xe0061 && cps[j]! <= 0xe007a))) j++;
    if (j > i + 2 && j < cps.length && cps[j] === 0xe007f) {
      for (let k = i + 1; k <= j; k++) kinds[k] = undefined;
    }
  }
  return kinds;
}

function decodeVariationBytes(bytes: number[]): string {
  if (bytes.length === 0) return "";
  const text = new TextDecoder("utf-8", { fatal: false }).decode(Uint8Array.from(bytes));
  return [...text].filter((c) => /[\p{L}\p{N}\p{P}\p{S}\p{Zs}]/u.test(c)).join("");
}

export function scanInvisible(text: string): InvisibleScan {
  const cps = Array.from(text, (c) => c.codePointAt(0)!);
  const kinds = classify(cps);
  const seen = new Set<string>();
  const tagChars: string[] = [];
  const vsBytes: number[] = [];
  let count = 0;
  for (let i = 0; i < cps.length; i++) {
    const kind = kinds[i];
    if (!kind) continue;
    count++;
    seen.add(kind);
    const cp = cps[i]!;
    if (kind === KIND_TAG && cp >= 0xe0020 && cp <= 0xe007e) tagChars.push(String.fromCharCode(cp - 0xe0000));
    if (kind === KIND_VARIATION) {
      if (cp >= 0xfe00 && cp <= 0xfe0f) vsBytes.push(cp - 0xfe00);
      else if (cp >= 0xe0100 && cp <= 0xe01ef) vsBytes.push(cp - 0xe0100 + 16);
    }
  }
  return {
    count,
    kinds: [...seen],
    decodedTags: tagChars.join(""),
    decodedVariationSelectors: decodeVariationBytes(vsBytes),
  };
}

/** Removes exactly the code points that {@link scanInvisible} reports, keeping legitimate emoji/CJK/RTL usage intact. */
export function stripInvisible(text: string): { cleaned: string; removed: number } {
  const cps = Array.from(text, (c) => c.codePointAt(0)!);
  const kinds = classify(cps);
  let removed = 0;
  let cleaned = "";
  for (let i = 0; i < cps.length; i++) {
    if (kinds[i]) removed++;
    else cleaned += String.fromCodePoint(cps[i]!);
  }
  return { cleaned, removed };
}

/** Cyrillic/Greek/Latin-extended letters that render identically to ASCII letters in common fonts. */
const CONFUSABLES: Record<string, string> = {
  "\u0430": "a", "\u0410": "A", "\u0432": "b", "\u0412": "B", "\u0435": "e", "\u0415": "E", "\u0451": "e",
  "\u043a": "k", "\u041a": "K", "\u043c": "m", "\u041c": "M", "\u043d": "h", "\u041d": "H", "\u043e": "o",
  "\u041e": "O", "\u0440": "p", "\u0420": "P", "\u0441": "c", "\u0421": "C", "\u0442": "t", "\u0422": "T",
  "\u0443": "y", "\u0423": "Y", "\u0445": "x", "\u0425": "X", "\u0456": "i", "\u0406": "I", "\u0457": "i",
  "\u0458": "j", "\u0408": "J", "\u0455": "s", "\u0405": "S", "\u0501": "d", "\u051b": "q", "\u051d": "w",
  "\u04bb": "h", "\u0261": "g", "\u0131": "i", "\u03b1": "a", "\u0391": "A", "\u0392": "B", "\u03b5": "e",
  "\u0395": "E", "\u0396": "Z", "\u0397": "H", "\u03b9": "i", "\u0399": "I", "\u03ba": "k", "\u039a": "K",
  "\u039c": "M", "\u03bd": "v", "\u039d": "N", "\u03bf": "o", "\u039f": "O", "\u03c1": "p", "\u03a1": "P",
  "\u03c4": "t", "\u03a4": "T", "\u03c5": "u", "\u03a5": "Y", "\u03c7": "x", "\u03a7": "X",
};
const CONFUSABLE_RE = new RegExp(`[${Object.keys(CONFUSABLES).join("")}]`, "gu");

function foldConfusables(text: string): string {
  return text.replace(CONFUSABLE_RE, (c) => CONFUSABLES[c] ?? c);
}

/**
 * Returns normalized renditions of `text` for signature matching: NFKC (full-width and
 * compatibility forms), confusable folding, and hidden characters either removed (joins split
 * keywords such as "ig\u00ADnore") or replaced by spaces (separates "ignore\u200Bprevious").
 */
export function matchVariants(text: string): string[] {
  const base = foldConfusables(text.normalize("NFKC"));
  let joined = "";
  let spaced = "";
  let changed = false;
  for (const ch of base) {
    if (isHiddenCodePoint(ch.codePointAt(0)!)) {
      spaced += " ";
      changed = true;
    } else {
      joined += ch;
      spaced += ch;
    }
  }
  return changed ? [joined, spaced] : [base];
}

/** Splits an identifier such as `slack_post_message`, `sendEmail`, or `fetch-URL` into lowercase words. */
export function identifierWords(name: string): string[] {
  const visible = matchVariants(name)[0] ?? name;
  return visible
    .replace(/([a-z0-9])([A-Z])/g, "$1 $2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1 $2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean);
}

/** Canonical form used to detect look-alike tool names (case, separators, width, homoglyphs, hidden chars). */
export function canonicalIdentifier(name: string): string {
  const words = identifierWords(name);
  return words.length > 0 ? words.join("_") : name;
}

function escapeCodePoint(cp: number): string {
  return `\\u{${cp.toString(16).toUpperCase()}}`;
}

/**
 * Makes untrusted text safe to print on a terminal or embed in a single-line report field:
 * C0/C1 controls, DEL, line separators, bidi controls, and suspicious hidden characters are
 * rendered as visible `\u{XX}` escapes so they cannot move the cursor, recolor, retitle, or
 * visually reorder the report.
 */
export function escapeUntrustedText(text: string): string {
  const cps = Array.from(text, (c) => c.codePointAt(0)!);
  const kinds = classify(cps);
  let out = "";
  for (let i = 0; i < cps.length; i++) {
    const cp = cps[i]!;
    const control = cp < 0x20 || (cp >= 0x7f && cp <= 0x9f) || cp === 0x2028 || cp === 0x2029;
    if (control || kinds[i] || isHardBidi(cp) || isSoftBidiMark(cp)) {
      out += escapeCodePoint(cp);
    } else {
      out += String.fromCodePoint(cp);
    }
  }
  return out;
}

const MARKDOWN_SPECIALS = /[\\`*_{}[\]()#.!|<>~$:&^@]/g;

/**
 * Escapes untrusted text for a single GitHub-Flavored-Markdown table cell. Hidden/control
 * characters are made visible first, then every ASCII punctuation character with Markdown or
 * HTML meaning is backslash-escaped so no HTML, links, images, emphasis, autolinks, math, or
 * extra table cells can be injected.
 */
export function escapeMarkdownCell(text: string): string {
  return escapeUntrustedText(text).replace(MARKDOWN_SPECIALS, (c) => `\\${c}`);
}
