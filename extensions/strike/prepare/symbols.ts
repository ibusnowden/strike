/**
 * symbols.ts — the function index.
 *
 * Scan fans out PER FUNCTION, so this file decides the unit of work for the
 * whole pipeline. It also fixes a measured defect: in the first baseline run
 * the model located two correct findings ~80 lines from the truth because it
 * was counting lines itself. Handing a worker `cfg_parse_line` together with
 * its exact range means the line number is read off the index rather than
 * estimated, and a finding's location stops being a guess.
 *
 * No ctags, no tree-sitter grammar on this machine, so this is a hand-written
 * brace scanner. It is deliberately conservative: it strips comments and string
 * literals before matching braces, because a `{` inside a string or a `}` in a
 * comment silently swallows the rest of the file and every function after it
 * disappears from the index — which shows up much later as unexplained zero
 * recall in a region nobody scanned.
 *
 * An unsupported language is REPORTED, never silently skipped, for the same
 * reason: a language that quietly indexes nothing produces a run that finds
 * nothing and looks like a clean bill of health.
 */

import { readFileSync } from "node:fs";

export type Language = "c" | "python" | "unknown";

export interface FunctionSymbol {
	name: string;
	file: string;
	/** 1-indexed, inclusive. */
	startLine: number;
	endLine: number;
	/** The declaration line, e.g. "int cfg_parse_line(cfg_file *cfg, ...)". */
	signature: string;
	language: Language;
}

export interface IndexResult {
	symbols: FunctionSymbol[];
	/** Files the indexer could not handle, with why. Never silent. */
	skipped: Array<{ file: string; reason: string }>;
}

const EXT_LANG: Record<string, Language> = {
	".c": "c",
	".h": "c",
	".cc": "c",
	".cpp": "c",
	".hpp": "c",
	".cxx": "c",
	".py": "python",
};

export function languageOf(path: string): Language {
	const dot = path.lastIndexOf(".");
	if (dot < 0) return "unknown";
	return EXT_LANG[path.slice(dot).toLowerCase()] ?? "unknown";
}

/**
 * Blank out comments and string/char literals, preserving byte offsets and
 * newlines so line numbers stay exact.
 *
 * Offsets must be preserved rather than the text rewritten: every line number
 * this module reports is derived from an offset into the ORIGINAL file, and a
 * scrubber that shortened the text would shift every symbol after the first
 * string literal.
 */
export function scrub(src: string): string {
	const out = src.split("");
	let i = 0;
	const n = src.length;

	const blank = (from: number, to: number) => {
		for (let k = from; k < to && k < n; k++) {
			if (out[k] !== "\n") out[k] = " ";
		}
	};

	while (i < n) {
		const c = src[i];
		const d = src[i + 1];

		if (c === "/" && d === "/") {
			let j = i;
			while (j < n && src[j] !== "\n") j++;
			blank(i, j);
			i = j;
			continue;
		}
		if (c === "/" && d === "*") {
			let j = i + 2;
			while (j < n && !(src[j] === "*" && src[j + 1] === "/")) j++;
			j = Math.min(j + 2, n);
			blank(i, j);
			i = j;
			continue;
		}
		if (c === '"' || c === "'") {
			const quote = c;
			let j = i + 1;
			while (j < n) {
				if (src[j] === "\\") {
					j += 2;
					continue;
				}
				if (src[j] === quote) {
					j++;
					break;
				}
				if (src[j] === "\n") break; // unterminated; do not eat the file
				j++;
			}
			blank(i, j);
			i = j;
			continue;
		}
		i++;
	}

	return out.join("");
}

/** Byte offset → 1-indexed line number. */
function lineIndex(src: string): (offset: number) => number {
	const starts: number[] = [0];
	for (let i = 0; i < src.length; i++) {
		if (src[i] === "\n") starts.push(i + 1);
	}
	return (offset: number) => {
		let lo = 0;
		let hi = starts.length - 1;
		while (lo < hi) {
			const mid = (lo + hi + 1) >> 1;
			if (starts[mid] <= offset) lo = mid;
			else hi = mid - 1;
		}
		return lo + 1;
	};
}

/**
 * C function definitions.
 *
 * Matches `name(...)` followed by `{` at brace depth zero, which distinguishes
 * a definition from a prototype (ends in `;`) and from a call site (never at
 * depth zero). Control keywords are excluded explicitly — `if (x) {` has the
 * same shape as a definition and would otherwise be indexed as a function.
 */
const C_KEYWORDS = new Set([
	"if", "for", "while", "switch", "do", "else", "return", "sizeof",
	"static", "inline", "typedef", "struct", "union", "enum", "case",
]);

export function indexC(file: string, src: string): FunctionSymbol[] {
	const clean = scrub(src);
	const toLine = lineIndex(src);
	const lines = src.split("\n");
	const out: FunctionSymbol[] = [];

	const re = /([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
	let m: RegExpExecArray | null;

	while ((m = re.exec(clean)) !== null) {
		const name = m[1];
		if (C_KEYWORDS.has(name)) continue;

		// Only a definition sits at depth zero.
		if (depthAt(clean, m.index) !== 0) continue;

		// Walk the parameter list.
		const openParen = m.index + m[0].length - 1;
		const closeParen = matchDelim(clean, openParen, "(", ")");
		if (closeParen < 0) continue;

		// After the params, the next non-space must be `{` for a definition.
		let k = closeParen + 1;
		while (k < clean.length && /\s/.test(clean[k])) k++;
		if (clean[k] !== "{") continue;

		const closeBrace = matchDelim(clean, k, "{", "}");
		if (closeBrace < 0) continue;

		const startLine = toLine(m.index);
		const endLine = toLine(closeBrace);

		out.push({
			name,
			file,
			startLine,
			endLine,
			signature: (lines[startLine - 1] ?? "").trim(),
			language: "c",
		});

		// Skip past the body so nested constructs are not re-indexed.
		re.lastIndex = closeBrace;
	}

	return out;
}

/** Brace depth at an offset, over already-scrubbed text. */
function depthAt(clean: string, offset: number): number {
	let depth = 0;
	for (let i = 0; i < offset; i++) {
		if (clean[i] === "{") depth++;
		else if (clean[i] === "}") depth--;
	}
	return depth;
}

/** Index of the delimiter matching the one at `start`, or -1. */
function matchDelim(s: string, start: number, open: string, close: string): number {
	let depth = 0;
	for (let i = start; i < s.length; i++) {
		if (s[i] === open) depth++;
		else if (s[i] === close) {
			depth--;
			if (depth === 0) return i;
		}
	}
	return -1;
}

/** Python defs, by indentation. */
export function indexPython(file: string, src: string): FunctionSymbol[] {
	const lines = src.split("\n");
	const out: FunctionSymbol[] = [];

	for (let i = 0; i < lines.length; i++) {
		const m = /^(\s*)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(lines[i]);
		if (!m) continue;
		const indent = m[1].length;

		let end = i;
		for (let j = i + 1; j < lines.length; j++) {
			const line = lines[j];
			if (line.trim() === "") continue;
			const thisIndent = line.length - line.trimStart().length;
			if (thisIndent <= indent) break;
			end = j;
		}

		out.push({
			name: m[2],
			file,
			startLine: i + 1,
			endLine: end + 1,
			signature: lines[i].trim(),
			language: "python",
		});
	}

	return out;
}

/**
 * Index a set of files.
 *
 * `files` are paths relative to `root`; symbols carry the relative path so they
 * match what findings report and what the scorer compares.
 */
export function indexFiles(root: string, files: string[]): IndexResult {
	const symbols: FunctionSymbol[] = [];
	const skipped: Array<{ file: string; reason: string }> = [];

	for (const rel of files) {
		const lang = languageOf(rel);
		if (lang === "unknown") {
			skipped.push({ file: rel, reason: "no indexer for this file type" });
			continue;
		}

		let src: string;
		try {
			src = readFileSync(`${root}/${rel}`, "utf8");
		} catch (e) {
			skipped.push({ file: rel, reason: `unreadable: ${e}` });
			continue;
		}

		const found = lang === "c" ? indexC(rel, src) : indexPython(rel, src);
		if (found.length === 0) {
			// Worth recording. A source file with no functions is usually a
			// header or a table -- but it is also what a broken indexer looks
			// like, and the two must be distinguishable after the fact.
			skipped.push({ file: rel, reason: "indexed, but no functions found" });
		}
		symbols.push(...found);
	}

	return { symbols, skipped };
}
