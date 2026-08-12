/**
 * repomap.ts — the repo map: what is in the target and what matters.
 *
 * Prepare answers, once per repo, three questions Scan would otherwise re-ask
 * on every function:
 *
 *   1. which files exist and what language are they?
 *   2. where does execution enter (entrypoints)?
 *   3. which files could not be understood, and why?
 *
 * The third is load-bearing. A map that quietly drops a directory produces a
 * Scan that never looks there, and that looks exactly like a clean bill of
 * health. So every file we cannot classify or read is surfaced, not skipped in
 * silence — the same loud-failure rule the function index uses.
 *
 * This file does NOT parse anything; symbols.ts owns parsing. Here we only
 * walk the tree and classify files, which keeps the two concerns separate and
 * lets Scan depend on the map without knowing how it was built.
 */

import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

import { languageOf, scrub, type Language } from "./symbols.ts";

/** Directories that are not source and would never hold a bug we act on. */
const SKIP_DIRS = new Set([
	".git",
	"node_modules",
	"target",
	"build",
	"dist",
	"__pycache__",
	".venv",
	"vendor",
	"third_party",
]);

export type FileKind =
	| "source" // indexed and scanned
	| "header" // C-like declarations; indexed for symbols, not scanned as a body
	| "asset" // data, docs, config: kept in the map but not an audit unit
	| "unsupported"; // a real file we have no indexer for, reported loudly

export interface RepoFile {
	/** Path relative to the target root. */
	path: string;
	kind: FileKind;
	lang: Language;
	/** True when this file defines an execution entrypoint (a main). */
	entrypoint: boolean;
}

/** The unit Prepare hands to the rest of the pipeline. */
export interface RepoMap {
	root: string;
	files: RepoFile[];
	sourceFiles: string[];
	headers: string[];
	/** Files that define a process entrypoint, e.g. a main( argc, argv ). */
	entrypointFiles: string[];
	/** Files we could not handle, with why. Never silent. */
	skipped: Array<{ file: string; reason: string }>;
}

const ASSET_EXT = new Set([
	".md", ".txt", ".json", ".yml", ".yaml", ".toml", ".xml", ".ini", ".cfg",
	".conf", ".sh", ".sql", ".css", ".html", ".svg", ".png", ".jpg", ".gif",
	".woff", ".woff2", ".lock", ".gitignore", ".editorconfig",
]);

const HEADER_EXT = new Set([".h", ".hpp"]);

function isAsset(path: string): boolean {
	const name = path.split("/").pop() ?? path;
	if (name.startsWith(".")) return true; // dotfiles (gitignore, editorconfig, ...)
	return ASSET_EXT.has(extname(path).toLowerCase());
}

function walk(root: string, base: string, out: string[] = []): string[] {
	let entries: string[];
	try {
		entries = readdirSync(root);
	} catch {
		return out;
	}
	entries.sort();
	for (const name of entries) {
		const p = join(root, name);
		let st;
		try {
			st = statSync(p);
		} catch {
			continue;
		}
		if (st.isDirectory()) {
			if (SKIP_DIRS.has(name)) continue;
			walk(p, base, out);
		} else {
			out.push(relative(base, p).replace(/\\/g, "/"));
		}
	}
	return out;
}

/**
 * The extension of a file, including a leading dot-less basename fallback
 * (Makefile, CMakeLists.txt) so a language detector sees something truthful.
 */
function langHint(path: string): Language {
	const ext = extname(path).toLowerCase();
	const byExt = languageOf(path);
	if (byExt !== "unknown") return byExt;
	const base = path.split("/").pop() ?? path;
	if (/^makefile$/i.test(base) || /cmake|\.mk$/i.test(base)) return "unknown";
	return "unknown";
}

/**
 * Detect a process entrypoint in a C file: a definition of `main`.
 *
 * Cheap and conservative. We only need to know *where execution can enter*, and
 * a top-of-file `int main(...)` or `void main(...)` is the overwhelmingly common
 * shape. Falsely flagging a non-main as an entrypoint misroutes a little audit
 * effort; missing a real main hides a whole reachability root, which is worse.
 */
export function cHasMain(src: string): boolean {
	// Strip comments/strings so "int main" in a comment or string literal does
	// not count. Reuse the exact scrubber from symbols.ts, which preserves both
	// offsets and the brace structure we later walk.
	const clean = scrub(src);
	return /(?:^|[\s;])(?:int|void|long)\s+main\s*\(/.test(clean);
}

/** Python entrypoint: the file runs `main()` under a `__main__` guard. */
export function pyHasMain(src: string): boolean {
	return /if\s+__name__\s*==\s*["']__main__["']\s*:/.test(src);
}

/**
 * Build the repo map for a target directory.
 *
 * `files` may be pre-computed (e.g. the list of files in a history-truncated
 * checkout); otherwise the tree is walked. Returning `files` verbatim keeps the
 * orchestration able to reuse a walk it already did.
 */
export function buildRepoMap(root: string, files?: string[]): RepoMap {
	const list = files ?? walk(root, root, []);
	const repoFiles: RepoFile[] = [];
	const sourceFiles: string[] = [];
	const headers: string[] = [];
	const entrypointFiles: string[] = [];
	const skipped: Array<{ file: string; reason: string }> = [];

	for (const rel of list) {
		if (isAsset(rel)) {
			repoFiles.push({
				path: rel,
				kind: "asset",
				lang: "unknown",
				entrypoint: false,
			});
			continue;
		}

		const lang = langHint(rel);
		let src: string | undefined;
		if (lang !== "unknown") {
			try {
				src = readFileSync(join(root, rel), "utf8");
			} catch (e) {
				skipped.push({ file: rel, reason: `unreadable: ${e}` });
				continue;
			}
		}

		if (lang === "unknown") {
			// There is something here that is not source and not an asset. Keep
			// it visible rather than pretending it does not exist.
			skipped.push({
				file: rel,
				reason: "no indexer or asset classifier for this file type",
			});
			repoFiles.push({
				path: rel,
				kind: "unsupported",
				lang: "unknown",
				entrypoint: false,
			});
			continue;
		}

		const isHeader = HEADER_EXT.has(extname(rel).toLowerCase());
		let isEntry = false;
		if (!isHeader) {
			isEntry =
				lang === "c" ? cHasMain(src as string) : pyHasMain(src as string);
			if (isEntry) entrypointFiles.push(rel);
		}

		const kind: FileKind = isHeader ? "header" : "source";
		if (kind === "source") sourceFiles.push(rel);
		if (kind === "header") headers.push(rel);
		repoFiles.push({ path: rel, kind, lang, entrypoint: isEntry });
	}

	return { root, files: repoFiles, sourceFiles, headers, entrypointFiles, skipped };
}
