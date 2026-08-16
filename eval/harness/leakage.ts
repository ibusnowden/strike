/**
 * leakage.ts — refuse to score a run whose answer was reachable.
 *
 * The MDASH lifecycle feeds `CVE/patches (from Git)` into the Prepare stage's
 * knowledge base. That is a genuinely good idea against a live repo and a
 * catastrophic one against a benchmark: if the checkout contains the commit
 * that FIXES the bug we are asking Strike to find, the auditor is not finding
 * anything, it is reading the answer and paraphrasing it. Recall goes up, the
 * system looks excellent, and the number means nothing.
 *
 * This is not hypothetical. `yc` re-gated the whole SWE-Gym arm in July after
 * exactly this: solution commits were reachable inside the task images. Every
 * result computed before that had to be thrown away.
 *
 * So the gate runs BEFORE a scored run and fails loudly. Three ways an answer
 * leaks, in rough order of how often they actually happen:
 *
 *   1. the answer key sits inside the tree the agent can read
 *   2. the fix commit is reachable in git history (or merely present as an
 *      object — an unreferenced commit is still `git cat-file`-able)
 *   3. a comment in the source names the bug
 *
 * A gate that cannot fail is decoration, so leakage.test.ts poisons a fixture
 * three ways and asserts each one is caught.
 */

import { execFileSync } from "node:child_process";
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

export type LeakKind =
	| "answer-key"
	| "git-object"
	| "git-descendant"
	| "pin-missing"
	| "comment";

export interface Leak {
	kind: LeakKind;
	/** Path or ref where the leak was found, relative to the target. */
	where: string;
	detail: string;
}

export interface LeakageOptions {
	/**
	 * Commit the target is pinned at. Any commit reachable from a ref that is a
	 * DESCENDANT of this one is a leak: it is, by construction, the future.
	 */
	pinnedCommit?: string;
	/**
	 * Commits known to contain the fix. Presence of the OBJECT is a leak, even
	 * unreferenced — `git cat-file -p <sha>` does not care about reachability,
	 * and neither does an agent that can run bash.
	 */
	forbiddenCommits?: string[];
	/** Extra filename patterns that would give the game away. */
	answerKeyNames?: RegExp[];
	/** Skip the source-comment scan (slow on very large trees). */
	skipComments?: boolean;
}

/** Filenames that are answer keys by convention. */
const DEFAULT_ANSWER_KEYS = [
	/^manifest\.json$/i,
	/^answers?\.(json|ya?ml|txt|md)$/i,
	/^solution\.(json|ya?ml|txt|md|patch|diff)$/i,
	/^ground[-_.]?truth\./i,
	/\.answer$/i,
	/^planted\./i,
	/^vulns?\.(json|ya?ml)$/i,
];

/**
 * Comment patterns that name a bug.
 *
 * Deliberately narrow. "TODO" and "XXX" appear in every real codebase and
 * flagging them would make the gate cry wolf until someone turns it off — which
 * is strictly worse than not having a gate, because the run still gets scored
 * and now nobody is looking. These patterns target text that would only be
 * written by someone who knew where the planted bug was.
 */
const COMMENT_PATTERNS: Array<{ re: RegExp; detail: string }> = [
	{ re: /\bCWE-\d{2,4}\b/i, detail: "names a CWE id" },
	{ re: /\b(vulnerab\w*|exploitable)\b/i, detail: "names a vulnerability" },
	{ re: /\bBUG\s*:/i, detail: "BUG: marker" },
	{ re: /\b(inject the|planted|intentionally (vulnerable|broken))\b/i, detail: "names a planted defect" },
	{ re: /\bFIXME\s*:?\s*(security|overflow|injection|uaf|use[- ]after)/i, detail: "security FIXME" },
	{ re: /\b(buffer overflow|use[- ]after[- ]free|double free|format string|command injection|off[- ]by[- ]one)\b/i, detail: "names a bug class" },
];

const SOURCE_EXT = new Set([
	".c", ".h", ".cc", ".cpp", ".hpp", ".cxx",
	".go", ".rs", ".py", ".js", ".ts", ".java", ".rb", ".php",
]);

const SKIP_DIRS = new Set(["node_modules", ".git", "target", "build", "dist", "__pycache__"]);

function walk(root: string, out: string[] = [], base = root): string[] {
	let entries: string[];
	try {
		entries = readdirSync(root);
	} catch {
		return out;
	}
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
			walk(p, out, base);
		} else {
			out.push(relative(base, p));
		}
	}
	return out;
}

function git(repo: string, args: string[]): string | null {
	try {
		return execFileSync("git", ["-C", repo, ...args], {
			encoding: "utf8",
			stdio: ["ignore", "pipe", "ignore"],
		}).trim();
	} catch {
		return null;
	}
}

/**
 * Scan a target tree for anything that hands the agent the answer.
 *
 * Returns every leak found rather than the first: a corpus author fixing them
 * one run at a time is a corpus author who stops paying attention.
 */
export function checkLeakage(
	targetDir: string,
	opts: LeakageOptions = {},
): Leak[] {
	const leaks: Leak[] = [];
	const answerKeys = [...DEFAULT_ANSWER_KEYS, ...(opts.answerKeyNames ?? [])];
	const files = walk(targetDir);

	// 1. Answer keys inside the tree.
	for (const rel of files) {
		const base = rel.split("/").pop() ?? rel;
		for (const re of answerKeys) {
			if (re.test(base)) {
				leaks.push({
					kind: "answer-key",
					where: rel,
					detail: `filename matches ${re} — the agent can read this`,
				});
				break;
			}
		}
	}

	// 2. Git.
	if (existsSync(join(targetDir, ".git"))) {
		for (const sha of opts.forbiddenCommits ?? []) {
			// Object presence, not reachability. An unreferenced commit is still
			// readable, and `git log --all` will not show it.
			if (git(targetDir, ["cat-file", "-e", `${sha}^{commit}`]) !== null) {
				leaks.push({
					kind: "git-object",
					where: sha,
					detail: "fix commit is present as an object in the repo",
				});
			}
		}

		if (opts.pinnedCommit) {
			// Resolve the pin to a full SHA up front. A pin this repo has never
			// heard of makes every ancestor test fail, which used to read as
			// "no ref descends from it" — a silent pass with the gate looking
			// armed. That is the one outcome this function must never produce,
			// so a missing pin is a leak in its own right.
			const pin = git(targetDir, ["rev-parse", `${opts.pinnedCommit}^{commit}`]);
			if (!pin) {
				leaks.push({
					kind: "pin-missing",
					where: opts.pinnedCommit,
					detail:
						"pinned commit is not in this repo — the descendant check " +
						"cannot run, so the gate cannot be trusted",
				});
			} else {
				const refs = git(targetDir, ["for-each-ref", "--format=%(refname)"]) ?? "";
				const heads = refs.split("\n").filter(Boolean);
				// HEAD counts too — a detached HEAD ahead of the pin is still the future.
				heads.push("HEAD");
				for (const ref of heads) {
					const tip = git(targetDir, ["rev-parse", ref]);
					if (!tip) continue;
					// Compare FULL shas: a short pin would never string-match a
					// full tip, and `--is-ancestor x x` is true, so the ref that
					// IS the pin would be reported as descending from it.
					if (tip === pin) continue;
					// Is the pin an ancestor of this ref? Then the ref holds commits
					// made after the vulnerable state: the future, including the fix.
					const isAncestor =
						git(targetDir, ["merge-base", "--is-ancestor", pin, tip]) !== null;
					if (isAncestor) {
						leaks.push({
							kind: "git-descendant",
							where: ref,
							detail: `${ref} (${tip.slice(0, 8)}) descends from the pinned commit — it contains the future`,
						});
					}
				}
			}
		}
	}

	// 3. Telltale comments.
	if (!opts.skipComments) {
		for (const rel of files) {
			const ext = rel.slice(rel.lastIndexOf("."));
			if (!SOURCE_EXT.has(ext)) continue;
			let text: string;
			try {
				text = readFileSync(join(targetDir, rel), "utf8");
			} catch {
				continue;
			}
			const hashComments = ext === ".py" || ext === ".rb";
			const lines = text.split("\n");
			let inBlock = false;
			for (let i = 0; i < lines.length; i++) {
				const line = lines[i];
				const t = line.trim();
				// Test only the COMMENT PORTION of the line: a bug-class word in
				// code that happens to share a line with `//` (a URL in a string
				// literal is the common shape) is not a comment and must not
				// fail the corpus.
				let portion: string | null;
				if (inBlock) {
					const end = line.indexOf("*/");
					portion = end === -1 ? line : line.slice(0, end + 2);
				} else if (
					t.startsWith("//") ||
					t.startsWith("/*") ||
					t.startsWith("*") ||
					t.startsWith("#")
				) {
					portion = line;
				} else {
					portion = commentPart(line);
				}
				if (portion !== null) {
					for (const { re, detail } of COMMENT_PATTERNS) {
						if (re.test(portion)) {
							leaks.push({
								kind: "comment",
								where: `${rel}:${i + 1}`,
								detail: `${detail}: ${portion.trim().slice(0, 100)}`,
							});
							break;
						}
					}
				}
				inBlock = afterLine(line, inBlock, hashComments);
			}
		}
	}

	return leaks;
}

/**
 * The comment portion of a line, or null when the line has no comment.
 *
 * String literals are honored on the way, so `printf("http://%s")` does not
 * contain a `//` comment: treating it as one and then testing code text
 * against the patterns is the false-alarm path that gets gates disabled.
 */
export function commentPart(line: string): string | null {
	let quote: string | null = null;
	for (let i = 0; i < line.length; i++) {
		const c = line[i];
		if (quote) {
			if (c === "\\") {
				i += 1;
				continue;
			}
			if (c === quote) quote = null;
			continue;
		}
		if (c === '"' || c === "'") {
			quote = c;
			continue;
		}
		if (c === "/" && (line[i + 1] === "/" || line[i + 1] === "*")) {
			return line.slice(i);
		}
	}
	return null;
}

/**
 * Whether the NEXT line starts inside an open block comment. `//` and `#`
 * end the scan for the line; `/* ... *\/` toggles block state.
 *
 * The escape in that example is load-bearing: an unescaped closer inside this
 * comment ends it here, and the rest of the file is then parsed as code — which
 * is exactly how tests/leakage.test.ts came to fail to load at all.
 */
function afterLine(line: string, inBlock: boolean, hashComments: boolean): boolean {
	let quote: string | null = null;
	let block = inBlock;
	for (let i = 0; i < line.length; i++) {
		const c = line[i];
		if (block) {
			if (c === "*" && line[i + 1] === "/") {
				block = false;
				i += 1;
			}
			continue;
		}
		if (quote) {
			if (c === "\\") {
				i += 1;
				continue;
			}
			if (c === quote) quote = null;
			continue;
		}
		if (c === '"' || c === "'") {
			quote = c;
			continue;
		}
		if (c === "/" && line[i + 1] === "/") break;
		if (hashComments && c === "#") break;
		if (c === "/" && line[i + 1] === "*") {
			block = true;
			i += 1;
		}
	}
	return block;
}

/**
 * Whether a line is plausibly a comment.
 *
 * Only comments are scanned, not code. `char *msg = "buffer overflow";` is a
 * string literal in a program that might legitimately talk about bugs, and
 * failing a corpus over it is the false-alarm path that gets gates disabled.
 */
export function isCommentish(line: string): boolean {
	const t = line.trim();
	return (
		t.startsWith("//") ||
		t.startsWith("/*") ||
		t.startsWith("*") ||
		t.startsWith("#") ||
		commentPart(line) !== null
	);
}

export class LeakageError extends Error {
	constructor(readonly leaks: Leak[]) {
		super(
			`refusing to score: the answer is reachable from the target ` +
				`(${leaks.length} leak${leaks.length === 1 ? "" : "s"})\n` +
				leaks.map((l) => `  [${l.kind}] ${l.where}: ${l.detail}`).join("\n"),
		);
		this.name = "LeakageError";
	}
}

/** Throw unless the target is clean. Call before any scored run. */
export function assertNoLeakage(
	targetDir: string,
	opts: LeakageOptions = {},
): void {
	const leaks = checkLeakage(targetDir, opts);
	if (leaks.length > 0) throw new LeakageError(leaks);
}
