/**
 * view.ts — what an auditor is allowed to see, and how it is rendered.
 *
 * Two jobs, both of which exist because of a measured failure.
 *
 * NUMBERING. In the baseline run the model reported two genuine bugs at lines
 * 34 and 43 whose real locations were 113 and 122, because it was counting lines
 * itself from a bare source excerpt. Every view produced here carries the file's
 * real line numbers in a gutter, so the auditor's job is to copy a number rather
 * than derive one. This is also why the excerpt is never re-indented or
 * re-wrapped: the text an auditor quotes has to be the text that is in the file.
 *
 * CONFINEMENT. `strike_source` is a tool a model drives with a path it chooses,
 * inside a system whose whole purpose is analysing hostile code. Resolving that
 * path and checking it stays under the target root is the difference between a
 * code reader and an arbitrary file reader — and the auditor has no business
 * reading anything outside the repo under review anyway, so the check costs
 * nothing real.
 */

import { readFileSync, realpathSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import type { CallGraph } from "../prepare/callgraph.ts";
import { nodeKey } from "../prepare/callgraph.ts";
import type { ScanUnit } from "../prepare/index.ts";

/** Lines of context shown around an explicitly requested range. */
export const CONTEXT_PAD = 3;

/** Hard cap on a single source view, so one tool call cannot eat the window. */
export const MAX_VIEW_LINES = 400;

/**
 * Render `[from, to]` of `src` with a right-aligned line-number gutter.
 *
 * Both bounds are 1-indexed and inclusive, and are clamped to the file rather
 * than rejected: an auditor asking for 20 lines of context at the end of a file
 * should get what exists, not an error it has to spend a turn recovering from.
 */
export function numberLines(src: string, from: number, to: number): string {
	const lines = src.split("\n");
	const lo = Math.max(1, Math.floor(from));
	const hi = Math.min(lines.length, Math.floor(to));
	if (hi < lo) return "";

	const width = String(hi).length;
	const out: string[] = [];
	for (let n = lo; n <= hi; n++) {
		out.push(`${String(n).padStart(width)} | ${lines[n - 1] ?? ""}`);
	}
	return out.join("\n");
}

export class PathEscape extends Error {}

/**
 * Resolve a model-supplied path against the target root, refusing escapes.
 *
 * Symlinks are resolved before the check where the path exists, because a
 * symlink inside the repo pointing at /etc is exactly the case a prefix test on
 * the unresolved string would wave through.
 */
export function resolveInRoot(root: string, rel: string): string {
	const rootReal = realpathSync(root);
	const joined = isAbsolute(rel) ? resolve(rel) : resolve(rootReal, rel);

	let real: string;
	try {
		real = realpathSync(joined);
	} catch {
		// Not present: the prefix test on the resolved-but-nonexistent path is
		// still meaningful, and the caller gets a clean "no such file".
		real = joined;
	}

	if (real !== rootReal && !real.startsWith(`${rootReal}/`)) {
		throw new PathEscape(
			`path is outside the repo under review: ${rel}. Auditors may only read ` +
				`files inside the target.`,
		);
	}
	return real;
}

/** A numbered view of a file range, confined to the target root. */
export function sourceView(
	root: string,
	rel: string,
	from: number,
	to: number,
): string {
	const abs = resolveInRoot(root, rel);
	const src = readFileSync(abs, "utf8");
	const hi = Math.min(to, from + MAX_VIEW_LINES - 1);
	const body = numberLines(src, from, hi);
	const truncated =
		to > hi ? `\n… truncated at ${MAX_VIEW_LINES} lines; request a later range\n` : "";
	return `${rel}\n${body}${truncated}`;
}

/** The unit's own body, numbered — the auditor's starting material. */
export function unitView(root: string, unit: ScanUnit): string {
	return sourceView(root, unit.file, unit.startLine, unit.endLine);
}

export interface Neighbour {
	name: string;
	file: string;
	signature: string;
	startLine: number;
	endLine: number;
}

export interface UnitContext {
	callers: Neighbour[];
	callees: Neighbour[];
}

/**
 * Who calls this function, and what it calls.
 *
 * This is the interprocedural half of the unit of work, and without it a
 * per-function scan cannot see two of the three bugs the baseline missed: the
 * double free is only a double free because `cfg_close` frees the same field
 * later, and the format string is only reachable because `cfg_dump` routes
 * config values into the logging helper. Neither fact is visible in the
 * function that contains the defect.
 *
 * The call graph over-approximates (see callgraph.ts), so a neighbour listed
 * here is a candidate to read, not a proven runtime edge. That is the right
 * error: showing one function too many costs a tool call, hiding one costs the
 * finding.
 */
export function unitContext(cg: CallGraph, unit: ScanUnit): UnitContext {
	const key = nodeKey(unit.file, unit.name);
	const byKey = new Map(cg.nodes.map((n) => [n.key, n]));
	const lift = (keys: string[]): Neighbour[] =>
		keys
			.map((k) => byKey.get(k))
			.filter((n): n is NonNullable<typeof n> => n !== undefined)
			.map((n) => ({
				name: n.name,
				file: n.file,
				signature: n.signature,
				startLine: n.startLine,
				endLine: n.endLine,
			}));

	return {
		callers: lift(cg.calledBy.get(key) ?? []),
		callees: lift(cg.calls.get(key) ?? []),
	};
}

/** Render the neighbour lists for the model, including the empty case. */
export function formatContext(ctx: UnitContext): string {
	const fmt = (n: Neighbour) =>
		`  ${n.file}:${n.startLine}-${n.endLine}  ${n.signature || n.name}`;
	const out: string[] = [];

	out.push(
		ctx.callers.length
			? `called by (${ctx.callers.length}):\n${ctx.callers.map(fmt).join("\n")}`
			: "called by: nothing in this repo calls it. It may still be public API " +
					"reached from outside, so do not treat that as unreachable.",
	);
	out.push(
		ctx.callees.length
			? `calls (${ctx.callees.length}):\n${ctx.callees.map(fmt).join("\n")}`
			: "calls: no functions defined in this repo.",
	);
	return out.join("\n\n");
}

export interface SearchHit {
	file: string;
	line: number;
	/** Enclosing function, when the hit falls inside an indexed one. */
	func?: string;
	text: string;
}

/**
 * Find every mention of a symbol across the indexed source.
 *
 * The call graph is not enough, and the corpus shows exactly where it runs out.
 * `cfg_grow` frees `cfg->entries` on the realloc failure path and leaves it
 * dangling; `cfg_close` frees the same field again. That is the planted double
 * free — and `cfg_close` is neither a caller nor a callee of `cfg_grow`. The two
 * functions are related only by the object they touch, which is a relation the
 * call graph does not model at all.
 *
 * So an auditor that can only walk call edges cannot reach the evidence for a
 * bug it has been told to look for. Search is the primitive that closes that:
 * cheap, over-approximate in the same direction as everything else here (a
 * mention is a candidate, not a proof), and general enough to answer the same
 * question for globals, struct fields and helper names alike.
 *
 * Hits are attributed to their enclosing function from the symbol index, so the
 * auditor gets "cfg_close frees it too" rather than a bare line number it would
 * have to go and place itself.
 */
export function searchRepo(
	root: string,
	files: string[],
	symbols: Array<{ file: string; name: string; startLine: number; endLine: number }>,
	pattern: string,
	max = 60,
): SearchHit[] {
	// Treated as a literal. An auditor searching for `cfg->entries` or `p[i]`
	// should not have those characters silently reinterpreted as regex syntax,
	// and a malformed pattern should not fail the pass.
	const needle = pattern.trim();
	if (!needle) return [];

	const byFile = new Map<string, typeof symbols>();
	for (const s of symbols) {
		const arr = byFile.get(s.file) ?? [];
		arr.push(s);
		byFile.set(s.file, arr);
	}

	const hits: SearchHit[] = [];
	for (const rel of files) {
		let src: string;
		try {
			src = readFileSync(resolveInRoot(root, rel), "utf8");
		} catch {
			continue;
		}
		const lines = src.split("\n");
		for (let i = 0; i < lines.length; i++) {
			if (!lines[i].includes(needle)) continue;
			const line = i + 1;
			const owner = (byFile.get(rel) ?? []).find(
				(s) => line >= s.startLine && line <= s.endLine,
			);
			hits.push({ file: rel, line, func: owner?.name, text: lines[i].trim() });
			if (hits.length >= max) return hits;
		}
	}
	return hits;
}

export function formatHits(hits: SearchHit[], pattern: string, max: number): string {
	if (hits.length === 0) return `no mention of ${pattern} in the indexed source`;
	const head = hits.map(
		(h) => `  ${h.file}:${h.line}${h.func ? ` in ${h.func}` : ""}  | ${h.text}`,
	);
	const more =
		hits.length >= max ? `\n… stopped at ${max} hits; narrow the pattern` : "";
	return `${hits.length} mention(s) of ${pattern}:\n${head.join("\n")}${more}`;
}

/**
 * The opening prompt for one pass.
 *
 * Everything Prepare knows about the unit goes in up front — sinks, risk band,
 * reachability, exact range — because the alternative is the auditor spending
 * its first two turns rediscovering facts we already computed, out of a budget
 * of eight.
 */
export function auditTask(root: string, unit: ScanUnit, ctx: UnitContext): string {
	const sinks = unit.sinks.length
		? `${unit.sinks.join(", ")} (${unit.cwes.join(", ")})`
		: "none that the sink table names — judge the code on its own terms";

	return [
		`Audit this function.`,
		``,
		`  function   ${unit.name}`,
		`  file       ${unit.file}`,
		`  lines      ${unit.startLine}-${unit.endLine}`,
		`  language   ${unit.lang}`,
		`  sinks      ${sinks}`,
		`  reachable  ${
			unit.reachable
				? "yes, from an entrypoint in this repo"
				: "no path found from an entrypoint — this is weak evidence, not proof " +
					"it is dead code"
		}`,
		``,
		`Source, with real line numbers:`,
		``,
		unitView(root, unit),
		``,
		formatContext(ctx),
		``,
		`Read the neighbours you need with strike_source before deciding. Record ` +
			`each real defect with strike_finding_add, then summarise in two or ` +
			`three sentences.`,
	].join("\n");
}
