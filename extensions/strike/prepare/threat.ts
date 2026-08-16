/**
 * threat.ts — the threat model: which functions move risky input.
 *
 * The threat model is Prepare's answer to "where should Scan spend its budget
 * first?". It does not find bugs; it ranks functions by the danger of the
 * operations their bodies touch, combined with whether user-controlled code can
 * plausibly reach them. That ranking, not the raw symbol list, is the work
 * queue Scan fans out over, so the model decides where a fixed budget goes and
 * the project's precision depends on it not being arbitrary.
 *
 * Two inputs feed it:
 *
 *   1. Sink presence. A function that calls `memcpy` into a caller-supplied
 *      pointer, or interpolates a string into `/bin/sh -c`, or routes an
 *      attacker string through a format argument, has a concrete dangerous
 *      operation we can name as a CWE. Sinks are per-language tables; an
 *      operation that is dangerous in one language is sometimes innocuous in
 *      another, and a shared table would produce confident nonsense.
 *
 *   2. Reachability. A sink unreachable from any entrypoint is lower priority
 *      than one that is, not zero priority -- "unreachable" from the call graph
 *      does not mean unreachable in the program (we do not resolve function
 *      pointers, signal handlers, or indirect calls), it means we could not show
 *      a path. So reachability biases, it does not decide.
 *
 * The classifier is mechanical and deliberately false-positive-friendly: a
 * keyword is a sink even when the surrounding code bounds it. The bound will be
 * discovered by the auditor in Scan. What the model must not do is silently drop
 * a function that any human would look at first.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { scrub, type FunctionSymbol, type Language } from "./symbols.ts";
import {
	buildCallGraph,
	nodeKey,
	reachableFrom,
	type CallGraph,
} from "./callgraph.ts";
import type { RepoMap } from "./repomap.ts";

export type Risk = "high" | "medium" | "low" | "none";

export interface Sink {
	id: string;
	cwe: string;
	risk: Exclude<Risk, "none">;
	re: RegExp;
	note: string;
}

interface SinkHit {
	id: string;
	cwe: string;
	risk: Exclude<Risk, "none">;
}

/** C sinks: the memory-safety and injection ops this audit cares about. */
const C_SINKS: Sink[] = [
	{ id: "uncopy", cwe: "CWE-787", risk: "high", re: /\b(strcpy|strcat|sprintf|vsprintf|gets)\s*\(/i, note: "unbounded copy/format into fixed buffer" },
	{ id: "memcpy", cwe: "CWE-787", risk: "medium", re: /\b(memcpy|memmove|memset|copymem)\s*\(/i, note: "raw memory write; size must be checked against dst capacity" },
	{ id: "alloc", cwe: "CWE-190", risk: "medium", re: /\b(malloc|calloc|realloc|alloca)\s*\(/i, note: "allocation; count*size can wrap" },
	{ id: "free", cwe: "CWE-415", risk: "medium", re: /\bfree\s*\(/i, note: "free; double free / UAF on error paths" },
	// Two shapes: the format-plus-args call (the comma), and the single-argument
	// `printf(buf)` whose first — and format — argument is plainly not a string
	// literal. The second shape is the classic CWE-134 and needs no comma, so a
	// comma-required pattern silently drops exactly the worst case.
	{ id: "fmt", cwe: "CWE-134", risk: "high", re: /\b(fprintf|printf|syslog)\s*\((?:[^,)]*,|\s*[a-zA-Z_(])/i, note: "format string; check the format arg is not attacker data" },
	{ id: "exec", cwe: "CWE-78", risk: "high", re: /\b(system|popen|execl|execv|execvp|execve)\s*\(/i, note: "runs a shell command built from input" },
	{ id: "strtol", cwe: "CWE-190", risk: "low", re: /\b(strtol|strtoul|atoi|atol)\s*\(/i, note: "numeric parse without full range/errno handling" },
	{ id: "snprintf", cwe: "CWE-134", risk: "medium", re: /\bsn?printf\s*\(/i, note: "printf family with a size; bounded when the size is right" },
];

/** Python sinks: injection, deserialization, eval. */
const PY_SINKS: Sink[] = [
	{ id: "shell", cwe: "CWE-78", risk: "high", re: /\b(os\.system|os\.popen|subprocess\.(?:run|call|popen|Popen|check_output|check_call))\s*\(/i, note: "shell/subprocess call; shell=True + untrusted arg injects commands" },
	{ id: "eval", cwe: "CWE-95", risk: "high", re: /\b(eval|exec|execfile)\s*\(/i, note: "evaluation of dynamic code" },
	{ id: "unpickle", cwe: "CWE-502", risk: "high", re: /\b(pickle\.loads|pickle\.load|marshal\.loads?|yaml\.load)\b/i, note: "unsafe deserialization" },
	{ id: "sqli", cwe: "CWE-89", risk: "high", re: /\b(?:sqlite3|psycopg2|MySQLdb)\b|\.execute\s*\(/i, note: "DB execute; a string-built query is injectable" },
	{ id: "path", cwe: "CWE-22", risk: "low", re: /\b(open|os\.path\.join|Path)\s*\(/i, note: "file access; attacker path could escape sandbox" },
];

const SINK_TABLE: Record<Language, Sink[] | undefined> = {
	c: C_SINKS,
	python: PY_SINKS,
	unknown: undefined,
};

/** Match sinks in a cleaned body, deduplicated, in table order. */
export function scanSinks(lang: Language, cleanBody: string): SinkHit[] {
	const table = SINK_TABLE[lang];
	if (!table) return [];
	const out: SinkHit[] = [];
	const seen = new Set<string>();
	for (const sink of table) {
		if (seen.has(sink.id)) continue;
		if (sink.re.test(cleanBody)) {
			seen.add(sink.id);
			out.push({ id: sink.id, cwe: sink.cwe, risk: sink.risk });
		}
	}
	return out;
}

export interface ThreatEntry {
	key: string;
	file: string;
	name: string;
	lang: Language;
	signature: string;
	startLine: number;
	endLine: number;
	/** True when reachable from an entrypoint through the static call graph. */
	reachable: boolean;
	/** Sink ids present in the body. */
	sinks: string[];
	cwes: string[];
	maxRisk: Risk;
	/** Sortable priority: reachable matters, then the worst sink risk. */
	priority: number;
}

export interface ThreatModel {
	entries: ThreatEntry[];
	/** Sink ids that appear anywhere in the target, deduplicated. */
	coveredSinks: string[];
	/** Counts of functions by risk band, for the Prepare summary. */
	bands: Record<Exclude<Risk, "none">, number>;
}

const RISK_WEIGHT: Record<Exclude<Risk, "none">, number> = {
	high: 3,
	medium: 2,
	low: 1,
};

/**
 * Build the threat model.
 *
 * `repomap` supplies entrypoint files; functions named `main` in those files
 * are the reachability roots. Readability of the model is preserved in the
 * returned entries, so Scan can present them almost verbatim.
 */
export function buildThreatModel(
	root: string,
	symbols: FunctionSymbol[],
	repomap: RepoMap,
	cg?: CallGraph,
): ThreatModel {
	const graph = cg ?? buildCallGraph(root, symbols);

	// Reachability roots: only the `main` symbols defined in an entrypoint file.
	// A file that contains main often also contains helpers; rooting at all of
	// them would mark every helper reachable, which empties the distinction the
	// reachability input exists to draw.
	const roots = [
		...new Set(
			symbols
				.filter((s) => repomap.entrypointFiles.includes(s.file) && s.name === "main")
				.map((s) => nodeKey(s.file, s.name)),
		),
	];
	const reachable = reachableFrom(graph, roots);

	// Cache scrubbed source per file.
	const sourceByFile = new Map<string, string>();
	const cleanOf = (file: string): string => {
		let clean = sourceByFile.get(file);
		if (clean === undefined) {
			clean = scrub(readFileSync(join(root, file), "utf8"));
			sourceByFile.set(file, clean);
		}
		return clean;
	};

	const entries: ThreatEntry[] = [];
	const coveredSinks = new Set<string>();
	const bands: Record<Exclude<Risk, "none">, number> = { high: 0, medium: 0, low: 0 };

	for (const s of symbols) {
		const key = nodeKey(s.file, s.name);
		const clean = cleanOf(s.file);
		const lines = clean.split("\n");
		const body = lines.slice(s.startLine - 1, s.endLine).join("\n");
		const hits = scanSinks(s.language, body);
		const isReachable = reachable.has(key);

		let maxRisk: Risk = "none";
		let total = 0;
		for (const h of hits) coveredSinks.add(h.id);
		for (const h of hits) {
			if (maxRisk === "none" || RISK_WEIGHT[h.risk] > RISK_WEIGHT[maxRisk as Exclude<Risk, "none">]) {
				maxRisk = h.risk;
			}
			total += RISK_WEIGHT[h.risk];
		}
		// Reachability dominates; then the worst sink's band; then how many
		// sinks. A lone high sink (30) still outranks two mediums (40), which
		// is the ordering a human reviewer would want: CWE-134 format string
		// is worse than an as-yet-unproven memcpy.
		const priority =
			(isReachable ? 100 : 0) +
			(maxRisk === "none" ? 0 : RISK_WEIGHT[maxRisk as Exclude<Risk, "none">] * 20) +
			total;
		if (maxRisk !== "none") bands[maxRisk as Exclude<Risk, "none">] += 1;

		entries.push({
			key,
			file: s.file,
			name: s.name,
			lang: s.language,
			signature: s.signature,
			startLine: s.startLine,
			endLine: s.endLine,
			reachable: isReachable,
			sinks: hits.map((h) => h.id),
			cwes: [...new Set(hits.map((h) => h.cwe))],
			maxRisk,
			priority,
		});
	}

	entries.sort((a, b) => b.priority - a.priority);

	return { entries, coveredSinks: [...coveredSinks].sort(), bands };
}
