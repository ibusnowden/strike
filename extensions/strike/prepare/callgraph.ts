/**
 * callgraph.ts — who calls whom, and what is reachable from entrypoints.
 *
 * Scan hands a worker one function at a time, but a bug is only interesting if
 * attacker (or at least user) input can reach the code path. Reachability is the
 * cheapest first cut at that: a sink that is reachable from an entrypoint is a
 * candidate; one that is not costs nothing to prove either way, so proving the
 * reachable set first is where the effort should go.
 *
 * The graph is deliberately coarse. It is derived from the SAME brace-scanned
 * source that produced the function index, so it inherits that module's
 * guarantees: comments and strings are scrubbed before identifiers are matched,
 * and a brace inside a string cannot corrupt the parse. We do not resolve
 * function pointers or indirect calls, and we make no promise that an edge is a
 * runtime call -- an identifier followed by `(` inside a body is a call site,
 * full stop. That over-approximates (a dead branch still adds an edge), which is
 * the right error for a filter: we prefer to audit a function we did not need to
 * rather than skip one we did.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import { scrub, type FunctionSymbol, type Language } from "./symbols.ts";

export interface CallNode {
	key: string;
	file: string;
	name: string;
	lang: Language;
	signature: string;
	startLine: number;
	endLine: number;
}

export interface CallGraph {
	nodes: CallNode[];
	/** node key -> keys it calls. */
	calls: Map<string, string[]>;
	/** node key -> keys that call it. */
	calledBy: Map<string, string[]>;
}

/** Identity of a function across files. `file` disambiguates static names. */
export function nodeKey(file: string, name: string): string {
	return `${file}::${name}`;
}

/**
 * Extract called identifiers from one function's body.
 *
 * Lines are 1-indexed inclusive. We slice the scrubbed text between start and
 * end line, then match `identifier(` occurrences and keep only those that name a
 * known function, which drops control keywords and libc calls out of the edges
 * without a keyword list.
 */
export function calleesOf(
	symbol: FunctionSymbol,
	cleanLines: string[],
): string[] {
	const out: string[] = [];
	const from = symbol.startLine - 1;
	const to = Math.min(symbol.endLine, cleanLines.length);
	const body = cleanLines.slice(from, to).join("\n");
	const re = /([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
	let m: RegExpExecArray | null;
	while ((m = re.exec(body)) !== null) out.push(m[1]);
	return out;
}

/**
 * Build the call graph over an indexed repo.
 *
 * `symbols` come from symbols.ts; `root` lets us read source to find call sites.
 * Edges link from a containing function only to OTHER KNOWN functions, so two
 * functions that call the same libc routine do not become connected to each
 * other through it: the graph only carries edges we can attribute to a symbol.
 */
export function buildCallGraph(
	root: string,
	symbols: FunctionSymbol[],
): CallGraph {
	// Group symbols by file so callee lookup is cheap and same-file-biased.
	const byFile = new Map<string, FunctionSymbol[]>();
	const nameIndex = new Map<string, Map<string, CallNode>>();
	for (const s of symbols) {
		const arr = byFile.get(s.file) ?? [];
		arr.push(s);
		byFile.set(s.file, arr);
	}

	const nodes: CallNode[] = symbols.map((s) => ({
		key: nodeKey(s.file, s.name),
		file: s.file,
		name: s.name,
		lang: s.language,
		signature: s.signature,
		startLine: s.startLine,
		endLine: s.endLine,
	}));
	const calls = new Map<string, string[]>();
	const calledBy = new Map<string, string[]>();
	for (const n of nodes) {
		calls.set(n.key, []);
		calledBy.set(n.key, []);
	}

	// Rebuild a fresh cache closed over the real root.
	const fileSrc = new Map<string, string[]>();
	const cleanOf = (file: string): string[] => {
		let arr = fileSrc.get(file);
		if (arr === undefined) {
			const clean = scrub(readFileSync(join(root, file), "utf8"));
			arr = clean.split("\n");
			fileSrc.set(file, arr);
		}
		return arr;
	};

	for (const n of nodes) {
		const sym = byFile.get(n.file)?.find((s) => s.name === n.name);
		if (!sym) continue;
		const cleanLines = cleanOf(n.file);
		const edgeSet = new Set<string>();
		for (const callee of calleesOf(sym, cleanLines)) {
			const target = resolveCallee(n.file, callee, nodes);
			// A single-line definition makes `outer( ... )` appear inside its own
			// body; a self-edge adds nothing but noise, so drop it.
			if (target && target.key !== n.key) edgeSet.add(target.key);
		}
		for (const tKey of edgeSet) {
			calls.get(n.key)!.push(tKey);
			calledBy.get(tKey)!.push(n.key);
		}
	}

	return { nodes, calls, calledBy };
}

/** Prefer a callee defined in the same file; fall back to any file. */
function resolveCallee(
	file: string,
	name: string,
	nodes: CallNode[],
): CallNode | undefined {
	const sameFile = nodes.filter((n) => n.file === file && n.name === name);
	if (sameFile.length > 0) return sameFile[0];
	return nodes.filter((n) => n.name === name)[0];
}

/** DFS reachability over the `calls` edge set. Returns the closure of `roots`. */
export function reachableFrom(cg: CallGraph, roots: string[]): Set<string> {
	const seen = new Set<string>();
	const stack = [...roots];
	while (stack.length > 0) {
		const k = stack.pop()!;
		if (seen.has(k)) continue;
		seen.add(k);
		for (const next of cg.calls.get(k) ?? []) {
			if (!seen.has(next)) stack.push(next);
		}
	}
	return seen;
}
