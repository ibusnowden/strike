/**
 * prepare/index.ts — Prepare: turn a repo into the knowledge base Scan works from.
 *
 * Prepare runs ONCE per target and produces the unit of work everything else
 * consumes. It is the stage the ARCHITECTURE diagram shows feeding
 * `threat model, repo map, call graph, CVE/patch history` into the scan, and it
 * is also where the eval's leakage discipline lives: Prepare must never hand
 * Scan a history that contains the commit that fixes the bug being hunted.
 *
 * The assembly here is intentionally a composition of the four small modules
 * under prepare/, because each is pure and testable on its own:
 *
 *   repomap     what files exist, their language, and where execution enters
 *   symbols.ts  the function index (the per-function unit Scan fans out over)
 *   callgraph   who calls whom, and what is reachable from an entrypoint
 *   threat      which functions move risky input, ranked as a work queue
 *
 * The product is a `PreparedRepo`: the map, the graph, the threat model, and a
 * flat `units` list already sorted by priority. Scan's implementation will not
 * discover anything; it consumes this.
 */

import { execFileSync } from "node:child_process";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync } from "node:fs";
import { join } from "node:path";

import {
	indexFiles,
	type FunctionSymbol,
	type IndexResult,
	type Language,
} from "./symbols.ts";
import {
	buildCallGraph,
	type CallGraph,
	type CallNode,
} from "./callgraph.ts";
import {
	buildThreatModel,
	type Risk,
	type ThreatModel,
} from "./threat.ts";
import {
	buildRepoMap,
	type RepoFile,
	type RepoMap,
} from "./repomap.ts";

/** One function plus everything Prepare knows about it — Scan's work unit. */
export interface ScanUnit {
	key: string;
	name: string;
	file: string;
	lang: Language;
	signature: string;
	startLine: number;
	endLine: number;
	reachable: boolean;
	sinks: string[];
	cwes: string[];
	maxRisk: Risk;
	/** Sort key: reachability and worst sink risk, descending. */
	priority: number;
}

export interface PreparedRepo {
	root: string;
	repomap: RepoMap;
	symbols: FunctionSymbol[];
	index: IndexResult;
	callgraph: CallGraph;
	threat: ThreatModel;
	/** Scan's queue, by priority (highest first). */
	units: ScanUnit[];
	createdAt: string;
	/** Human-readable summary, used by the Prepare stage report. */
	summary: string[];
}

export interface PrepareOptions {
	/** Files to index; defaults to walking the tree. */
	fileList?: string[];
}

/**
 * Assemble the knowledge base for a target.
 *
 * This reads the TARGET as given. For evaluation, the caller hands a
 * history-truncated checkout (see `truncateToCommit` below) so no future commit
 * is reachable; Prepare takes the discipline as an input, it does not enforce it
 * here, because a live production repo legitimately has history.
 */
export function prepareRepo(root: string, opts: PrepareOptions = {}): PreparedRepo {
	const repomap = buildRepoMap(root, opts.fileList);
	const symbols: FunctionSymbol[] = [];
	const skipped = [...repomap.skipped];

	// repomap.files already carries relative paths, which is what the indexer
	// expects (findings and the scorer compare on the same relative paths).
	const index = indexFiles(root, sourceAndHeaderPaths(repomap.files));
	symbols.push(...index.symbols);
	skipped.push(...index.skipped);

	const callgraph = buildCallGraph(root, symbols);
	const threat = buildThreatModel(root, symbols, repomap, callgraph);

	const units: ScanUnit[] = threat.entries.map((e) => ({
		key: e.key,
		name: e.name,
		file: e.file,
		lang: e.lang,
		signature: e.signature,
		startLine: e.startLine,
		endLine: e.endLine,
		reachable: e.reachable,
		sinks: e.sinks,
		cwes: e.cwes,
		maxRisk: e.maxRisk,
		priority: e.priority,
	}));

	const summary = buildSummary(repomap, symbols, threat);

	return {
		root,
		repomap,
		symbols,
		index: { symbols, skipped },
		callgraph,
		threat,
		units,
		createdAt: new Date().toISOString(),
		summary,
	};
}

function sourceAndHeaderPaths(files: RepoFile[]): string[] {
	const out: string[] = [];
	for (const f of files) {
		if (f.kind === "source" || f.kind === "header") out.push(f.path);
	}
	return out;
}

function buildSummary(
	repomap: RepoMap,
	symbols: FunctionSymbol[],
	threat: ThreatModel,
): string[] {
	const out: string[] = [];
	out.push(`prepare: ${repomap.sourceFiles.length} source file(s), ` +
		`${repomap.headers.length} header(s)`);
	out.push(`prepare: ${symbols.length} function(s) indexed`);
	out.push(
		`prepare: threat bands  high ${threat.bands.high}  medium ${threat.bands.medium}  low ${threat.bands.low}`,
	);
	if (repomap.entrypointFiles.length === 0) {
		out.push("prepare: no entrypoint (main) found; reachability is empty");
	} else {
		out.push(`prepare: ${repomap.entrypointFiles.length} entrypoint file(s); ` +
			`threat model is reachability-aware`);
	}
	for (const s of repomap.skipped) out.push(`prepare: skip ${s.file} (${s.reason})`);
	return out;
}

// ---------------------------------------------------------------------------
// History truncation
// ---------------------------------------------------------------------------

export interface TruncateResult {
	ok: boolean;
	dest?: string;
	commit?: string;
	reason?: string;
}

/**
 * Produce a clean, history-truncated copy of `src` at `dest`.
 *
 * The target is the eval's whole protection model (and Prepare's discipline):
 * a review must never run against a working tree from which the FIX commit for
 * the bug being hunted is reachable. So this produces a checkout with the
 * committed tree materialized but NO `.git` directory at all.
 *
 * When `src` is a git repo and `commit` is given, the tree is materialized at
 * exactly that commit via `git archive`, so even unreferenced objects cannot
 * leak into the working copy. When it is a plain directory (the common eval
 * shape), the tree is copied and any `.git` directory is removed.
 */
export function truncateToCommit(
	src: string,
	dest: string,
	commit?: string,
): TruncateResult {
	try {
		mkdirSync(dest, { recursive: true });
		// `git archive` materializes the committed tree without any .git
		// directory or unreferenced object. Use it whenever git is present;
		// when no commit is named, materialize HEAD. The plain-copy branch is a
		// fallback for trees that are not git checkouts at all (the corpus).
		if (existsSync(join(src, ".git"))) {
			const tar = join(dest, "tree.tar");
			execFileSync(
				"git",
				["-C", src, "archive", commit ?? "HEAD", "-o", tar],
				{ stdio: "ignore" },
			);
			execFileSync("tar", ["-x", "-f", tar, "-C", dest], { stdio: "ignore" });
			rmSync(tar, { force: true });
		} else if (!isSubpath(src, dest)) {
			cpSync(src, dest, { recursive: true, force: true });
			if (existsSync(join(dest, ".git"))) {
				// A plain tree may still have been copied from a git checkout.
				rmSync(join(dest, ".git"), { recursive: true, force: true });
			}
		} else {
			return { ok: false, reason: "dest cannot be inside src for a plain-copy" };
		}
		return { ok: true, dest, commit };
	} catch (e) {
		return { ok: false, reason: String(e) };
	}
}

/** True when `child` lies on the same real path as `parent` or under it. */
function isSubpath(parent: string, child: string): boolean {
	const p = join(parent);
	const c = join(child);
	return c === p || c.startsWith(p.endsWith("/") ? p : `${p}/`);
}
