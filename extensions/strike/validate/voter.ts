/**
 * voter.ts — one panel member judges ONE finding as a nested agent session.
 *
 * Validate's premise is a panel of DIFFERENT models, and its load-bearing rule
 * is blinding: a voter sees the CODE and the CLAIM, never the claimant's
 * identity or reasoning. A voter that is told "the auditor believes this with
 * confidence X because…" is anchored; its vote re-derives the claim instead of
 * testing it, and a panel of anchored voters filters nothing while looking
 * exactly like a panel that works. So the claim text is built only from the
 * finding's own fields (title, class, location, hypothesis, evidence) and the
 * auditor's name and model never appear in a voter's prompt.
 *
 * Voters run in PARALLEL, not in sequence. A debate in which B reads A's
 * argument is the same anchoring through a different door; independent blind
 * verdicts aggregated by tally are what the design actually is. The "debate
 * transcript" is the set of votes and rationales in the event log.
 *
 * The three decisions inherited from the Scan worker are load-bearing here too.
 *
 * TOOLS ARE BUILT PER (FINDING, VOTER). Each vote tool closes over the finding
 * id and the voter's own role and model, so a vote is stamped without trusting
 * the model to say who it is — and two overlapping panels cannot cross-wire.
 *
 * THE VOTER CANNOT WRITE OR EXECUTE ANYTHING. `noTools: "all"` plus the four
 * read-only tools; the same structural rule as the auditors.
 *
 * VOTE OR NOTHING. A voter that argues a verdict in prose and never calls
 * strike_vote has not voted: the prose is flagged `unvoted` in the pass record
 * and the finding is NOT decided on it, for the same reason a prose-only
 * auditor pass is flagged unreported — a verdict that was not recorded does not
 * exist, and deciding a finding on it would make the panel's record and its
 * outcome disagree.
 */

import { Type } from "typebox";

import type { ToolDefinition } from "@earendil-works/pi-coding-agent";

import type { Finding, FindingStore, Verdict, Vote } from "../findings.ts";
import type { Role } from "../panel.ts";
import type { PreparedRepo, ScanUnit } from "../prepare/index.ts";
import {
	PathEscape,
	formatContext,
	formatHits,
	searchRepo,
	sourceView,
	unitContext,
	unitView,
} from "../scan/view.ts";
import type { SessionFactory } from "../scan/worker.ts";

/** Max assistant turns for one voter. It adjudicates one claim, not a hunt. */
export const VOTER_BUDGET = 6;

/** A panel member: which role it plays and which model is behind it. */
export interface Voter {
	role: Role;
	/** Alias recorded on the vote; the unit of independence. */
	modelId: string;
	model: unknown;
}

/**
 * Where the claim points, as the voter will see it.
 *
 * Resolved once per finding and shared by all of its voters, so the panel
 * judges the same claim against the same view. When the finding's function is
 * not in the index (repo changed between Scan and Validate), the fallback is a
 * window around the reported line rather than an error: a voter that cannot
 * see the code can abstain, and abstaining is a legal vote.
 */
export interface FindingSite {
	file: string;
	func?: string;
	startLine: number;
	endLine: number;
	/** False when the site is the line-window fallback. */
	indexed: boolean;
	view: string;
	context: string;
}

/** Lines shown either side of the reported line in the fallback site. */
const FALLBACK_PAD = 40;

function sameFile(a: string, b: string): boolean {
	const norm = (p: string) => p.replace(/^\.?\//, "");
	return norm(a) === norm(b) || norm(a).endsWith(`/${norm(b)}`) || norm(b).endsWith(`/${norm(a)}`);
}

export function resolveSite(prepared: PreparedRepo, f: Finding): FindingSite {
	// The exact file first, then any file: static helpers share names, and the
	// finding was stamped against the index, so its file is the one that means.
	const byName = f.func
		? prepared.units.filter((u) => u.name === f.func)
		: [];
	const unit: ScanUnit | undefined =
		byName.find((u) => sameFile(u.file, f.file)) ?? byName[0];

	if (unit) {
		return {
			file: unit.file,
			func: unit.name,
			startLine: unit.startLine,
			endLine: unit.endLine,
			indexed: true,
			view: unitView(prepared.root, unit),
			context: formatContext(unitContext(prepared.callgraph, unit)),
		};
	}

	const from = Math.max(1, f.line - FALLBACK_PAD);
	const to = f.line + FALLBACK_PAD;
	let view: string;
	try {
		view = sourceView(prepared.root, f.file, from, to);
	} catch (err) {
		view =
			err instanceof PathEscape
				? `cannot read ${f.file}: ${err.message}`
				: `cannot read ${f.file}:${from}-${to}: ${err}`;
	}
	return {
		file: f.file,
		func: f.func,
		startLine: from,
		endLine: to,
		indexed: false,
		view,
		context:
			"no call graph entry for this function — locate callers and callees " +
			"yourself with strike_source and strike_search",
	};
}

/**
 * The claim, and only the claim.
 *
 * Deliberately excludes `auditor`, `auditorModel` and any existing votes: the
 * voter judges the mechanism, not the messenger, and a claim attributed to "a
 * 754B model" is a different claim from the same claim unattributed.
 */
export function claimText(f: Finding): string {
	const lines = [
		`claim      ${f.title}`,
		`class      ${f.bugClass}`,
		`location   ${f.file}:${f.line}${f.func ? ` in ${f.func}` : ""}`,
		``,
		`hypothesis`,
		...wrap(f.hypothesis),
		``,
		`evidence`,
		...f.evidence.map((e) => `  | ${e}`),
	];
	return lines.join("\n");
}

function wrap(text: string, indent = "  "): string[] {
	return text
		.split("\n")
		.map((l) => (l ? `${indent}${l}` : l));
}

/** The opening prompt for one voter: claim + code + neighbours, blind. */
export function voteTask(site: FindingSite, f: Finding): string {
	return [
		`Judge this claim about the code below.`,
		``,
		claimText(f),
		``,
		site.indexed
			? `Source, with real line numbers:`
			: `Source around the reported line, with real line numbers (the function ` +
					`boundary is not marked; find it):`,
		``,
		site.view,
		``,
		site.context,
		``,
		`Read what you need with strike_source, strike_context and strike_search, ` +
			`then cast your verdict with strike_vote.`,
	].join("\n");
}

const COMMON = `
You are one member of an independent panel in Strike, a security review system.
A claim of a defect has been filed against code the operator owns and is
authorized to test. The review is defensive: the goal is that real defects get
fixed and false claims do not.

You have been given the claim and the relevant code, with real line numbers.
Rules that apply to every panel member:

- Judge the MECHANISM, not the tone. The claim names an input, a path, and an
  operation that goes wrong. Verify each link: can that input actually arrive,
  is that path actually taken, does that operation actually misbehave?
- A refutation needs a line of code. Before you refute, name the line that
  answers the claim: the check that bounds the copy, the NULL assigned after
  the free, the clamp in the caller. A refutation with no line is a feeling.
- A claim needs its WHOLE chain to be true. For a double free, find both frees.
  For an over-read, find the allocation and the index that passes it. If a link
  of the chain is not in this repo (an external caller, a library), that is
  abstain, not affirm.
- Check the neighbours before deciding, with strike_context and strike_source.
  A bound enforced in the only caller makes an "unchecked length" false. A
  second free in a function the claim never mentions makes a "dangling
  pointer" true. strike_context only knows about calls: for a shared object,
  use strike_search on the name.
- Missing error checks with no security consequence, style, and concerns with
  no attacker-reachable input are not defects. Refute them.
- NEVER count lines yourself. Copy line numbers from the numbered source.

Strategic programming requires an investment mindset. Rather than taking the
fastest path to finish your current project, you must invest time to improve the
design of the system. These investments will slow you down a bit in the short
term, but they will speed you up in the long term.

Some of the investments will be proactive. For example, it's worth taking a
little extra time to find a simple design for each new class; rather than
implementing the first idea that comes to mind, try a couple of alternative
designs and pick the cleanest one. Try to imagine a few ways in which the system
might need to be changed in the future and make sure that will be easy with your
design. Writing good documentation is another example of a proactive investment.

Other investments will be reactive. No matter how much you invest up front,
there will inevitably be mistakes in your design decisions. Over time, these
mistakes will become obvious. When you discover a design problem, don't just
ignore it or patch around it; take a little extra time to fix it. If you program
strategically, you will continually make small improvements to the system
design. This is the opposite of tactical programming, where you are continually
adding small bits of complexity that cause problems in the future.

Verdicts:
- affirm: the mechanism is real as claimed. Say the input that triggers it.
- refute: the claim misreads the code, or the claimed path is impossible.
  Name the line that answers it.
- abstain: the code available cannot settle it.

Cast your verdict with strike_vote BEFORE you finish. A verdict you only state
in prose does not exist: it is not a vote, and the finding moves on without you.
After voting, finish with one or two sentences.
`.trim();

const ROLE_CHARTER: Record<string, string> = {
	counterpoint:
		"Your charter is the panel's counterpoint: you are the member who was " +
		"chosen for being a DIFFERENT model from the one that filed the claim. " +
		"Look hard for the line that answers it, and do not affirm a mechanism " +
		"you have not traced end to end yourself.",
	debater:
		"Your charter is an impartial adjudicator: affirm only when the " +
		"mechanism checks out end to end, refute only when a line of code " +
		"answers the claim, abstain when the code cannot settle it.",
	triage:
		"Your charter is a fast first read: decide what the code shown actually " +
		"does, and say so from the lines.",
};

export function voterSystemPrompt(role: Role): string {
	return `${COMMON}\n\n${ROLE_CHARTER[role] ?? ROLE_CHARTER.debater}`;
}

/**
 * Does the closing prose assert a verdict the tool never received?
 *
 * Narrow on purpose, as in the auditor's `looksUnreported`: the voter is told
 * the exact tool and the word it must produce, so a verdict word in a report
 * with no recorded vote is the specific failure worth surfacing.
 */
export function looksUnvoted(report: string, voted: boolean): boolean {
	if (voted) return false;
	return /\b(?:affirm(?:ing|ed)?|refut(?:e|ed|ing)|abstain(?:ing|ed)?)\b/i.test(
		report,
	);
}

/** Build the four tools for one (finding, voter) job. Fresh per job. */
export function buildVoterTools(opts: {
	prepared: PreparedRepo;
	finding: Finding;
	site: FindingSite;
	voter: Voter;
	store: FindingStore;
}): ToolDefinition[] {
	const { prepared, finding, site, voter, store } = opts;
	const root = prepared.root;

	let voted = false;

	const source: ToolDefinition = {
		name: "strike_source",
		label: "Read source",
		description:
			"Read a range of a file in the repo under review, with real line " +
			"numbers. Use it to check a caller or callee before deciding. Line " +
			"numbers in the output are the file's own — copy them, never count.",
		parameters: Type.Object({
			file: Type.String({ description: "Repo-relative path, e.g. src/cfg.c" }),
			from: Type.Number({ description: "First line (1-indexed, inclusive)" }),
			to: Type.Number({ description: "Last line (inclusive)" }),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			try {
				const text = sourceView(root, params.file, params.from, params.to);
				return { content: [{ type: "text", text }], details: {} };
			} catch (err) {
				const msg =
					err instanceof PathEscape
						? String(err.message)
						: `could not read ${params.file}:${params.from}-${params.to}: ${err}`;
				return { content: [{ type: "text", text: msg }], details: {}, isError: true };
			}
		},
	};

	const context: ToolDefinition = {
		name: "strike_context",
		label: "Neighbours",
		description:
			"List the functions that call the claimed function and the ones it " +
			"calls, with their file and line range. A bound may be enforced in " +
			"the caller; a second free may live in a function the claim never " +
			"names.",
		parameters: Type.Object({}),
		async execute(_id, _params, _signal, _onUpdate, _ctx) {
			return {
				content: [{ type: "text", text: site.context }],
				details: {},
			};
		},
	};

	const search: ToolDefinition = {
		name: "strike_search",
		label: "Search source",
		description:
			"Find every mention of a symbol across the repo, with the enclosing " +
			"function named. Use it for relationships the call graph does not " +
			"model: who else frees this field, who else writes this buffer.",
		parameters: Type.Object({
			pattern: Type.String({
				description: "Literal text, e.g. 'cfg->entries' or 'free('",
			}),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			const files = prepared.repomap.files
				.filter((f) => f.kind === "source" || f.kind === "header")
				.map((f) => f.path);
			const hits = searchRepo(root, files, prepared.symbols, params.pattern, 60);
			return {
				content: [{ type: "text", text: formatHits(hits, params.pattern, 60) }],
				details: { hits: hits.length },
			};
		},
	};

	const vote: ToolDefinition = {
		name: "strike_vote",
		label: "Cast vote",
		description:
			"Cast your panel verdict on the claim: affirm, refute, or abstain. " +
			"Exactly one vote per review; the rationale must name the line or " +
			"path that decides it.",
		parameters: Type.Object({
			verdict: Type.String({
				description: "affirm | refute | abstain",
			}),
			rationale: Type.String({
				description:
					"The argument, grounded in the code: which line or path decides it",
			}),
		}),
		async execute(_id, params, _signal, _onUpdate, _ctx) {
			if (voted) {
				return {
					content: [
						{
							type: "text",
							text: "You already cast your vote on this claim. It stands.",
						},
					],
					details: {},
				};
			}
			const verdict = String(params.verdict).trim().toLowerCase();
			if (verdict !== "affirm" && verdict !== "refute" && verdict !== "abstain") {
				return {
					content: [
						{
							type: "text",
							text: "verdict must be affirm, refute, or abstain.",
						},
					],
					details: {},
					isError: true,
				};
			}
			const rationale = String(params.rationale ?? "").trim();
			if (rationale.length < 10) {
				return {
					content: [
						{
							type: "text",
							text:
								"The rationale is too short to be a vote. Name the line or " +
								"path that decides it and call this tool again.",
						},
					],
					details: {},
					isError: true,
				};
			}
			const v: Vote = {
				voter: voter.role,
				model: voter.modelId,
				verdict: verdict as Verdict,
				rationale,
			};
			store.vote(finding.id, v);
			voted = true;
			return {
				content: [
					{
						type: "text",
						text: `vote recorded: ${verdict}. Finish with one or two sentences.`,
					},
				],
				details: { verdict },
			};
		},
	};

	return [source, context, search, vote];
}

export interface VoterPassOptions {
	finding: Finding;
	voter: Voter;
	site: FindingSite;
	prepared: PreparedRepo;
	store: FindingStore;
	agentDir: string;
	/** Working directory for the nested session: the repo under review. */
	cwd: string;
	createSession: SessionFactory;
}

export interface VoterPassResult {
	findingId: string;
	role: string;
	model: string;
	verdict?: Verdict;
	turns: number;
	truncated: boolean;
	/** No vote was cast, and the prose argued one anyway. */
	unvoted?: boolean;
	error?: string;
	elapsedS: number;
}

/**
 * Run one voter over one finding.
 *
 * Never throws for a model-side failure: a dead endpoint on finding 40 of 220
 * must degrade to one recorded failure, not lose the 39 panels that already
 * voted. A failed voter simply has not voted, and the decision rule treats
 * "not voted" as "cannot decide yet" — never as a vote against.
 */
export async function runVoterPass(opts: VoterPassOptions): Promise<VoterPassResult> {
	const { finding, voter, site, prepared, store } = opts;
	const started = Date.now();

	const tools = buildVoterTools({ prepared, finding, site, voter, store });

	let turns = 0;
	let truncated = false;
	let error: string | undefined;
	let verdict: Verdict | undefined;
	const chunks: string[] = [];

	try {
		const session = await opts.createSession({
			cwd: opts.cwd,
			agentDir: opts.agentDir,
			model: voter.model,
			systemPrompt: voterSystemPrompt(voter.role),
			tools,
		});

		const unsubscribe = session.subscribe((event: any) => {
			if (event?.type === "turn_start") {
				turns += 1;
				if (turns > VOTER_BUDGET) {
					truncated = true;
					session.abort();
				}
			}
			if (
				event?.type === "message_update" &&
				event.assistantMessageEvent?.type === "text_delta"
			) {
				chunks.push(event.assistantMessageEvent.delta ?? "");
			}
		});

		try {
			await session.prompt(voteTask(site, finding));
		} finally {
			unsubscribe?.();
		}
	} catch (err) {
		error = String(err);
	}

	// The vote, if any, is in the store: read it back rather than trusting a
	// flag the tool could have set on a different finding (it cannot, but the
	// store is the record the decision rule also reads). The LATEST matching
	// vote is this pass's: under --redo an earlier vote from the same voter is
	// on file too, and reporting it would name the verdict this run replaced.
	const after = store.get(finding.id);
	const mine = after?.votes.findLast(
		(v) => v.voter === voter.role && v.model === voter.modelId,
	);
	if (mine) verdict = mine.verdict;

	const report = chunks.join("").trim();
	return {
		findingId: finding.id,
		role: voter.role,
		model: voter.modelId,
		verdict,
		turns,
		truncated,
		unvoted: looksUnvoted(report, verdict !== undefined) || undefined,
		error,
		elapsedS: Number(((Date.now() - started) / 1000).toFixed(1)),
	};
}
