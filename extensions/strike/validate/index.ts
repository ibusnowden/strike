/**
 * validate/index.ts — the panel over the board.
 *
 * Scan produces claims; Validate is the stage whose entire value is a
 * PRECISION claim: that what survives the board was checked by a model with a
 * different lineage than the one that filed it. So the unit of work is the
 * FINDING (not the function), and the worker is a panel of blind voters rather
 * than one auditor.
 *
 * A model with several votes on file is tallied by its LATEST one: a re-vote
 * (--redo) supersedes the verdict it replaces instead of merging with it, so a
 * re-run is a fresh panel, not an accumulation. Merged history would let a
 * model's old verdict veto its new one and make splits unresolvable by the
 * very re-run that exists to resolve them.
 *
 * THE DECISION RULE, in one paragraph. Every configured voter must have cast a
 * vote before the finding is decided at all — a voter whose session died has
 * not voted, and "not voted" is never counted as a vote against, because a
 * refutation that rides on a missing model is a wrong decision wearing a
 * quorum. With a complete panel, the tally is grouped by MODEL (two personas of
 * one model are one vote), and affirm outvoting refute survives, refute
 * outvoting affirm is refuted, and a tie or an all-abstain panel leaves the
 * finding contested: genuinely split, re-runnable with --redo, and reported as
 * undecided rather than resolved by a coin the reader cannot see.
 *
 * The cost asymmetry is deliberate: a finding that wrongly SURVIVES costs a
 * downstream panel of Dedup and a containerised Prove that fails honestly; a
 * finding that wrongly REFUTES is the failure mode that quietly costs a real
 * vulnerability. So refutation is the outcome with the higher bar (complete
 * panel, strict majority) and survive the lower one.
 *
 * AGREEMENT IS KAPPA, PER MODEL PAIR, OVER THE FINDINGS BOTH VOTED. Raw
 * agreement is meaningless on a lopsided base rate, and one finding gives one
 * kappa nothing — so it is a run-level number over every finding the pair both
 * voted on, reported with its n, and reported at all only when two distinct
 * models actually voted. A single-model panel is reported DEGRADED and gets no
 * agreement number, because a number there would read as evidence of
 * independence the panel does not have.
 */

import {
	VALIDATABLE_STATES,
	cohenKappa,
	tally,
	type Finding,
	type FindingStore,
	type Verdict,
	type Vote,
} from "../findings.ts";
import type { Panel, Role } from "../panel.ts";
import type { PreparedRepo } from "../prepare/index.ts";
import type { SessionFactory } from "../scan/worker.ts";
import {
	resolveSite,
	runVoterPass,
	type FindingSite,
	type Voter,
} from "./voter.ts";

// ---------------------------------------------------------------------------
// The panel composition
// ---------------------------------------------------------------------------

/**
 * Who votes on a finding: the models behind the counterpoint and debater
 * roles, deduplicated by MODEL.
 *
 * The auditor is not a voter — it already voted, its vote being the finding —
 * and that bars the auditor's MODEL too, whatever role's hat it holds: a
 * finding that survives on the auditor's own affirm plus an independent
 * abstention has not been independently confirmed, and a vote the claimant
 * casts on its own claim is the failure mode the panel exists to prevent.
 * A model that holds two panel roles still gets one vote, because the unit of
 * independence is the model: two personas of one model that both affirm are
 * one affirmation, and running two sessions to collect them would cost the
 * inference while adding nothing the tally could not produce for free.
 * The first role a model holds is the one recorded on its vote.
 */
export function votersFromPanel(panel: Panel): Voter[] {
	const auditor = panel.file.panel.auditor;
	const seen = new Map<string, Voter>();
	for (const role of ["counterpoint", "debater"] as Role[]) {
		const alias = panel.file.panel[role];
		if (!alias || seen.has(alias)) continue;
		if (alias === auditor) continue; // the claimant does not vote on its own claim
		const model = panel.model(role);
		if (!model) continue;
		seen.set(alias, { role, modelId: alias, model });
	}
	return [...seen.values()];
}

// ---------------------------------------------------------------------------
// The decision rule
// ---------------------------------------------------------------------------

export type PanelDecision =
	| ({ outcome: "survived" } & TallyShape)
	| ({ outcome: "refuted" } & TallyShape)
	| ({ outcome: "split" } & TallyShape)
	| ({ outcome: "abstained" } & TallyShape)
	| ({ outcome: "incomplete"; missing: string[] } & TallyShape);

interface TallyShape {
	affirm: number;
	refute: number;
	abstain: number;
	models: string[];
}

/**
 * The whole rule, pure, so the one decision the panel makes can be tested
 * without a session, a model, or a store.
 */
export function decide(votes: Vote[], panelModels: string[]): PanelDecision {
	const t = tally(votes);
	const voted = new Set(votes.map((v) => v.model));
	const base: TallyShape = {
		affirm: t.affirm,
		refute: t.refute,
		abstain: t.abstain,
		models: [...voted],
	};
	const missing = panelModels.filter((m) => !voted.has(m));
	if (missing.length > 0) return { outcome: "incomplete", missing, ...base };
	if (t.affirm > t.refute) return { outcome: "survived", ...base };
	if (t.refute > t.affirm) return { outcome: "refuted", ...base };
	if (t.affirm > 0) return { outcome: "split", ...base };
	return { outcome: "abstained", ...base };
}

function decisionNote(d: PanelDecision): string {
	const count = `${d.affirm} affirm, ${d.refute} refute, ${d.abstain} abstain`;
	const who = d.models.length ? ` (${d.models.join(", ")})` : "";
	switch (d.outcome) {
		case "survived":
			return `panel: survived — ${count}${who}`;
		case "refuted":
			return `panel: refuted — ${count}${who}`;
		case "split":
			return `panel: split — ${count}${who}; re-run with --redo or resolve by hand`;
		case "abstained":
			return `panel: all voters abstained${who}; re-run with --redo or resolve by hand`;
		case "incomplete":
			return `panel: incomplete — no vote yet from ${d.missing.join(", ")}`;
	}
}

/**
 * Apply a complete-panel decision to the store.
 *
 * Split and all-abstain panels leave the finding in `contested`: it IS
 * contested, in the only sense that word should mean, and both the board and
 * a resumed run can see it.
 */
export function applyDecision(store: FindingStore, f: Finding, d: PanelDecision): void {
	switch (d.outcome) {
		case "survived":
			store.setState(f.id, "survived", decisionNote(d));
			break;
		case "refuted":
			store.setState(f.id, "refuted", decisionNote(d));
			break;
		case "split":
		case "abstained":
			store.append({ type: "note", at: new Date().toISOString(), id: f.id, text: decisionNote(d) });
			break;
		case "incomplete":
			break; // reported, not noted: a resumed run retries it
	}
}

// ---------------------------------------------------------------------------
// Kappa over the panel record
// ---------------------------------------------------------------------------

export interface KappaPair {
	a: string;
	b: string;
	kappa: number;
	/** Findings both models voted on — the n the kappa is computed from. */
	n: number;
}

/**
 * Pairwise Cohen's kappa over the VOTES ON FILE, not just this run's votes.
 *
 * The panel record is cumulative: a finding validated last week and one
 * validated a minute ago are the same evidence about how these two models
 * agree, and a run-level kappa computed over only this run's findings would
 * shrink to nothing on a resumed run.
 *
 * Only pairs with findings BOTH models voted on contribute; a model that
 * failed on every finding of a pair gives n=0 and no number at all.
 */
export function panelKappa(store: FindingStore, voterModels: string[]): KappaPair[] {
	const byModel = new Map<string, Map<string, Verdict>>();
	for (const f of store.all()) {
		for (const v of f.votes) {
			let m = byModel.get(v.model);
			if (!m) {
				m = new Map();
				byModel.set(v.model, m);
			}
			m.set(f.id, v.verdict);
		}
	}

	const out: KappaPair[] = [];
	const models = voterModels.filter((m) => byModel.has(m));
	for (let i = 0; i < models.length; i++) {
		for (let j = i + 1; j < models.length; j++) {
			const a = byModel.get(models[i])!;
			const b = byModel.get(models[j])!;
			const ids = [...a.keys()].filter((id) => b.has(id)).sort();
			if (ids.length === 0) continue;
			out.push({
				a: models[i],
				b: models[j],
				kappa: cohenKappa(ids.map((id) => a.get(id)!), ids.map((id) => b.get(id)!)),
				n: ids.length,
			});
		}
	}
	return out;
}

// ---------------------------------------------------------------------------
// The run
// ---------------------------------------------------------------------------

export interface ValidateOptions {
	prepared: PreparedRepo;
	store: FindingStore;
	/** Distinct models that vote; each with the role it plays. */
	voters: Voter[];
	/**
	 * Computed by the caller with hasIndependentCounterpoint over the FULL panel
	 * file (auditor included): the voters alone cannot tell us who filed the
	 * claims, and that is the axis the flag is about.
	 */
	degraded: boolean;
	agentDir: string;
	/** Working directory for the nested sessions: the repo under review. */
	cwd: string;
	createSession: SessionFactory;
	/** Max findings to panel, in board order (Scan's threat-priority order). */
	limit?: number;
	/** Concurrent voter sessions across all findings and roles. */
	concurrency?: number;
	/** Re-vote even where the model has already voted: for split panels. */
	redo?: boolean;
	onProgress?: (done: number, total: number, label: string) => void;
	signal?: AbortSignal;
}

export interface ValidateReport {
	/** Findings with at least one voter run this invocation. */
	reviews: number;
	/** Voter sessions run this invocation, failures included. */
	passes: number;
	/** Votes cast this invocation. */
	votes: number;
	/** Passes cut off by the turn budget (a vote cast before the cut still counts). */
	truncated: number;
	/** Findings with nothing to run: fully voted already (or nothing validatable). */
	skipped: number;
	survived: string[];
	refuted: string[];
	/** Split or all-abstain: left contested, named in the report. */
	unresolved: string[];
	/** Voters that failed; the finding is NOT decided on the rest. */
	failures: Array<{ findingId: string; role: string; model: string; error: string }>;
	/** Voters that argued a verdict in prose and cast none. */
	unvoted: Array<{ findingId: string; role: string; model: string }>;
	kappa: KappaPair[];
	/** True when the panel has no model independent of the auditor. */
	degraded: boolean;
	elapsedS: number;
	aborted: boolean;
}

/**
 * Findings the panel can take, in board order (Scan's threat-priority order),
 * capped by limit. Exported so a caller that also needs the candidate list —
 * the run, to count what had nothing to run — computes it once, not twice.
 */
export function validatableCandidates(store: FindingStore, limit?: number): Finding[] {
	let candidates = store
		.all()
		.filter((f) => VALIDATABLE_STATES.has(f.state));
	if (limit !== undefined) {
		candidates = candidates.slice(0, Math.max(0, limit));
	}
	return candidates;
}

/** The (finding, voter) jobs for a candidate list. */
export function jobsForCandidates(
	candidates: Finding[],
	voters: Voter[],
	redo?: boolean,
): Array<{ finding: Finding; voter: Voter }> {
	const jobs: Array<{ finding: Finding; voter: Voter }> = [];
	for (const f of candidates) {
		const votedModels = new Set(f.votes.map((v) => v.model));
		for (const voter of voters) {
			if (!redo && votedModels.has(voter.modelId)) continue;
			jobs.push({ finding: f, voter });
		}
	}
	return jobs;
}

/**
 * The queue: (finding, voter) jobs for every model that has not yet voted on
 * the finding. A vote already on file is coverage, exactly as a successful
 * scan pass is — re-asking is what --redo is for.
 */
export function buildValidateQueue(
	store: FindingStore,
	voters: Voter[],
	opts: { limit?: number; redo?: boolean } = {},
): Array<{ finding: Finding; voter: Voter }> {
	return jobsForCandidates(validatableCandidates(store, opts.limit), voters, opts.redo);
}

/** How many concurrent voter sessions: the slots the voters' servers report. */
export function defaultConcurrency(panel: Panel, voters: Voter[]): number {
	if (voters.length === 0) return 1;
	return Math.max(
		1,
		voters.reduce((sum, v) => sum + panel.slots(v.role), 0),
	);
}

export async function runValidate(opts: ValidateOptions): Promise<ValidateReport> {
	const started = Date.now();
	const { prepared, store, voters } = opts;

	const panelModels = voters.map((v) => v.modelId);
	const candidates = validatableCandidates(store, opts.limit);
	const jobs = jobsForCandidates(candidates, voters, opts.redo);

	// How many jobs each finding has in THIS run, computed once: the decision
	// below waits for exactly that many to finish, and recounting the whole
	// queue on every completion would make the panel O(jobs²).
	const jobsPerFinding = new Map<string, number>();
	for (const j of jobs) {
		jobsPerFinding.set(j.finding.id, (jobsPerFinding.get(j.finding.id) ?? 0) + 1);
	}

	const skipped = candidates.filter((f) => !jobsPerFinding.has(f.id)).length;

	const report: ValidateReport = {
		reviews: 0,
		passes: 0,
		votes: 0,
		truncated: 0,
		skipped,
		survived: [],
		refuted: [],
		unresolved: [],
		failures: [],
		unvoted: [],
		kappa: [],
		degraded: opts.degraded,
		elapsedS: 0,
		aborted: false,
	};

	// Sites are resolved once per finding and shared by its voters, so the
	// whole panel judges the same view of the code.
	const sites = new Map<string, FindingSite>();
	const siteFor = (f: Finding): FindingSite => {
		let s = sites.get(f.id);
		if (!s) {
			s = resolveSite(prepared, f);
			sites.set(f.id, s);
		}
		return s;
	};

	const reviewed = new Set<string>();
	const resolved = new Set<string>();
	const panelStarted = new Set<string>();
	const doneFindingJobs = new Map<string, number>();

	let done = 0;
	await pool(jobs, opts.concurrency ?? 1, async ({ finding, voter }) => {
		if (opts.signal?.aborted) {
			report.aborted = true;
			return;
		}

		if (finding.state === "hypothesized" && !panelStarted.has(finding.id)) {
			panelStarted.add(finding.id);
			store.setState(finding.id, "contested", "panel started");
		}

		const result = await runVoterPass({
			finding,
			voter,
			site: siteFor(finding),
			prepared,
			store,
			agentDir: opts.agentDir,
			cwd: opts.cwd,
			createSession: opts.createSession,
		});

		report.passes += 1;
		reviewed.add(finding.id);
		if (result.verdict) report.votes += 1;
		if (result.truncated) report.truncated += 1;
		if (result.error) {
			report.failures.push({
				findingId: finding.id,
				role: result.role,
				model: result.model,
				error: result.error,
			});
		}
		if (result.unvoted) {
			report.unvoted.push({
				findingId: finding.id,
				role: result.role,
				model: result.model,
			});
		}

		const n = (doneFindingJobs.get(finding.id) ?? 0) + 1;
		doneFindingJobs.set(finding.id, n);

		// Decide once every model in THIS run's jobs for the finding has
		// finished, and only then: deciding on a partial panel would be the
		// quorum-free refutation the rule exists to prevent.
		if (n === (jobsPerFinding.get(finding.id) ?? 0) && !resolved.has(finding.id)) {
			const fresh = store.get(finding.id);
			if (fresh && VALIDATABLE_STATES.has(fresh.state)) {
				const d = decide(fresh.votes, panelModels);
				if (d.outcome === "survived" || d.outcome === "refuted") {
					applyDecision(store, fresh, d);
					resolved.add(finding.id);
					(d.outcome === "survived" ? report.survived : report.refuted).push(finding.id);
				} else if (d.outcome === "split" || d.outcome === "abstained") {
					applyDecision(store, fresh, d);
					resolved.add(finding.id);
					report.unresolved.push(finding.id);
				}
				// incomplete: no state change; the failures list names it
			}
		}

		done += 1;
		opts.onProgress?.(done, jobs.length, `${voter.role}(${voter.modelId}) ${finding.id}`);
	});

	for (const f of candidates) {
		if (
			!reviewed.has(f.id) ||
			resolved.has(f.id) ||
			report.unresolved.includes(f.id)
		)
			continue;
		const fresh = store.get(f.id);
		if (fresh && VALIDATABLE_STATES.has(fresh.state)) {
			const d = decide(fresh.votes, panelModels);
			if (d.outcome === "incomplete") report.unresolved.push(f.id);
		}
	}

	report.reviews = reviewed.size;
	report.kappa = panelKappa(store, panelModels);
	report.elapsedS = Number(((Date.now() - started) / 1000).toFixed(1));
	return report;
}

/** Run `jobs` with at most `n` in flight, preserving per-job independence. */
async function pool<T>(
	jobs: T[],
	n: number,
	run: (job: T, index: number) => Promise<void>,
): Promise<void> {
	const width = Math.max(1, Math.floor(n));
	let next = 0;
	const workers = Array.from({ length: Math.min(width, jobs.length) }, async () => {
		for (;;) {
			const i = next++;
			if (i >= jobs.length) return;
			await run(jobs[i], i);
		}
	});
	await Promise.all(workers);
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

export interface ValidateArgs {
	limit?: number;
	concurrency?: number;
	redo: boolean;
	dryRun: boolean;
	/** Flags that were not understood, reported rather than ignored. */
	unknown: string[];
}

/**
 * Parse `/strike validate` flags.
 *
 * There is no --resume, because resume IS the default: a model that has voted
 * has voted, and re-asking it is a decision (--redo), not a convenience.
 * Unknown flags are collected, not ignored, for the same reason as in scan.
 */
export function parseValidateArgs(argv: string[]): ValidateArgs {
	const out: ValidateArgs = { redo: false, dryRun: false, unknown: [] };

	for (let i = 0; i < argv.length; i++) {
		const a = argv[i];
		if (!a) continue;
		const value = () => argv[++i];
		switch (a) {
			case "--limit":
				out.limit = Number(value());
				break;
			case "--concurrency":
				out.concurrency = Number(value());
				break;
			case "--redo":
				out.redo = true;
				break;
			case "--dry-run":
				out.dryRun = true;
				break;
			default:
				out.unknown.push(
					a.startsWith("--") ? `unknown flag ${a}` : `unexpected argument '${a}'`,
				);
		}
	}

	if (out.limit !== undefined && !Number.isFinite(out.limit)) {
		out.unknown.push("--limit needs a number");
		out.limit = undefined;
	}
	if (out.concurrency !== undefined && !Number.isFinite(out.concurrency)) {
		out.unknown.push("--concurrency needs a number");
		out.concurrency = undefined;
	}

	return out;
}

/**
 * The validate report, in words.
 *
 * The degraded line comes first, when present: it changes what every other
 * number in the report means, and a report that buries its own caveats is a
 * report that has already been misread.
 */
export function formatValidateReport(r: ValidateReport): string[] {
	const out: string[] = [];
	if (r.degraded) {
		out.push(
			"validate: DEGRADED PANEL — no model independent of the auditor voted; " +
				"these votes are a self-consistency check, not independent confirmation, " +
				"and no agreement number is reported",
		);
	}
	out.push(
		`validate: ${r.reviews} finding(s) panelled — ${r.votes} vote(s) in ` +
			`${r.passes} pass(es) over ${r.elapsedS}s`,
	);
	if (r.truncated > 0) {
		out.push(
			`validate: ${r.truncated} pass(es) hit the turn budget — a vote cast before ` +
				`the cut still counts`,
		);
	}
	const counts = [
		`survived ${r.survived.length}`,
		`refuted ${r.refuted.length}`,
		`unresolved ${r.unresolved.length}`,
	];
	if (r.skipped > 0) counts.push(`${r.skipped} already fully voted`);
	out.push(`validate:   ${counts.join("  ")}`);

	for (const k of r.kappa) {
		out.push(
			`validate:   kappa ${k.a} vs ${k.b}: ${k.kappa.toFixed(2)} (n=${k.n})`,
		);
	}
	for (const f of r.failures) {
		out.push(`validate: FAILED ${f.role}(${f.model}) on ${f.findingId}: ${f.error}`);
	}
	if (r.failures.length > 0) {
		out.push("validate: rerun /strike validate to retry the failed voters");
	}
	for (const u of r.unvoted) {
		out.push(
			`validate: ${u.findingId}: ${u.role}(${u.model}) argued a verdict in prose ` +
				`but cast no vote — not counted`,
		);
	}
	if (r.aborted) out.push("validate: aborted; completed votes are kept");
	return out;
}
