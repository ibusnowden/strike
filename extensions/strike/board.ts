/**
 * board.ts — the pinned finding board.
 *
 * A security review's state is not in the conversation. Which findings are
 * still contested, which survived the panel, which proved out, and how far the
 * pipeline has walked are all facts the reviewer needs continuously — and in a
 * scrolling transcript they appear once and are gone by the next tool call.
 * So Strike pins a board above the editor and lets the transcript be what it
 * actually is: a log of how we got here.
 *
 * Everything here is PURE — string in, string out, no terminal, no model, no
 * store. That keeps the layout testable, and the invariant below is the reason
 * it needs testing at all.
 *
 * THE INVARIANT: no returned line may exceed the width it was given. pi renders
 * the widget differentially; a line one column too wide wraps, and a wrapped
 * widget forces a full transcript redraw on every single event. leanpi learned
 * this the expensive way.
 */

import type { Finding, FindingState } from "./findings.ts";
import { tally } from "./findings.ts";

export const STAGES = [
	"prepare",
	"scan",
	"validate",
	"dedup",
	"prove",
	"patch",
] as const;

export type Stage = (typeof STAGES)[number];

export type StageStatus =
	| { kind: "pending" }
	| { kind: "running"; done: number; total: number }
	| { kind: "done" }
	| { kind: "failed"; reason: string };

export interface BoardModel {
	target: string;
	commit?: string;
	/** role → model id, e.g. { auditor: "glm-5.2", counterpoint: "deepseek-v4-flash" } */
	panel: Record<string, string>;
	stages: Record<Stage, StageStatus>;
	findings: Finding[];
	eventCount: number;
}

/**
 * Width of a string as the terminal will draw it.
 *
 * Deliberately conservative: CJK and emoji occupy two columns, and combining
 * marks occupy none. Treating those as one column each is how a board that
 * passes its width test still wraps on real input — tapeout hit exactly this
 * when screenshot dumps mangled every CJK string it printed.
 */
export function displayWidth(s: string): number {
	let w = 0;
	for (const ch of s) {
		const cp = ch.codePointAt(0) ?? 0;
		if (cp === 0x200d) continue; // zero-width joiner
		if (cp >= 0x0300 && cp <= 0x036f) continue; // combining diacriticals
		if (cp >= 0xfe00 && cp <= 0xfe0f) continue; // variation selectors
		w += isWide(cp) ? 2 : 1;
	}
	return w;
}

function isWide(cp: number): boolean {
	return (
		(cp >= 0x1100 && cp <= 0x115f) || // Hangul Jamo
		(cp >= 0x2e80 && cp <= 0xa4cf) || // CJK radicals … Yi
		(cp >= 0xac00 && cp <= 0xd7a3) || // Hangul syllables
		(cp >= 0xf900 && cp <= 0xfaff) || // CJK compatibility ideographs
		(cp >= 0xfe30 && cp <= 0xfe6f) || // CJK compatibility forms
		(cp >= 0xff00 && cp <= 0xff60) || // fullwidth forms
		(cp >= 0xffe0 && cp <= 0xffe6) ||
		(cp >= 0x1f300 && cp <= 0x1f9ff) || // emoji
		(cp >= 0x20000 && cp <= 0x3fffd) // CJK ext B+
	);
}

/** Truncate to `width` columns, using an ellipsis when it does not fit. */
export function truncate(s: string, width: number): string {
	if (width <= 0) return "";
	if (displayWidth(s) <= width) return s;
	if (width === 1) return "…";
	let out = "";
	let w = 0;
	for (const ch of s) {
		const cw = displayWidth(ch);
		if (w + cw > width - 1) break;
		out += ch;
		w += cw;
	}
	return `${out}…`;
}

/** Pad to exactly `width` columns (truncating when too long). */
export function pad(s: string, width: number): string {
	const t = truncate(s, width);
	return t + " ".repeat(Math.max(0, width - displayWidth(t)));
}

const STATE_MARK: Record<FindingState, string> = {
	hypothesized: "?",
	contested: "~",
	survived: "s",
	refuted: "x",
	deduped: "=",
	proven: "!",
	unprovable: "-",
	patched: "+",
	validated: "*",
};

/**
 * Findings worth a row, most-actionable first.
 *
 * Proven bugs outrank contested ones because a proven bug is work someone must
 * now do. Refuted and deduped findings sort to the bottom but are NEVER
 * dropped: a refuted finding is the panel's decision, and hiding it makes a
 * wrong refutation invisible — which is the failure mode that quietly costs
 * you a real vulnerability.
 */
const STATE_RANK: Record<FindingState, number> = {
	proven: 0,
	patched: 1,
	validated: 2,
	survived: 3, // confirmed by the panel: the next stage's work
	contested: 4, // panel undecided — needs re-running or a human
	hypothesized: 5,
	unprovable: 6,
	deduped: 7,
	refuted: 8,
};

export function rankFindings(findings: Finding[]): Finding[] {
	return [...findings].sort((a, b) => {
		const r = STATE_RANK[a.state] - STATE_RANK[b.state];
		if (r !== 0) return r;
		return a.file.localeCompare(b.file) || a.line - b.line;
	});
}

/** `prepare ok  scan 42/318  validate ·  dedup ·  prove ·  patch ·` */
export function stageLine(
	stages: Record<Stage, StageStatus>,
	width: number,
): string {
	const parts = STAGES.map((s) => {
		const st = stages[s];
		switch (st.kind) {
			case "done":
				return `${s} ok`;
			case "running":
				return `${s} ${st.done}/${st.total}`;
			case "failed":
				return `${s} FAIL`;
			default:
				return `${s} .`;
		}
	});
	return truncate(parts.join("  "), width);
}

export function headerLine(m: BoardModel, width: number): string {
	const left = `STRIKE  ${m.target}${m.commit ? ` @ ${m.commit.slice(0, 8)}` : ""}`;
	const panel = Object.values(m.panel).join(" + ");
	const right = panel ? `panel: ${panel}` : "panel: (none)";

	// The panel is what makes the run trustworthy, so it earns its own line
	// rather than being silently dropped when the terminal is narrow.
	if (displayWidth(left) + 2 + displayWidth(right) > width) {
		return truncate(left, width);
	}
	const gap = width - displayWidth(left) - displayWidth(right);
	return left + " ".repeat(Math.max(1, gap)) + right;
}

/**
 * One finding row: `! CWE-787  heap overflow in parse_hdr   src/p.c:214  2/3`
 *
 * Columns are computed from the available width rather than fixed, so the board
 * degrades gracefully in a narrow terminal instead of wrapping.
 */
export function findingRow(f: Finding, width: number): string {
	const mark = STATE_MARK[f.state];
	const loc = `${f.file}:${f.line}`;
	const t = tally(f.votes);
	const score =
		t.models > 0 ? `${t.affirm}/${t.models}` : f.state === "hypothesized" ? "-" : "";

	// Fixed-ish right-hand columns, then the title takes whatever is left.
	const scoreW = Math.min(6, Math.max(3, displayWidth(score)));
	const locW = Math.min(28, Math.max(10, Math.floor(width * 0.3)));
	const classW = Math.min(10, Math.max(6, Math.floor(width * 0.12)));
	// The mark, then FOUR separator spaces (class/title, title/loc, loc/score,
	// and the one after the mark) are the fixed columns the title must pay for.
	const titleW = width - 1 - 4 - classW - locW - scoreW;

	if (titleW < 6) {
		// Too narrow for columns; show what matters most.
		return truncate(`${mark} ${f.title}`, width);
	}

	return (
		`${mark} ` +
		`${pad(f.bugClass, classW)} ` +
		`${pad(f.title, titleW)} ` +
		`${pad(loc, locW)} ` +
		`${pad(score, scoreW)}`
	).trimEnd();
}

export function summaryLine(m: BoardModel, width: number): string {
	const by = (s: FindingState) => m.findings.filter((f) => f.state === s).length;
	const parts = [
		`${m.findings.length} findings`,
		`${by("proven")} proven`,
		`${by("survived")} survived`,
		`${by("contested")} contested`,
		`${by("refuted")} refuted`,
		`${m.eventCount} events`,
	];
	return truncate(parts.join(" · "), width);
}

/**
 * Render the whole board.
 *
 * `maxRows` bounds the finding list — the board sits above the editor, so an
 * unbounded list would eat the screen on a repo with 300 findings. Overflow is
 * stated explicitly rather than silently cut, because a reviewer who cannot see
 * that 280 findings are hidden will believe the board is the whole story.
 */
export function buildBoard(
	m: BoardModel,
	width: number,
	maxRows = 8,
): string[] {
	if (width < 12) return [];

	const rule = "─".repeat(width);
	const ranked = rankFindings(m.findings);
	const shown = ranked.slice(0, maxRows);

	const lines = [headerLine(m, width), stageLine(m.stages, width), rule];

	if (shown.length === 0) {
		lines.push(truncate("(no findings yet)", width));
	} else {
		for (const f of shown) lines.push(findingRow(f, width));
		if (ranked.length > shown.length) {
			lines.push(
				truncate(`… ${ranked.length - shown.length} more (/strike list)`, width),
			);
		}
	}

	lines.push(rule, summaryLine(m, width));
	return lines;
}

/** Every stage pending — the state a fresh run starts in. */
export function emptyStages(): Record<Stage, StageStatus> {
	return Object.fromEntries(STAGES.map((s) => [s, { kind: "pending" }])) as Record<
		Stage,
		StageStatus
	>;
}
