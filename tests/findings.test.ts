/**
 * Tests for the finding store.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The store is event-sourced precisely so that concurrent stage workers cannot
 * lose each other's writes, so the tests that matter most are the ones about
 * replay, idempotence, and surviving a torn log.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, appendFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	FindingStore,
	findingId,
	fold,
	tally,
	TERMINAL_STATES,
	type StrikeEvent,
	type Vote,
} from "../extensions/strike/findings.ts";

function tmpStore(): FindingStore {
	const dir = mkdtempSync(join(tmpdir(), "strike-test-"));
	return new FindingStore(join(dir, "findings.jsonl"));
}

const SAMPLE = {
	title: "heap overflow in parse_hdr",
	bugClass: "CWE-787",
	file: "src/parse.c",
	line: 214,
	func: "parse_hdr",
	hypothesis: "len is attacker controlled and never bounded against buf size",
	evidence: ["memcpy(buf, src, len);"],
	auditor: "memory-safety",
	auditorModel: "glm-5.2",
};

describe("findingId", () => {
	test("is stable across identical claims", () => {
		expect(findingId(SAMPLE)).toBe(findingId({ ...SAMPLE }));
	});

	test("ignores line drift", () => {
		// A finding must not resurrect as new because an import was added above it.
		const a = findingId(SAMPLE);
		const b = findingId({ ...SAMPLE, line: 999 } as typeof SAMPLE);
		expect(a).toBe(b);
	});

	test("ignores whitespace and case in the hypothesis", () => {
		expect(findingId({ ...SAMPLE, hypothesis: "  LEN is Attacker   controlled and never bounded against buf size " })).toBe(
			findingId(SAMPLE),
		);
	});

	test("separates different bug classes at one location", () => {
		expect(findingId({ ...SAMPLE, bugClass: "CWE-416" })).not.toBe(
			findingId(SAMPLE),
		);
	});
});

describe("store round-trip", () => {
	test("a finding survives reload from disk", () => {
		const s = tmpStore();
		const id = s.add(SAMPLE);
		s.setState(id, "contested", "sent to panel");

		const reloaded = new FindingStore(s.path);
		const f = reloaded.get(id);
		expect(f).toBeDefined();
		expect(f!.title).toBe(SAMPLE.title);
		expect(f!.state).toBe("contested");
	});

	test("re-adding the same finding does not reset its votes", () => {
		// Two scan passes over one repo must not wipe the panel's work.
		const s = tmpStore();
		const id = s.add(SAMPLE);
		s.vote(id, {
			voter: "debater",
			model: "deepseek-v4-flash",
			verdict: "affirm",
			rationale: "reachable from the public parser entrypoint",
		});
		s.add(SAMPLE);

		const f = s.get(id)!;
		expect(f.votes).toHaveLength(1);
		expect(f.state).toBe("hypothesized");
	});

	test("open() excludes terminal states", () => {
		const s = tmpStore();
		const a = s.add(SAMPLE);
		const b = s.add({ ...SAMPLE, hypothesis: "second distinct claim" });
		s.setState(b, "refuted", "not reachable");

		expect(s.open().map((f) => f.id)).toEqual([a]);
		expect(TERMINAL_STATES.has("refuted")).toBe(true);
	});
});

describe("torn logs", () => {
	test("a half-written final line does not lose the completed findings", () => {
		const s = tmpStore();
		const id = s.add(SAMPLE);
		// Simulate a worker killed mid-append.
		appendFileSync(s.path, '{"type":"vote_cast","at":"2026', "utf8");

		const reloaded = new FindingStore(s.path);
		expect(reloaded.get(id)).toBeDefined();
	});

	test("events referencing an unknown finding are ignored, not fatal", () => {
		const evs: StrikeEvent[] = [
			{ type: "note", at: "2026-08-10T00:00:00Z", id: "nope", text: "orphan" },
		];
		expect(() => fold(evs)).not.toThrow();
		expect(fold(evs).size).toBe(0);
	});

	test("an empty log loads as an empty run", () => {
		const dir = mkdtempSync(join(tmpdir(), "strike-test-"));
		const p = join(dir, "findings.jsonl");
		writeFileSync(p, "\n\n", "utf8");
		expect(new FindingStore(p).all()).toEqual([]);
	});
});

describe("tally groups by model, not by voter", () => {
	const v = (model: string, verdict: Vote["verdict"], voter = "d"): Vote => ({
		voter,
		model,
		verdict,
		rationale: "",
	});

	test("two personas of one model count once", () => {
		// This is the whole point of the panel: correlated reasoners must not be
		// counted as independent confirmations.
		const t = tally([
			v("glm-5.2", "affirm", "optimist"),
			v("glm-5.2", "affirm", "pessimist"),
		]);
		expect(t).toEqual({ affirm: 1, refute: 0, abstain: 0, models: 1 });
	});

	test("distinct models each count", () => {
		const t = tally([v("glm-5.2", "affirm"), v("deepseek-v4-flash", "affirm")]);
		expect(t.affirm).toBe(2);
		expect(t.models).toBe(2);
	});

	test("a model's latest vote supersedes its earlier one", () => {
		// The --redo case: the re-vote replaces the verdict it is re-asking,
		// rather than merging with it into a self-cancel.
		const t = tally([
			v("glm-5.2", "affirm", "a"),
			v("glm-5.2", "refute", "a"),
			v("deepseek-v4-flash", "refute"),
		]);
		expect(t).toEqual({ affirm: 0, refute: 2, abstain: 0, models: 2 });
	});

	test("a model that re-votes abstain is counted as abstaining", () => {
		const t = tally([
			v("glm-5.2", "affirm", "a"),
			v("glm-5.2", "abstain", "a"),
		]);
		expect(t).toEqual({ affirm: 0, refute: 0, abstain: 1, models: 1 });
	});

	test("no votes is not an affirmation", () => {
		expect(tally([])).toEqual({ affirm: 0, refute: 0, abstain: 0, models: 0 });
	});
});

describe("scan coverage events", () => {
	const rec = (over: Partial<import("../extensions/strike/findings.ts").ScanRecord> = {}) => ({
		key: "src/cfg.c::cfg_grow",
		auditor: "lifetime",
		model: "deepseek-v4-flash",
		findings: 0,
		turns: 3,
		truncated: false,
		...over,
	});

	test("coverage is recorded independently of any finding", () => {
		const s = tmpStore();
		s.markScanned(rec());
		expect(s.scanRecords()).toHaveLength(1);
		// It is not a finding and must not appear as one.
		expect(s.all()).toEqual([]);
	});

	test("a scanned-nothing pass is a result, not an absence", () => {
		// "audited and clean" and "never audited" are different facts, and only
		// this event distinguishes them.
		const s = tmpStore();
		s.markScanned(rec({ findings: 0 }));
		expect(s.scannedPairs().has("src/cfg.c::cfg_grow##lifetime")).toBe(true);
	});

	test("a failed pass is remembered but is NOT coverage", () => {
		// Otherwise a dead endpoint turns into a permanent blind spot in a report
		// that claims to have looked everywhere.
		const s = tmpStore();
		s.markScanned(rec({ error: "ECONNREFUSED" }));
		expect(s.scanRecords()).toHaveLength(1);
		expect(s.scannedPairs().size).toBe(0);
	});

	test("the same function audited by two auditors is two pairs", () => {
		const s = tmpStore();
		s.markScanned(rec({ auditor: "lifetime" }));
		s.markScanned(rec({ auditor: "memory" }));
		expect(s.scannedPairs().size).toBe(2);
	});

	test("coverage survives a reopen, like every other event", () => {
		const s = tmpStore();
		s.markScanned(rec());
		expect(new FindingStore(s.path).scanRecords()).toHaveLength(1);
	});

	test("fold ignores coverage events instead of tripping on them", () => {
		const events: StrikeEvent[] = [
			{ type: "unit_scanned", at: "2026-01-01T00:00:00Z", scan: rec() },
		];
		expect(fold(events).size).toBe(0);
	});
});
