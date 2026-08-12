import { describe, expect, test } from "bun:test";

import {
	AUDITORS,
	auditorByName,
	selectAuditors,
	unauditedLanguages,
	type Auditor,
} from "../extensions/strike/scan/auditors.ts";
import { prepareRepo } from "../extensions/strike/prepare/index.ts";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;

describe("selectAuditors", () => {
	test("a C function with no sinks still gets the universal auditor", () => {
		const picked = selectAuditors({ lang: "c", sinks: [] });
		expect(picked.map((a) => a.name)).toEqual(["memory"]);
	});

	test("specialists are gated on the sinks Prepare found", () => {
		const names = (sinks: string[]) =>
			selectAuditors({ lang: "c", sinks }).map((a) => a.name);

		expect(names(["free"])).toContain("lifetime");
		expect(names(["free"])).not.toContain("injection");
		expect(names(["exec"])).toContain("injection");
		expect(names(["alloc"])).toEqual(
			expect.arrayContaining(["memory", "lifetime", "arithmetic"]),
		);
	});

	test("language gates the registry", () => {
		expect(selectAuditors({ lang: "python", sinks: [] }).map((a) => a.name)).toEqual([
			"dataflow",
		]);
		// injection is the only cross-language auditor.
		expect(selectAuditors({ lang: "python", sinks: ["shell"] }).map((a) => a.name)).toEqual(
			["injection", "dataflow"],
		);
		expect(selectAuditors({ lang: "unknown", sinks: ["exec"] })).toEqual([]);
	});

	test("registry order is preserved, and no auditor is selected twice", () => {
		const picked = selectAuditors({ lang: "c", sinks: ["free", "exec", "alloc"] });
		const names = picked.map((a) => a.name);
		expect(new Set(names).size).toBe(names.length);
		const order = AUDITORS.map((a) => a.name);
		expect(names).toEqual(order.filter((n) => names.includes(n)));
	});
});

describe("the registry covers the planted bug classes", () => {
	// Each planted bug in the corpus needs an auditor whose brief includes its
	// class AND whose selection rule actually fires on that function. A registry
	// that owns CWE-415 but never runs on cfg_grow is a registry that cannot find
	// the bug, and the gap is invisible until recall comes back low.
	const planted = [
		{ fn: "cfg_parse_line", cwe: "CWE-787", auditor: "memory" },
		{ fn: "cfg_get", cwe: "CWE-125", auditor: "memory" },
		{ fn: "cfg_grow", cwe: "CWE-415", auditor: "lifetime" },
		{ fn: "cfg_alloc_array", cwe: "CWE-190", auditor: "arithmetic" },
		{ fn: "cfg_log", cwe: "CWE-134", auditor: "injection" },
		{ fn: "cfg_run_hook", cwe: "CWE-78", auditor: "injection" },
	];

	const prepared = prepareRepo(CORPUS);

	for (const p of planted) {
		test(`${p.fn} (${p.cwe}) is reached by the ${p.auditor} auditor`, () => {
			const unit = prepared.units.find((u) => u.name === p.fn);
			expect(unit).toBeDefined();

			const picked = selectAuditors(unit!).map((a) => a.name);
			expect(picked).toContain(p.auditor);
			expect(auditorByName(p.auditor)!.cwes).toContain(p.cwe);
		});
	}

	test("cfg_get is the case that justifies a universal auditor", () => {
		// If this ever gains a sink, the universal auditor stops being the only
		// thing standing between a planted bug and zero coverage -- and this test
		// should be the thing that says so.
		const unit = prepared.units.find((u) => u.name === "cfg_get")!;
		expect(unit.sinks).toEqual([]);
		expect(unit.priority).toBe(0);
		expect(selectAuditors(unit).map((a) => a.name)).toEqual(["memory"]);
	});

	test("every function in the corpus is audited by someone", () => {
		for (const u of prepared.units) {
			expect(selectAuditors(u).length).toBeGreaterThan(0);
		}
	});
});

describe("unauditedLanguages", () => {
	test("names a language nobody covers instead of returning nothing", () => {
		expect(unauditedLanguages([{ lang: "unknown" }, { lang: "c" }])).toEqual(["unknown"]);
		expect(unauditedLanguages([{ lang: "c" }, { lang: "python" }])).toEqual([]);
	});
});

describe("auditor definitions", () => {
	test("names are unique and prompts state their class", () => {
		expect(new Set(AUDITORS.map((a) => a.name)).size).toBe(AUDITORS.length);
		for (const a of AUDITORS) {
			expect(a.budget).toBeGreaterThan(0);
			expect(a.cwes.length).toBeGreaterThan(0);
			expect(a.langs.length).toBeGreaterThan(0);
			// The shared rules must survive into every prompt: an auditor that lost
			// the line-number rule reports lines it counted itself.
			expect(a.systemPrompt).toContain("NEVER count lines yourself");
			expect(a.systemPrompt).toContain("strike_finding_add");
		}
	});

	test("a specialist without sinks would never run, and none exists", () => {
		const orphans = AUDITORS.filter((a: Auditor) => !a.universal && a.sinks.length === 0);
		expect(orphans).toEqual([]);
	});
});
