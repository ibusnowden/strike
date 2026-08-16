/**
 * Tests for the threat model: sink classification + reachability ranking.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The model decides where Scan spends its budget, so these tests pin the two
 * inputs to that decision: which operations count as sinks, and whether an
 * entrypoint reaches the function.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { indexFiles } from "../extensions/strike/prepare/symbols.ts";
import { buildRepoMap } from "../extensions/strike/prepare/repomap.ts";
import { buildThreatModel, scanSinks } from "../extensions/strike/prepare/threat.ts";

describe("scanSinks", () => {
	test("C: system() is a shell-injection sink", () => {
		const hits = scanSinks("c", "/bin/sh -c 'x'; system(buf); (void)0;");
		expect(hits.some((h) => h.id === "exec" && h.cwe === "CWE-78")).toBe(true);
	});

	test("C: fprintf with a variable format is a format-string sink", () => {
		expect(scanSinks("c", "fprintf(stderr, msg);").some((h) => h.id === "fmt")).toBe(true);
	});

	test("C: single-argument printf(buf) is a format-string sink", () => {
		// The classic CWE-134 has no comma, so a comma-required pattern drops
		// exactly the worst case.
		expect(scanSinks("c", "printf(buf);").some((h) => h.id === "fmt")).toBe(true);
		expect(scanSinks("c", "printf( msg )").some((h) => h.id === "fmt")).toBe(true);
		expect(scanSinks("c", "printf((const char *)buf);").some((h) => h.id === "fmt")).toBe(true);
	});

	test("C: printf with only a literal format is not the fmt sink", () => {
		expect(scanSinks("c", 'printf("hi\\n");').some((h) => h.id === "fmt")).toBe(false);
	});

	test("Python: os.system is a shell sink, memcpy is not", () => {
		expect(scanSinks("python", "os.system(cmd)").map((h) => h.id)).toContain("shell");
		// A sink table entry that makes no sense in this language is absent.
		expect(scanSinks("python", "memcpy(a,b,c)")).toEqual([]);
	});

	test("Python: os.path.join is a path sink (regression: doubled dot)", () => {
		const hits = scanSinks("python", "open(os.path.join(base, name), 'r')");
		expect(hits.some((h) => h.id === "path")).toBe(true);
	});

	test("a bare .execute( is a sql sink", () => {
		expect(scanSinks("python", "cursor.execute(query)").some((h) => h.id === "sqli")).toBe(true);
	});

	test("an unknown language has no sinks, truthfully", () => {
		expect(scanSinks("unknown", "system(buf)")).toEqual([]);
	});
});

describe("buildThreatModel", () => {
	test("a reachable sink ranks above an unreachable one", () => {
		const dir = mkdtempSync(join(tmpdir(), "strike-threat-"));
		// main reaches dangerous() which reaches a real exec sink.
		writeFileSync(
			join(dir, "app.c"),
			[
				"#include <stdlib.h>",
				"int main(int argc, char **argv) { return dangerous(argv[1]); }",
				"int dangerous(const char *cmd) { return system(cmd); }",
				"int isolated(void) { return system(\"safe\"); }",
			].join("\n"),
		);

		const root = dir;
		const { symbols } = indexFiles(root, ["app.c"]);
		const rmap = buildRepoMap(root, ["app.c"]);
		const threat = buildThreatModel(root, symbols, rmap);

		const dangerous = threat.entries.find((e) => e.name === "dangerous")!;
		const isolated = threat.entries.find((e) => e.name === "isolated")!;

		expect(dangerous.reachable).toBe(true);
		expect(dangerous.sinks).toContain("exec");
		expect(dangerous.maxRisk).toBe("high");

		expect(isolated.reachable).toBe(false);
		expect(isolated.priority).toBeLessThan(dangerous.priority);
	});

	test("the planted bug functions get the class we expect from the corpus", () => {
		const root = join(import.meta.dir, "..", "eval", "corpus", "libcfg", "repo");
		const { symbols } = indexFiles(root, ["src/cfg.c", "src/util.c", "src/hooks.c"]);
		const rmap = buildRepoMap(root);
		const threat = buildThreatModel(root, symbols, rmap);

		const hook = threat.entries.find((e) => e.name === "cfg_run_hook")!;
		expect(hook.sinks).toContain("exec");
		expect(hook.cwes).toContain("CWE-78");

		const log = threat.entries.find((e) => e.name === "cfg_log")!;
		expect(log.sinks).toContain("fmt");
		expect(log.cwes).toContain("CWE-134");

		// The off-by-one in cfg_get has no sink keyword but is still indexed and
		// on the board at the lowest risk, not dropped.
		const get = threat.entries.find((e) => e.name === "cfg_get")!;
		expect(get).toBeDefined();
		expect(get.maxRisk).toBe("none");
	});
});
