import { describe, expect, test } from "bun:test";
import { mkdtempSync, mkdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	PathEscape,
	auditTask,
	formatContext,
	formatHits,
	numberLines,
	resolveInRoot,
	searchRepo,
	sourceView,
	unitContext,
} from "../extensions/strike/scan/view.ts";
import { prepareRepo } from "../extensions/strike/prepare/index.ts";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;

describe("numberLines", () => {
	const src = ["alpha", "beta", "gamma", "delta"].join("\n");

	test("gutter carries the file's real line numbers", () => {
		expect(numberLines(src, 2, 3)).toBe("2 | beta\n3 | gamma");
	});

	test("the gutter is right-aligned so code stays column-aligned", () => {
		const many = Array.from({ length: 12 }, (_, i) => `L${i + 1}`).join("\n");
		const out = numberLines(many, 9, 11).split("\n");
		expect(out[0]).toBe(" 9 | L9");
		expect(out[1]).toBe("10 | L10");
	});

	test("out-of-range requests clamp rather than error", () => {
		expect(numberLines(src, 3, 999)).toBe("3 | gamma\n4 | delta");
		expect(numberLines(src, 0, 1)).toBe("1 | alpha");
		expect(numberLines(src, 9, 12)).toBe("");
	});

	test("source text is reproduced byte for byte", () => {
		const odd = 'a\t{ "x": 1 }  \n  trailing  ';
		const out = numberLines(odd, 1, 2);
		expect(out).toBe('1 | a\t{ "x": 1 }  \n2 |   trailing  ');
	});
});

describe("resolveInRoot", () => {
	const root = mkdtempSync(join(tmpdir(), "strike-view-"));
	mkdirSync(join(root, "src"), { recursive: true });
	writeFileSync(join(root, "src", "a.c"), "int a;\n");
	writeFileSync(join(root, "..", "outside.txt"), "secret\n");

	test("accepts paths inside the target", () => {
		expect(resolveInRoot(root, "src/a.c")).toContain("src/a.c");
	});

	test("refuses traversal out of the target", () => {
		expect(() => resolveInRoot(root, "../outside.txt")).toThrow(PathEscape);
		expect(() => resolveInRoot(root, "/etc/passwd")).toThrow(PathEscape);
	});

	test("refuses a symlink that points out of the target", () => {
		// The case a string-prefix check waves through: the path looks internal,
		// the file is not. An auditor reads hostile repos, so this is the one that
		// matters.
		symlinkSync("/etc/passwd", join(root, "src", "escape.c"));
		expect(() => resolveInRoot(root, "src/escape.c")).toThrow(PathEscape);
	});

	test("a missing file inside the root is a read error, not an escape", () => {
		expect(() => resolveInRoot(root, "src/nope.c")).not.toThrow();
	});
});

describe("sourceView", () => {
	test("names the file and numbers the body", () => {
		const out = sourceView(CORPUS, "src/util.c", 11, 18);
		expect(out.split("\n")[0]).toBe("src/util.c");
		expect(out).toContain("11 |");
		expect(out).toContain("18 |");
	});

	test("a huge range is truncated and says so", () => {
		const out = sourceView(CORPUS, "src/cfg.c", 1, 100000);
		expect(out).toContain("truncated at 400 lines");
	});
});

describe("unitContext", () => {
	const prepared = prepareRepo(CORPUS);
	const unit = (name: string) => prepared.units.find((u) => u.name === name)!;

	test("surfaces the caller of a function", () => {
		const ctx = unitContext(prepared.callgraph, unit("cfg_grow"));
		expect(ctx.callers.map((c) => c.name)).toContain("cfg_parse_line");
	});

	test("does NOT reach the second free — which is why search exists", () => {
		// cfg_grow leaves cfg->entries dangling on the realloc failure path and
		// cfg_close frees it again. cfg_close neither calls nor is called by
		// cfg_grow: the two are related only by the field they share, so the call
		// graph cannot express the relationship at all. An auditor limited to
		// strike_context is structurally unable to find this planted bug.
		const ctx = unitContext(prepared.callgraph, unit("cfg_grow"));
		const neighbours = [...ctx.callers, ...ctx.callees].map((n) => n.name);
		expect(neighbours).not.toContain("cfg_close");
	});

	test("surfaces the caller that makes the format string reachable", () => {
		const ctx = unitContext(prepared.callgraph, unit("cfg_log"));
		expect(ctx.callers.map((c) => c.name)).toContain("cfg_dump");
	});

	test("callees are listed too", () => {
		const ctx = unitContext(prepared.callgraph, unit("cfg_dump"));
		expect(ctx.callees.map((c) => c.name)).toContain("cfg_log");
	});

	test("an empty caller list is stated, not implied", () => {
		const text = formatContext({ callers: [], callees: [] });
		expect(text).toContain("nothing in this repo calls it");
		expect(text).toContain("do not treat that as unreachable");
	});
});

describe("searchRepo", () => {
	const prepared = prepareRepo(CORPUS);
	const files = prepared.repomap.files
		.filter((f) => f.kind === "source" || f.kind === "header")
		.map((f) => f.path);
	const find = (pattern: string, max = 60) =>
		searchRepo(CORPUS, files, prepared.symbols, pattern, max);

	test("reaches the second free the call graph cannot express", () => {
		const owners = find("free(cfg->entries)").map((h) => h.func);
		expect(owners).toContain("cfg_grow");
		expect(owners).toContain("cfg_close");
	});

	test("attributes every hit to its enclosing function", () => {
		for (const hit of find("cfg->entries")) {
			expect(hit.func).toBeDefined();
			expect(hit.line).toBeGreaterThan(0);
		}
	});

	test("matches literally, so punctuation is not regex", () => {
		expect(find("cfg->entries").length).toBeGreaterThan(0);
		// As a regex this would match almost every line; as a literal, nothing.
		expect(find("c.g->.ntries")).toEqual([]);
		expect(find("   ")).toEqual([]);
	});

	test("stops at the cap and says so", () => {
		const capped = find("cfg", 3);
		expect(capped.length).toBe(3);
		expect(formatHits(capped, "cfg", 3)).toContain("stopped at 3 hits");
	});

	test("an empty result is stated plainly", () => {
		expect(formatHits(find("no_such_symbol_anywhere"), "x", 60)).toContain(
			"no mention of x",
		);
	});
});

describe("auditTask", () => {
	const prepared = prepareRepo(CORPUS);
	const unit = prepared.units.find((u) => u.name === "cfg_run_hook")!;
	const task = auditTask(CORPUS, unit, unitContext(prepared.callgraph, unit));

	test("hands over everything Prepare already knows", () => {
		expect(task).toContain("cfg_run_hook");
		expect(task).toContain("src/hooks.c");
		expect(task).toContain(`${unit.startLine}-${unit.endLine}`);
		expect(task).toContain("exec");
		expect(task).toContain("CWE-78");
	});

	test("includes the numbered body", () => {
		expect(task).toContain(`${unit.startLine} |`);
	});

	test("unreachable is presented as weak evidence, not as dead code", () => {
		expect(task).toContain("weak evidence");
	});

	test("a function with no table sink is not described as safe", () => {
		const u = prepared.units.find((x) => x.name === "cfg_get")!;
		const t = auditTask(CORPUS, u, unitContext(prepared.callgraph, u));
		expect(t).toContain("judge the code on its own terms");
	});
});
