/**
 * Tests for the call graph: edges, reachability.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The graph must not connect two functions just because they both call the same
 * libc routine (that would make everything reachable from everything) and must
 * not choke on braces inside strings or comments.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import { indexFiles, type FunctionSymbol } from "../extensions/strike/prepare/symbols.ts";
import {
	buildCallGraph,
	nodeKey,
	reachableFrom,
	calleesOf,
} from "../extensions/strike/prepare/callgraph.ts";

function tmpWithSrc(src: string, name = "a.c"): string {
	const dir = mkdtempSync(join(tmpdir(), "strike-cg-"));
	writeFileSync(join(dir, name), src);
	return dir;
}

describe("calleesOf", () => {
	test("lists identifiers followed by open paren in a body", () => {
		const sym: FunctionSymbol = {
			name: "outer",
			file: "a.c",
			startLine: 1,
			endLine: 4,
			signature: "void outer(void)",
			language: "c",
		};
		const lines = ["void outer(void)", "{", "    inner(1);", "}"].join("\n").split("\n");
		expect(calleesOf(sym, lines)).toContain("inner");
	});
});

describe("buildCallGraph", () => {
	test("edges only link to known functions", () => {
		const dir = tmpWithSrc(
			[
				"void helper(void) { }",
				"void outer(void) {",
				"    helper();",
				"    printf(\"hi\"); // libc, not a symbol",
				"}",
			].join("\n"),
		);
		const { symbols } = indexFiles(dir, ["a.c"]);
		const cg = buildCallGraph(dir, symbols);
		const outer = symbols.find((s) => s.name === "outer")!;
		const calls = cg.calls.get(nodeKey("a.c", "outer"))!;
		expect(calls).toContain(nodeKey("a.c", "helper"));
		// printf is not a defined symbol, so it must not produce an edge.
		expect(calls.some((k) => k.endsWith("printf"))).toBe(false);
	});

	test("a 'call' inside a string does not create an edge", () => {
		const dir = tmpWithSrc(
			[
				'void victim(void) { }',
				'void outer(void) { const char *s = "victim(fake)"; }',
			].join("\n"),
		);
		const { symbols } = indexFiles(dir, ["a.c"]);
		const cg = buildCallGraph(dir, symbols);
		const outer = symbols.find((s) => s.name === "outer")!;
		expect(cg.calls.get(nodeKey("a.c", outer.name)) ?? []).toHaveLength(0);
	});

	test("two functions calling the same libc routine are NOT connected to each other", () => {
		const dir = tmpWithSrc(
			"#include <stdio.h>\nvoid a(void){ puts(\"x\"); }\nvoid b(void){ puts(\"y\"); }\n",
		);
		const { symbols } = indexFiles(dir, ["a.c"]);
		const cg = buildCallGraph(dir, symbols);
		expect(cg.calls.get(nodeKey("a.c", "a")) ?? []).not.toContain(nodeKey("a.c", "b"));
	});
});

describe("reachableFrom", () => {
	test("walk() reaches transitive callees and stops at known boundaries", () => {
		const dir = tmpWithSrc(
			[
				"void a(void){ b(); }",
				"void b(void){ c(); }",
				"void c(void){ printf(\"x\"); }",
				"void d(void){ }",
			].join("\n"),
		);
		const { symbols } = indexFiles(dir, ["a.c"]);
		const cg = buildCallGraph(dir, symbols);
		const reachable = reachableFrom(cg, [nodeKey("a.c", "a")]);
		expect(reachable).toContain(nodeKey("a.c", "a"));
		expect(reachable).toContain(nodeKey("a.c", "b"));
		expect(reachable).toContain(nodeKey("a.c", "c"));
		expect(reachable).not.toContain(nodeKey("a.c", "d"));
	});
});
