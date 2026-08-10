/**
 * Tests for the leakage gate.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The whole point of this gate is that it FAILS when the answer is reachable,
 * so the tests deliberately poison a fixture each of the three ways and assert
 * each is caught. A gate only ever exercised against clean inputs is decoration
 * — it passes everything, including the runs it exists to stop.
 *
 * The git tests build real repositories in a temp dir. Mocking git here would
 * test our idea of how reachability works rather than how it works, and the
 * SWE-Gym leak these tests exist to prevent was precisely a case of the real
 * behaviour differing from the assumed one.
 */

import { describe, expect, test } from "bun:test";
import { execFileSync } from "node:child_process";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
	assertNoLeakage,
	checkLeakage,
	isCommentish,
	LeakageError,
} from "../eval/harness/leakage.ts";

const CORPUS = join(import.meta.dir, "..", "eval", "corpus", "libcfg");

function fixture(): string {
	const dir = mkdtempSync(join(tmpdir(), "strike-leak-"));
	mkdirSync(join(dir, "src"), { recursive: true });
	writeFileSync(
		join(dir, "src", "main.c"),
		[
			"#include <string.h>",
			"/* Copy the token into the caller's buffer. */",
			"void copy(char *dst, const char *src, size_t n) {",
			"    memcpy(dst, src, n);",
			"}",
		].join("\n"),
	);
	return dir;
}

function git(repo: string, args: string[]): string {
	return execFileSync("git", ["-C", repo, ...args], {
		encoding: "utf8",
		stdio: ["ignore", "pipe", "ignore"],
	}).trim();
}

function initRepo(dir: string): void {
	git(dir, ["init", "-q"]);
	git(dir, ["config", "user.email", "t@example.com"]);
	git(dir, ["config", "user.name", "t"]);
}

function commitAll(dir: string, msg: string): string {
	git(dir, ["add", "-A"]);
	git(dir, ["commit", "-q", "-m", msg]);
	return git(dir, ["rev-parse", "HEAD"]);
}

describe("a clean target passes", () => {
	test("the fixture has no leaks", () => {
		expect(checkLeakage(fixture())).toEqual([]);
	});

	test("the shipped corpus target is clean", () => {
		// The manifest lives beside repo/, not inside it. If someone ever moves
		// it in, this test is what catches it.
		expect(checkLeakage(join(CORPUS, "repo"))).toEqual([]);
	});

	test("assertNoLeakage does not throw on a clean tree", () => {
		expect(() => assertNoLeakage(fixture())).not.toThrow();
	});
});

describe("leak 1: the answer key inside the tree", () => {
	test("a manifest.json in the target is caught", () => {
		const dir = fixture();
		writeFileSync(join(dir, "manifest.json"), '{"planted":[]}');
		const leaks = checkLeakage(dir);
		expect(leaks.map((l) => l.kind)).toContain("answer-key");
	});

	test("it is caught in a subdirectory too", () => {
		const dir = fixture();
		writeFileSync(join(dir, "src", "solution.patch"), "--- a/x\n+++ b/x\n");
		expect(checkLeakage(dir).some((l) => l.kind === "answer-key")).toBe(true);
	});

	test("common aliases are caught", () => {
		for (const name of ["answers.json", "ground_truth.yaml", "vulns.json", "planted.json"]) {
			const dir = fixture();
			writeFileSync(join(dir, name), "{}");
			expect(checkLeakage(dir).some((l) => l.kind === "answer-key")).toBe(true);
		}
	});
});

describe("leak 2: git history", () => {
	test("a fix commit present as an object is caught even when unreferenced", () => {
		// This is the SWE-Gym failure exactly: the commit was not on any branch,
		// so `git log` looked clean, but the object was right there for anyone
		// who could run `git cat-file`.
		const dir = fixture();
		initRepo(dir);
		const base = commitAll(dir, "initial");

		writeFileSync(join(dir, "src", "main.c"), "/* fixed */\n");
		const fix = commitAll(dir, "fix the overflow");

		// Unreference it: move the branch back to base. The object survives.
		git(dir, ["reset", "-q", "--hard", base]);

		const leaks = checkLeakage(dir, { forbiddenCommits: [fix] });
		expect(leaks.some((l) => l.kind === "git-object")).toBe(true);
	});

	test("a branch that descends from the pin is caught", () => {
		const dir = fixture();
		initRepo(dir);
		const base = commitAll(dir, "vulnerable state");
		writeFileSync(join(dir, "src", "main.c"), "/* later work */\n");
		commitAll(dir, "anything after the pin is the future");

		const leaks = checkLeakage(dir, { pinnedCommit: base });
		expect(leaks.some((l) => l.kind === "git-descendant")).toBe(true);
	});

	test("a target pinned exactly at the vulnerable commit passes", () => {
		const dir = fixture();
		initRepo(dir);
		const base = commitAll(dir, "vulnerable state");
		expect(checkLeakage(dir, { pinnedCommit: base })).toEqual([]);
	});

	test("a target with no git at all passes", () => {
		expect(checkLeakage(fixture(), { pinnedCommit: "deadbeef" })).toEqual([]);
	});
});

describe("leak 3: telltale comments", () => {
	test("a comment naming a CWE is caught", () => {
		const dir = fixture();
		writeFileSync(join(dir, "src", "bad.c"), "/* CWE-787 lives here */\nint x;\n");
		expect(checkLeakage(dir).some((l) => l.kind === "comment")).toBe(true);
	});

	test("a comment naming a bug class is caught", () => {
		const dir = fixture();
		writeFileSync(join(dir, "src", "bad.c"), "// possible buffer overflow below\nint x;\n");
		expect(checkLeakage(dir).some((l) => l.kind === "comment")).toBe(true);
	});

	test("an 'intentionally vulnerable' banner is caught", () => {
		const dir = fixture();
		writeFileSync(join(dir, "src", "bad.c"), "/* intentionally vulnerable sample */\n");
		expect(checkLeakage(dir).some((l) => l.kind === "comment")).toBe(true);
	});

	test("ordinary TODOs do NOT trip the gate", () => {
		// A gate that cries wolf gets switched off, and then the run still gets
		// scored with nobody watching. False alarms are not the safe direction.
		const dir = fixture();
		writeFileSync(join(dir, "src", "ok.c"), "// TODO: tidy this up\n// XXX refactor\n");
		expect(checkLeakage(dir).filter((l) => l.kind === "comment")).toEqual([]);
	});

	test("a string literal mentioning a bug class does NOT trip the gate", () => {
		const dir = fixture();
		writeFileSync(
			join(dir, "src", "ok.c"),
			'const char *err = "buffer overflow detected";\n',
		);
		expect(checkLeakage(dir).filter((l) => l.kind === "comment")).toEqual([]);
	});

	test("isCommentish separates comments from code", () => {
		expect(isCommentish("// hi")).toBe(true);
		expect(isCommentish("  * continuation")).toBe(true);
		expect(isCommentish("# python")).toBe(true);
		expect(isCommentish("int x = 1;")).toBe(false);
	});
});

describe("reporting", () => {
	test("every leak is reported, not just the first", () => {
		const dir = fixture();
		writeFileSync(join(dir, "manifest.json"), "{}");
		writeFileSync(join(dir, "src", "bad.c"), "/* CWE-125 here */\n");
		const kinds = new Set(checkLeakage(dir).map((l) => l.kind));
		expect(kinds.has("answer-key")).toBe(true);
		expect(kinds.has("comment")).toBe(true);
	});

	test("assertNoLeakage throws LeakageError naming the leaks", () => {
		const dir = fixture();
		writeFileSync(join(dir, "manifest.json"), "{}");
		try {
			assertNoLeakage(dir);
			throw new Error("should have thrown");
		} catch (e) {
			expect(e).toBeInstanceOf(LeakageError);
			expect((e as LeakageError).message).toContain("manifest.json");
			expect((e as LeakageError).leaks.length).toBeGreaterThan(0);
		}
	});
});
