/**
 * Tests for the Prepare orchestration: the assembled knowledge base and history
 * truncation.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The gate for slice 2 is "a knowledge base built on a real repo, history
 * truncated". These tests assert the assembly produces a consumable queue, and
 * that truncation never leaves a .git directory behind (so a future fix commit
 * cannot be reached by the auditor).
 */

import { describe, expect, test } from "bun:test";
import { existsSync, readdirSync, mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
	prepareRepo,
	truncateToCommit,
} from "../extensions/strike/prepare/index.ts";

const ROOT = join(import.meta.dir, "..", "eval", "corpus", "libcfg", "repo");

describe("prepareRepo", () => {
	const prepared = prepareRepo(ROOT);

	test("assembles every stage product", () => {
		expect(prepared.repomap.sourceFiles.length).toBeGreaterThan(0);
		expect(prepared.symbols.length).toBe(12);
		expect(prepared.callgraph.nodes.length).toBe(prepared.symbols.length);
		expect(prepared.threat.entries.length).toBe(prepared.symbols.length);
	});

	test("units are sorted by priority, highest first", () => {
		for (let i = 1; i < prepared.units.length; i++) {
			expect(prepared.units[i].priority).toBeLessThanOrEqual(
				prepared.units[i - 1].priority,
			);
		}
	});

	test("every ScanUnit derives from a symbol with an exact range", () => {
		for (const u of prepared.units) {
			expect(u.startLine).toBeGreaterThan(0);
			expect(u.endLine).toBeGreaterThanOrEqual(u.startLine);
			expect(u.key).toBeDefined();
		}
	});

	test("the summary is not empty and reports the function count", () => {
		expect(prepared.summary.some((l) => l.includes("12 function"))).toBe(true);
	});
});

describe("truncateToCommit", () => {
	test("a plain tree is copied without any .git directory", () => {
		const dest = join(import.meta.dir, "..", ".tmp", "trunc-test");
		rmSync(dest, { recursive: true, force: true });

		const res = truncateToCommit(ROOT, dest);
		expect(res.ok).toBe(true);
		expect(existsSync(join(dest, "src", "cfg.c"))).toBe(true);
		// The whole point: no history directory, so no fix commit is reachable.
		expect(existsSync(join(dest, ".git"))).toBe(false);

		// And the truncated copy is still a full, preparable repo.
		const again = prepareRepo(dest);
		expect(again.repomap.sourceFiles).toContain("src/cfg.c");
	});

	test("a git repo can be materialized at HEAD without .git", () => {
		const strikeRoot = join(import.meta.dir, "..");
		// Dest lives OUTSIDE src, so the copy can never recurse into itself.
		const dest = mkdtempSync(join(tmpdir(), "strike-trunc-git-"));
		rmSync(dest, { recursive: true, force: true });

		const res = truncateToCommit(strikeRoot, dest);
		// src was materialized; history was not.
		expect(res.ok).toBe(true);
		expect(existsSync(join(dest, ".git"))).toBe(false);
		expect(readdirSync(dest).length).toBeGreaterThan(0);
	});
});
