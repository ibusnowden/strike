/**
 * Tests for the repo map: file discovery, classification, entrypoints.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * The map must never silently drop a file that might hold a bug, so the tests
 * that matter are the ones asserting that a weird or unclassifiable file is
 * REPORTED rather than swept out of the way.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";

import {
	buildRepoMap,
	cHasMain,
	pyHasMain,
} from "../extensions/strike/prepare/repomap.ts";

describe("cHasMain", () => {
	test("detects int main", () => {
		expect(cHasMain('int main(int argc, char **argv) { return 0; }')).toBe(true);
	});
	test("detects void main", () => {
		expect(cHasMain("void main(void) { }")).toBe(true);
	});
	test("does not match main in a comment", () => {
		expect(cHasMain('// int main(argc, argv)\nint f(void){return 0;}')).toBe(false);
	});
	test("does not match main inside a string literal", () => {
		expect(cHasMain('char *s = "int main(x)";')).toBe(false);
	});
});

describe("pyHasMain", () => {
	test("detects the __main__ guard", () => {
		expect(pyHasMain('if __name__ == "__main__":\n    main()')).toBe(true);
	});
	test("detects single quotes", () => {
		expect(pyHasMain("if __name__ == '__main__':\n    main()")).toBe(true);
	});
	test("rejects a plain call", () => {
		expect(pyHasMain("main()")).toBe(false);
	});
});

describe("buildRepoMap on the corpus", () => {
	const root = join(import.meta.dir, "..", "eval", "corpus", "libcfg", "repo");
	const map = buildRepoMap(root);

	test("classifies the C sources and the header", () => {
		expect(map.sourceFiles.sort()).toEqual([
			"src/cfg.c",
			"src/hooks.c",
			"src/util.c",
		]);
		expect(map.headers).toContain("src/cfg.h");
	});

	test("reports no entrypoint for a library without a main", () => {
		expect(map.entrypointFiles).toEqual([]);
	});

	test("every source maps to the c language", () => {
		for (const f of map.files) {
			if (f.kind === "source") expect(f.lang).toBe("c");
		}
	});
});

describe("buildRepoMap on a synthetic tree", () => {
	test("detects an entrypoint and reports an unsupported file", () => {
		const dir = mkdtempSync(join(tmpdir(), "strike-repomap-"));
		writeFileSync(
			join(dir, "main.c"),
			"int main(int argc, char **argv) { return run(); }\n",
		);
		writeFileSync(join(dir, "README.somethingweird"), "not source, not asset");

		const map = buildRepoMap(dir);
		expect(map.sourceFiles).toContain("main.c");
		expect(map.entrypointFiles).toContain("main.c");
		// A file we cannot classify is surfaced, never ignored.
		expect(map.skipped.some((s) => s.file === "README.somethingweird")).toBe(true);
	});
});
