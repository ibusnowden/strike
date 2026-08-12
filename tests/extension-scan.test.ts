/**
 * Drives the /strike command handler for real.
 *
 * tests/extension.test.ts checks that the surface is registered. This checks
 * that the handlers RUN, which is a different failure and a more expensive one:
 * extensions load through jiti with no compile step, so a bad import or a
 * renamed export in the scan wiring throws the first time a user types the
 * command, in a terminal, halfway through a review.
 *
 * Everything here stays on the no-model paths — the dry run, the argument
 * errors, the refusal when no auditor is live — so the test needs neither an
 * endpoint nor a GPU.
 */

import { describe, expect, test } from "bun:test";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;

interface Note {
	text: string;
	level: string;
}

async function load(): Promise<{
	command: (args: string) => Promise<void>;
	notes: Note[];
	start: () => Promise<void>;
}> {
	const home = mkdtempSync(join(tmpdir(), "strike-ext-"));
	process.env.STRIKE_HOME = home;
	process.env.PI_CODING_AGENT_DIR = join(home, "agent");

	const notes: Note[] = [];
	const handlers = new Map<string, (event: unknown, ctx: unknown) => Promise<void>>();
	let command: ((args: string, ctx: unknown) => Promise<void>) | undefined;

	const ui = {
		notify: (text: string, level: string) => notes.push({ text, level }),
		setWidget: () => {},
		setStatus: () => {},
	};
	const ctx = { cwd: CORPUS, ui } as never;

	const api = {
		registerTool: () => {},
		registerCommand: (_name: string, opts: { handler: typeof command }) => {
			command = opts.handler;
		},
		on: (event: string, handler: (e: unknown, c: unknown) => Promise<void>) => {
			handlers.set(event, handler);
		},
		appendEntry: () => {},
		registerShortcut: () => {},
		registerFlag: () => {},
	};

	const { default: strikeExtension } = await import("../extensions/strike/index.ts");
	strikeExtension(api as never);

	return {
		notes,
		start: async () => {
			await handlers.get("session_start")!({}, ctx);
		},
		command: async (args: string) => {
			await command!(args, ctx);
		},
	};
}

const said = (notes: Note[]) => notes.map((n) => n.text).join("\n");

describe("/strike command handlers", () => {
	test("session_start builds the knowledge base with no model at all", async () => {
		// Prepare is pure filesystem analysis, so a Strike launched with every
		// inference job down still has one real stage rather than a dead board.
		const s = await load();
		await s.start();
		expect(said(s.notes)).toContain("12 function(s) indexed");
	});

	test("/strike auditors explains when each auditor runs", async () => {
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("auditors");

		const text = said(s.notes);
		expect(text).toContain("memory");
		expect(text).toContain("every function");
		expect(text).toContain("sinks: exec");
	});

	test("/strike scan --dry-run lists the queue and contacts nothing", async () => {
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("scan --dry-run --limit 2");

		const text = said(s.notes);
		expect(text).toContain("scan would run");
		expect(text).toContain("cfg_run_hook");
		// A dry run must not reach the panel check; a user exploring the queue on
		// a machine with no live endpoint should still get an answer.
		expect(text).not.toContain("no auditor model");
	});

	test("a mistyped flag stops the command instead of scanning everything", async () => {
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("scan --limt 2");

		const text = said(s.notes);
		expect(text).toContain("--limt");
		expect(text).not.toContain("scan would run");
	});

	test("with no live model, scan refuses instead of failing per function", async () => {
		// The scratch agent dir has no panel.json, so nothing resolves. Failing
		// once here beats 29 identical connection errors.
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("scan --limit 1");

		const text = said(s.notes);
		expect(text).toContain("no auditor model is live");
		expect(s.notes.some((n) => n.level === "error")).toBe(true);
	});

	test("usage names the scan flags", async () => {
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("wat");
		expect(said(s.notes)).toContain("--resume");
	});
});
