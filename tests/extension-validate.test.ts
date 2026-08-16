/**
 * Drives the /strike validate command handler for real, the way
 * tests/extension-scan.test.ts does for scan.
 *
 * Everything stays on the no-model paths: the refusal when no counterpoint is
 * live, the dry run, the argument errors. The dry run is the interesting one —
 * it must list the voter queue from a real (faked) panel file without touching
 * an endpoint, so a user exploring what a validate would do on a machine with
 * no live inference still gets an answer.
 */

import { describe, expect, test } from "bun:test";
import { existsSync, mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const CORPUS = `${import.meta.dir}/../eval/corpus/libcfg/repo`;

interface Note {
	text: string;
	level: string;
}

async function load(panel?: { panel: object; models: object }): Promise<{
	command: (args: string) => Promise<void>;
	notes: Note[];
	start: () => Promise<void>;
	seedFinding: (f: object) => void;
}> {
	const home = mkdtempSync(join(tmpdir(), "strike-val-ext-"));
	process.env.STRIKE_HOME = home;
	const agentDir = join(home, "agent");
	process.env.PI_CODING_AGENT_DIR = agentDir;
	mkdirSync(agentDir, { recursive: true });

	if (panel) {
		writeFileSync(join(agentDir, "panel.json"), JSON.stringify(panel.panel, null, 2));
		writeFileSync(join(agentDir, "models.json"), JSON.stringify(panel.models, null, 2));
	}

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

	// The run is keyed by target, exactly as the extension keys it.
	const slug = CORPUS.replace(/[^A-Za-z0-9._-]/g, "_").replace(/^_+/, "");
	const runDir = join(home, "runs", slug);
	mkdirSync(runDir, { recursive: true });

	return {
		notes,
		start: async () => {
			await handlers.get("session_start")!({}, ctx);
		},
		command: async (args: string) => {
			await command!(args, ctx);
		},
		seedFinding: (f: object) => {
			const path = join(runDir, "findings.jsonl");
			if (!existsSync(path)) {
				writeFileSync(path, "");
			}
			writeFileSync(
				path,
				`${JSON.stringify({ type: "finding_added", at: new Date().toISOString(), finding: f })}\n`,
				{ flag: "a" },
			);
		},
	};
}

const PANEL = {
	panel: {
		auditor: "deepseek-v4-flash",
		counterpoint: "qwen3.8",
		debater: "deepseek-v4-flash",
	},
	endpoints: [
		{
			alias: "deepseek-v4-flash",
			served: "deepseek-v4-flash",
			base_url: "http://127.0.0.1:9/v1",
			host: "127.0.0.1",
			port: "9",
			job: "1",
			job_live: true,
			status: "live",
			models: ["deepseek-v4-flash"],
			slots: 1,
			context: 8192,
			source: "test",
		},
		{
			alias: "qwen3.8",
			served: "qwen3.8",
			base_url: "http://127.0.0.1:10/v1",
			host: "127.0.0.1",
			port: "10",
			job: "2",
			job_live: true,
			status: "live",
			models: ["qwen3.8"],
			slots: 1,
			context: 8192,
			source: "test",
		},
	],
	warnings: [],
};

const MODELS = {
	providers: {
		"deepseek-v4-flash": {
			name: "deepseek-v4-flash [test]",
			baseUrl: "http://127.0.0.1:9/v1",
			api: "openai-completions",
			apiKey: "local",
			compat: { supportsDeveloperRole: false, supportsReasoningEffort: false },
			models: [
				{
					id: "deepseek-v4-flash",
					name: "deepseek-v4-flash",
					reasoning: false,
					input: ["text"],
					contextWindow: 8192,
					maxTokens: 1024,
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				},
			],
		},
		"qwen3.8": {
			name: "qwen3.8 [test]",
			baseUrl: "http://127.0.0.1:10/v1",
			api: "openai-completions",
			apiKey: "local",
			compat: { supportsDeveloperRole: false, supportsReasoningEffort: false },
			models: [
				{
					id: "qwen3.8",
					name: "qwen3.8",
					reasoning: false,
					input: ["text"],
					contextWindow: 8192,
					maxTokens: 1024,
					cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
				},
			],
		},
	},
};

const F1 = {
	id: "feedfacefeed",
	title: "off-by-one out-of-bounds read in cfg_get",
	bugClass: "CWE-125",
	file: "src/cfg.c",
	line: 122,
	func: "cfg_get",
	hypothesis: "the loop condition is i <= cfg->count, reading one entry past the end",
	evidence: ["for (i = 0; i <= cfg->count; i++)"],
	auditor: "memory",
	auditorModel: "deepseek-v4-flash",
};

const said = (notes: Note[]) => notes.map((n) => n.text).join("\n");

describe("/strike validate handler", () => {
	test("with no live model, validate refuses once instead of failing per finding", async () => {
		const s = await load();
		s.seedFinding(F1);
		await s.start();
		s.notes.length = 0;
		await s.command("validate");

		const text = said(s.notes);
		expect(text).toContain("no counterpoint or debater model is live");
		expect(s.notes.some((n) => n.level === "error")).toBe(true);
	});

	test("a dry run lists the voter queue from the panel file and contacts nothing", async () => {
		const s = await load({ panel: PANEL, models: MODELS });
		s.seedFinding(F1);
		await s.start();
		s.notes.length = 0;
		await s.command("validate --dry-run");

		const text = said(s.notes);
		// The debater seat holds the auditor's own model, so it is barred from
		// voting on its own claim: only the independent counterpoint votes.
		expect(text).toContain("validate would run 1 voter pass(es):");
		expect(text).toContain("feedfacefeed");
		expect(text).toContain("counterpoint");
		expect(text).not.toContain("debater");
		expect(text).toContain("CWE-125");
	});

	test("a dry run with no findings says there is nothing to validate", async () => {
		const s = await load({ panel: PANEL, models: MODELS });
		await s.start();
		s.notes.length = 0;
		await s.command("validate --dry-run");
		expect(said(s.notes)).toContain("validate would run 0 voter pass(es):");
	});

	test("a mistyped flag stops the command instead of re-voting everything", async () => {
		const s = await load({ panel: PANEL, models: MODELS });
		s.seedFinding(F1);
		await s.start();
		s.notes.length = 0;
		await s.command("validate --red0");

		const text = said(s.notes);
		expect(text).toContain("unknown flag --red0");
		expect(text).not.toContain("voter pass(es)");
	});

	test("usage names the validate flags", async () => {
		const s = await load();
		await s.start();
		s.notes.length = 0;
		await s.command("wat");
		const text = said(s.notes);
		expect(text).toContain("validate");
		expect(text).toContain("--redo");
		expect(text).toContain("--dry-run");
	});
});
