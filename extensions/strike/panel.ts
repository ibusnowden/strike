/**
 * panel.ts — which model plays which role.
 *
 * MDASH's false-positive filter rests on a panel of models with different
 * lineages: a heavy reasoner to audit, an independent second SOTA model to
 * argue against it, and a cheap model for high-volume passes. The independence
 * is the load-bearing part. Two personas backed by one model are correlated
 * reasoners -- they make the same mistake for the same reason -- so a "debate"
 * between them filters little while producing a confidence number that looks
 * every bit as good as one that was earned.
 *
 * So the panel is CONFIGURATION, not architecture. bin/wire_panel.py resolves
 * roles against endpoints that are actually live and writes panel.json; this
 * module reads it and hands back resolved pi models. A missing role degrades
 * the stage that needs it and is reported, never silently substituted.
 */

import { readFileSync } from "node:fs";
import { join } from "node:path";

import type { Model } from "@earendil-works/pi-ai/compat";
import { ModelRuntime } from "@earendil-works/pi-coding-agent";

export type Role = "auditor" | "counterpoint" | "debater" | "triage";

export const ROLES: readonly Role[] = [
	"auditor",
	"counterpoint",
	"debater",
	"triage",
];

export interface EndpointInfo {
	alias: string;
	served: string;
	base_url: string;
	host: string;
	port: string;
	job?: string;
	job_live?: boolean | null;
	status: "live" | "loading" | "dead-job" | "unreachable";
	models: string[];
	/** Concurrent requests the server can actually serve; null when unknown. */
	slots?: number | null;
}

export interface PanelFile {
	panel: Partial<Record<Role, string>>;
	endpoints: EndpointInfo[];
	warnings: string[];
}

export function readPanelFile(agentDir: string): PanelFile {
	try {
		return JSON.parse(
			readFileSync(join(agentDir, "panel.json"), "utf8"),
		) as PanelFile;
	} catch {
		// Never launched, or the wiring script failed. An empty panel is a
		// truthful answer; pretending a default model is live is not.
		return { panel: {}, endpoints: [], warnings: ["panel.json not found"] };
	}
}

/**
 * Whether Validate can run a real adversarial panel.
 *
 * This is the single check that decides whether Strike's confidence numbers
 * mean anything, so it is a named predicate rather than a condition buried in
 * the Validate stage.
 */
export function hasIndependentCounterpoint(p: PanelFile): boolean {
	const { auditor, counterpoint } = p.panel;
	return Boolean(auditor && counterpoint && auditor !== counterpoint);
}

/** Distinct models available to vote — the denominator for any agreement stat. */
export function distinctModels(p: PanelFile): string[] {
	return [...new Set(Object.values(p.panel).filter(Boolean) as string[])];
}

export class Panel {
	private constructor(
		readonly file: PanelFile,
		private readonly runtime: ModelRuntime,
	) {}

	static async load(agentDir: string): Promise<Panel> {
		const file = readPanelFile(agentDir);
		const runtime = await ModelRuntime.create({
			modelsPath: join(agentDir, "models.json"),
			authPath: join(agentDir, "auth.json"),
			// Compute nodes have no internet; a catalog refresh here would stall
			// startup for its full timeout and then change nothing.
			allowModelNetwork: false,
		});
		return new Panel(file, runtime);
	}

	/** The resolved model for a role, or undefined when the role is unfilled. */
	model(role: Role): Model<any> | undefined {
		const alias = this.file.panel[role];
		if (!alias) return undefined;
		const ep = this.file.endpoints.find((e) => e.alias === alias);
		const modelId = ep?.served ?? alias;
		return this.runtime.getModel(alias, modelId) as Model<any> | undefined;
	}

	/**
	 * How many passes may run against this role at once.
	 *
	 * The server's own slot count, because concurrency beyond it queues rather
	 * than parallelises. Unknown means 1: guessing high costs real wall-clock on
	 * a busy single-slot server, guessing low costs nothing but time we were
	 * going to spend anyway.
	 */
	slots(role: Role): number {
		const alias = this.file.panel[role];
		if (!alias) return 1;
		const ep = this.file.endpoints.find((e) => e.alias === alias);
		return typeof ep?.slots === "number" && ep.slots > 0 ? ep.slots : 1;
	}

	/** Role → alias, for the board header. */
	get assignments(): Record<string, string> {
		return Object.fromEntries(
			Object.entries(this.file.panel).filter(([, v]) => Boolean(v)),
		) as Record<string, string>;
	}

	get warnings(): string[] {
		const out = [...this.file.warnings];
		for (const role of ROLES) {
			if (!this.file.panel[role]) continue;
			if (!this.model(role)) {
				out.push(
					`role ${role} is assigned ${this.file.panel[role]} but that model ` +
						`could not be resolved from models.json`,
				);
			}
		}
		return out;
	}

	get degraded(): boolean {
		return !hasIndependentCounterpoint(this.file);
	}
}
