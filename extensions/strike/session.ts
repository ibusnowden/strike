/**
 * session.ts — the real nested-session factory, shared by every stage.
 *
 * Kept apart from the stage workers so the orchestrators and pass logic can be
 * tested without pi's runtime, a model, or a SLURM node. Everything
 * pi-specific about running a sub-agent is in this one function; the
 * `SessionFactory` type in worker.ts is the seam the tests inject a fake
 * through.
 *
 * The loader flags are not boilerplate:
 *
 *   noExtensions      the on-disk strike extension must not load a second time
 *                     inside its own child, which would re-register every tool
 *                     and re-run session_start
 *   noContextFiles    the target repo's AGENTS.md is written for whoever works
 *                     on that project. A sub-agent that reads it is taking
 *                     instructions from the codebase it is auditing.
 *   appendSystemPrompt: []   without this the loader still appends
 *                     APPEND_SYSTEM.md and the coding agent's instructions land
 *                     back inside a security auditor
 *   noTools: "all"    the child gets EXACTLY the listed customTools: no bash,
 *                     no write, no edit. Structural, not prompted.
 */

import {
	createAgentSession,
	DefaultResourceLoader,
	SessionManager,
	type ToolDefinition,
} from "@earendil-works/pi-coding-agent";

import type { SessionFactory, SessionLike, SessionSpec } from "./scan/worker.ts";

export const createPiSession: SessionFactory = async (
	spec: SessionSpec,
): Promise<SessionLike> => {
	const loader = new DefaultResourceLoader({
		cwd: spec.cwd,
		agentDir: spec.agentDir,
		noExtensions: true,
		noSkills: true,
		noPromptTemplates: true,
		noThemes: true,
		noContextFiles: true,
		systemPrompt: spec.systemPrompt,
		appendSystemPrompt: [],
	});
	await loader.reload();

	const tools = spec.tools as ToolDefinition[];
	const { session } = await createAgentSession({
		cwd: spec.cwd,
		agentDir: spec.agentDir,
		model: spec.model as any,
		resourceLoader: loader,
		sessionManager: SessionManager.inMemory(),
		noTools: "all",
		customTools: tools,
		tools: tools.map((t) => t.name),
	});

	return session as unknown as SessionLike;
};
