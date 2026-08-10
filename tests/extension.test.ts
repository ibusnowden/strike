/**
 * Tests that the extension registers the surface pi expects.
 *
 * Run with: /home/inniang/.bun/bin/bun test
 *
 * This is cheap insurance against the failure mode that costs the most time: an
 * import error or a renamed export makes the extension fail to load, pi starts
 * anyway with the tools simply absent, and the model then improvises with bash
 * instead of saying anything is wrong. Registration is checked here so that
 * never has to be discovered from a confusing transcript.
 *
 * The factory only registers; nothing touches the filesystem, the panel, or a
 * model until an event fires, so a mock API is enough.
 */

import { describe, expect, test } from "bun:test";

import strikeExtension from "../extensions/strike/index.ts";

interface Recorded {
	tools: string[];
	commands: string[];
	events: string[];
}

function loadWithMock(): Recorded {
	const rec: Recorded = { tools: [], commands: [], events: [] };
	const api = {
		registerTool: (t: { name: string }) => rec.tools.push(t.name),
		registerCommand: (name: string) => rec.commands.push(name),
		on: (event: string) => rec.events.push(event),
		appendEntry: () => {},
		registerShortcut: () => {},
		registerFlag: () => {},
	};
	// The mock intentionally implements only what the factory uses; anything
	// else it starts reaching for should fail loudly here rather than at launch.
	strikeExtension(api as never);
	return rec;
}

describe("extension registration", () => {
	test("the module imports and the factory runs", () => {
		expect(() => loadWithMock()).not.toThrow();
	});

	test("registers the slice-0 tools", () => {
		const { tools } = loadWithMock();
		expect(tools).toContain("strike_finding_add");
		expect(tools).toContain("strike_finding_list");
		expect(tools).toContain("strike_finding_vote");
	});

	test("registers the /strike command", () => {
		expect(loadWithMock().commands).toContain("strike");
	});

	test("subscribes to session lifecycle", () => {
		const { events } = loadWithMock();
		expect(events).toContain("session_start");
		expect(events).toContain("session_shutdown");
	});

	test("every registered tool name is namespaced", () => {
		// Strike's tools share a registry with pi's built-ins; an unprefixed name
		// could shadow one of them.
		for (const name of loadWithMock().tools) {
			expect(name.startsWith("strike_")).toBe(true);
		}
	});
});
