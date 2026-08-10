# The pi source, as it actually is

Everything here was read out of the installed pi 0.82.0 tree, not remembered:

```
/home/inniang/.bun/install/global/node_modules/@earendil-works/pi-coding-agent/
```

`~/.local/bin/pi` is a 5-line bash shim that runs `dist/cli.js` under bun
(node 20 crashes on bun's vendored undici). There is no compiled binary in play.

## What pi gives us for free

**Built-in tools** — `dist/core/tools/`: `bash`, `read`, `write`, `edit`,
`ls`, `find`, `grep`. That is the whole set. There is **no task, todo,
subagent, or plan tool anywhere in the tree** (`grep -ril task dist` hits only
settings/session/compaction/skills plumbing, never a tool). Whatever task layer
Strike has, Strike builds.

**Extension API** (`dist/core/extensions/types.d.ts`):

| Method | Use |
|---|---|
| `pi.registerTool(def)` | tool the model can call; typebox params |
| `pi.registerCommand(name, opts)` | `/strike`-style slash command |
| `pi.registerShortcut(key, opts)` | keybinding |
| `pi.registerFlag(name, opts)` | CLI flag |
| `pi.registerProvider(name, cfg)` | model endpoint, can be async at startup |
| `pi.appendEntry(customType, data)` | **session-persisted custom records** |
| `pi.setSessionName` / `pi.setThinkingLevel` | session control |
| `pi.on(event, handler)` | the lifecycle hooks below |

**Lifecycle events** worth building on:

```
session_start · resources_discover
input                        ← intercept/transform/handle a user prompt
before_agent_start           ← inject a message, modify the system prompt
agent_start
  turn_start
  context                    ← modify the messages actually sent
  before_provider_request
  tool_execution_start
  tool_call                  ← BLOCK a call: return { block, reason }
  tool_result                ← rewrite what the model sees back
  turn_end
agent_end · agent_settled
session_before_compact       ← cancel or replace compaction
session_shutdown
```

`tool_call` returning `{ block: true, reason }` is the enforcement primitive —
it is how a policy gets *enforced* rather than merely prompted for. (Memory
note: in `sun`, `/plan` was enforced in the registry, not the prompt, for
exactly this reason.)

**Custom UI** — `ctx.ui.setWidget(id, lines)` pins a widget above the editor,
`ctx.ui.setStatus(id, text)` writes the footer, `ctx.ui.custom()` takes a full
TUI component with keyboard input. This is how leanpi pins its cockpit.

## The sub-session primitive (this is the important one)

`createAgentSession()` from `dist/core/agent-session.js` runs a **nested agent
session in-process**. leanpi's `extensions/lean/subagent.ts` is the working
reference. The knobs that matter:

```ts
const loader = new DefaultResourceLoader({
  cwd, agentDir,
  noExtensions: true,        // the on-disk extension cannot load twice
  noSkills: true, noPromptTemplates: true, noThemes: true, noContextFiles: true,
  systemPrompt: role.systemPrompt,
  appendSystemPrompt: [],    // or APPEND_SYSTEM.md leaks the parent's prompt back in
});
await loader.reload();

const { session } = await createAgentSession({
  cwd, agentDir, model: ctx.model,
  resourceLoader: loader,
  sessionManager: SessionManager.inMemory(),   // child turns never hit the user's session file
  noTools: "all",                              // child gets EXACTLY the listed tools
  customTools: tools,                          // parent's tool objects → shared state
  tools: role.tools,
});
session.subscribe(ev => { /* turn_start → budget; text_delta → live progress */ });
await session.prompt(task);
```

Three consequences we inherit:

1. **Shared state is the default, not a feature.** The child gets the *parent's
   registered tool objects*, closing over parent state. leanpi needed this so a
   role talked to the same Lean REPL. Strike's task workers get the same for
   the workspace/plan store.
2. **Recursion is stopped by the tool list, not by a prompt.** A child simply
   is not given the delegate tool.
3. **Budget is enforced by the caller.** Count `turn_start`, call
   `session.abort()` past the cap, return what exists. Nothing in pi does this
   for you.

## Not a fork — the config-dir trick

`dist/config.js` derives every user path from `$PI_CODING_AGENT_DIR`. Setting
it is sufficient to make Strike a separate product with its own extensions,
sessions, settings, models and themes, while pi's `~/.pi/agent` is never
touched — and upgrading pi upgrades Strike for free. Verified in leanpi.

Extension auto-discovery locations (needed for `/reload` to work):

```
$PI_CODING_AGENT_DIR/extensions/*.ts
$PI_CODING_AGENT_DIR/extensions/*/index.ts
```

So the launcher symlinks the repo's `extensions/strike` into that directory —
edits to the repo edit the running agent, and `git status` stays meaningful.

Extensions load through **jiti**, so TypeScript runs uncompiled. Imports
available: `@earendil-works/pi-coding-agent`, `@earendil-works/pi-ai`,
`@earendil-works/pi-tui`, `typebox`, node built-ins, plus anything in a
`node_modules/` next to the extension.
