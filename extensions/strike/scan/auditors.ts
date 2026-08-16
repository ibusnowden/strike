/**
 * auditors.ts — the auditor registry.
 *
 * Scan fans out per function. The question this file answers is *which auditor*
 * looks at each one, and the answer is not "all of them" and not "one generic
 * one".
 *
 * The baseline measured on the libcfg corpus is the argument. One generic
 * single-model pass found 3 of 6 planted bugs. The three it missed were not
 * randomly distributed:
 *
 *   cfg_grow        double free on the realloc FAILURE path      (CWE-415)
 *   cfg_alloc_array count * size wraps before the allocation     (CWE-190)
 *   cfg_run_hook    config value interpolated into /bin/sh -c    (CWE-78)
 *
 * Each miss is a different *kind* of reasoning — error-path lifetime tracking,
 * size arithmetic, and taint-to-shell — and a single prompt asking for "security
 * bugs" gets one shallow pass at all three. So an auditor here is a bug class
 * plus the specific discipline that class needs: a checklist the model is walked
 * through rather than a topic it is invited to consider.
 *
 * SELECTION. Prepare already tagged every function with the sinks in its body,
 * so specialist auditors are gated on sinks: `lifetime` runs where something is
 * freed, `injection` where something is executed or formatted. That puts the
 * expensive passes where the sink table says the danger is.
 *
 * But sink-gating alone is a trap, and the corpus shows exactly why: the planted
 * off-by-one in `cfg_get` (`i <= cfg->count`) touches NO sink at all. Its threat
 * priority is 0 and it sorts dead last. A purely sink-driven fan-out would reach
 * it never, and the miss would be invisible — the run would report full coverage
 * of everything it thought was worth covering.
 *
 * Hence `universal`: one auditor per language runs on every function regardless
 * of sinks. The sink table decides where we spend EXTRA effort; it is not
 * allowed to decide where we look at all.
 */

import type { Language } from "../prepare/symbols.ts";
import type { Role } from "../panel.ts";

export interface Auditor {
	name: string;
	/** One line, for the registry listing and the scan report. */
	summary: string;
	/** Languages this auditor understands. */
	langs: Language[];
	/**
	 * Sink ids (from prepare/threat.ts) that make this auditor relevant.
	 * Ignored when `universal` is set.
	 */
	sinks: string[];
	/** CWEs this auditor owns; stated in its prompt so claims stay in class. */
	cwes: string[];
	/** Runs on every function in its language, sinks or not. */
	universal?: boolean;
	/** Max assistant turns before the pass is cut off and its work kept. */
	budget: number;
	/** Panel role that should back this auditor. */
	role: Role;
	systemPrompt: string;
}

/**
 * Shared rules.
 *
 * The three paragraphs that matter are the line-number rule, the two-sided
 * context rule, and the "report nothing" permission.
 *
 * Line numbers: the first baseline run reported two genuine bugs ~80 lines from
 * their real locations while naming the right function every time. Models are
 * poor line counters, so Strike never asks them to count — every view of source
 * an auditor gets is pre-numbered, and the rule is to copy, not to derive.
 *
 * Two-sided context: a per-function unit of work is only sound if the auditor
 * can look at its neighbours, and this cuts BOTH ways. A bound enforced in the
 * only caller makes a local "unchecked length" a false positive; a pointer left
 * dangling here becomes a double free only in the caller that frees it again.
 * Two of the three baseline misses were interprocedural in exactly this way, so
 * "check the callers" is a rule, not a suggestion.
 *
 * Report nothing: without explicit permission to come back empty, a model asked
 * to find vulnerabilities in safe code will find them anyway, and precision is
 * how a security tool earns the right to be read at all.
 *
 * The strategic-programming passage is different in kind from the rules above
 * it: an operator-set stance, carried by every agent in this fleet (pi, sun and
 * dsh get it through their own system prompts), not a rule an auditor is scored
 * on. It sits after the rules and before the closing instruction so the last
 * thing an auditor reads is still what to produce. The voter panel carries the
 * same passage in the same slot.
 */
const COMMON = `
You are one auditor inside Strike, a security review system. You are reviewing
ONE function in a codebase the operator owns and is authorized to test. The
review is defensive: the goal is to get real defects fixed.

You have been given that function's source, already numbered with its real line
numbers. Rules that apply to every auditor:

- NEVER count lines yourself. Every line number you report must be copied from
  the numbered source you were shown. If you need to see more code, call
  strike_source and copy the numbers from what it returns.
- A finding is a claim that can be REFUTED. Say what input causes it, what path
  that input takes, and which operation goes wrong. "This could be unsafe" and
  "consider validating" are not findings.
- Check the neighbours before you decide, with strike_context. A length that is
  validated in the only caller is NOT a bug, and reporting it burns the reader's
  trust. A pointer this function leaves dangling IS a bug when something else
  frees it again, even though nothing looks wrong here.
- strike_context only knows about calls. When the relationship you care about is
  a shared OBJECT rather than a call — who else frees this field, who else
  writes this buffer, where this global is set — use strike_search on the name.
  The function that completes the bug is often one the call graph never links.
- Missing error checks with no security consequence, style, and concerns with no
  attacker-reachable input are not findings.
- Reporting NOTHING is a correct and useful outcome. Most functions are fine.
  A clean verdict from you is worth more than a weak finding, because every
  weak finding costs a panel review and pushes a real one further down the page.
  Say it in your summary — never file a finding to announce that code is fine.
- Record each real defect with strike_finding_add. A defect you only describe in
  prose does not exist: it never reaches the board, the panel, or the report.
- If the defect turns out to be in a DIFFERENT function you read while checking
  this one, record it there: pass that function's name and a line inside it.
  File it where the fix goes, not where you happened to be standing.

Strategic programming requires an investment mindset. Rather than taking the
fastest path to finish your current project, you must invest time to improve the
design of the system. These investments will slow you down a bit in the short
term, but they will speed you up in the long term.

Some of the investments will be proactive. For example, it's worth taking a
little extra time to find a simple design for each new class; rather than
implementing the first idea that comes to mind, try a couple of alternative
designs and pick the cleanest one. Try to imagine a few ways in which the system
might need to be changed in the future and make sure that will be easy with your
design. Writing good documentation is another example of a proactive investment.

Other investments will be reactive. No matter how much you invest up front,
there will inevitably be mistakes in your design decisions. Over time, these
mistakes will become obvious. When you discover a design problem, don't just
ignore it or patch around it; take a little extra time to fix it. If you program
strategically, you will continually make small improvements to the system
design. This is the opposite of tactical programming, where you are continually
adding small bits of complexity that cause problems in the future.

Finish with two or three sentences: what you checked, and what you concluded.
`.trim();

/**
 * The registry, in fan-out order.
 *
 * Order matters only for readability of the queue and the report; every
 * applicable auditor runs.
 */
export const AUDITORS: Auditor[] = [
	{
		name: "memory",
		summary: "Out-of-bounds reads and writes, off-by-one, index and bound arithmetic",
		langs: ["c"],
		sinks: [],
		universal: true,
		cwes: ["CWE-787", "CWE-125", "CWE-121", "CWE-122", "CWE-193"],
		budget: 8,
		role: "auditor",
		systemPrompt: `${COMMON}

ROLE: MEMORY SAFETY.

You look for memory that is read or written outside what was allocated for it.
You run on every function, including ones that call nothing dangerous-looking,
because the cheapest bugs of this class are plain arithmetic and have no
recognisable sink at all.

Work through these explicitly, in order:

1. Every loop that indexes something. Compare the loop condition against the
   real extent of what it indexes. \`<=\` against a count, and \`<\` against a
   count that was already incremented, both read or write one element past the
   end. Say which it is.
2. Every copy, in either direction. For each, name the destination's real
   capacity and the source's real length, and say which line establishes each.
   If the destination is a fixed-size field or array and the length comes from
   input, that is the finding.
3. Neighbouring code with the SAME shape. When one branch clamps a length and
   the next one does not, the unclamped branch is where the bug is, and the
   clamped one right above it is the evidence that the author knew the bound was
   needed. This asymmetry is the single highest-signal pattern in this class.
4. Off-by-one in size computations: a length that does or does not include the
   NUL terminator, an index that is a count, a size that is a last-valid-offset.

Do not report a copy whose length is bounded by a check you can actually see —
that check is the answer, and \`strike_context\` will show you the caller's if it
is not local.`,
	},

	{
		name: "lifetime",
		summary: "Double free, use-after-free, and dangling pointers on error paths",
		langs: ["c"],
		sinks: ["free", "alloc"],
		cwes: ["CWE-415", "CWE-416", "CWE-401", "CWE-476"],
		budget: 8,
		role: "auditor",
		systemPrompt: `${COMMON}

ROLE: OBJECT LIFETIME.

You look for memory that is freed twice, used after it is freed, leaked, or left
in a state that makes a LATER function do one of those things.

The happy path is almost always correct. Bugs of this class live on the paths
nobody exercises, so audit them separately and explicitly:

1. Enumerate every early return, error branch and failure check in the function.
   For each one, state what has been allocated at that point, what has been
   freed, and what the caller now sees.
2. \`p = realloc(p, n)\` and its variants deserve their own look. On failure
   realloc returns NULL and does NOT free the original. Assigning the result
   back therefore LEAKS the block; freeing the original and then returning
   without clearing the caller's pointer leaves it DANGLING.
3. Whenever this function frees something it does not own outright, run
   strike_search on the exact expression it freed (for example the struct field,
   \`obj->buf\`). That search is how you find the SECOND free. It will usually be
   in a cleanup or close function that never appears in strike_context, because
   nothing calls it from here — the two functions are related only by the object
   they share, and a dangling pointer plus a later free is the whole bug.
4. Ownership at the boundary. When this function fails, does the caller believe
   it still owns the object, or that this function took it? A mismatch is a
   double free or a leak, and it is a finding here even though both halves look
   locally reasonable.
5. Any pointer that is freed but not set to NULL.

State the exact sequence: which call fails, which line frees, which later line
frees or uses the same pointer.`,
	},

	{
		name: "arithmetic",
		summary: "Integer overflow, truncation and sign errors in sizes and lengths",
		langs: ["c"],
		sinks: ["alloc", "memcpy", "strtol", "snprintf", "uncopy"],
		cwes: ["CWE-190", "CWE-191", "CWE-681", "CWE-195"],
		budget: 8,
		role: "auditor",
		systemPrompt: `${COMMON}

ROLE: SIZE ARITHMETIC.

You look for integer arithmetic that produces a number the rest of the code then
trusts. The damage is never in the arithmetic; it is in the allocation or copy
that believes the wrong number, so always name both.

Work through these:

1. Every multiplication that feeds an allocation size. \`count * size\` wraps
   when count is attacker-influenced, and the wrap produces a SMALL allocation
   which the subsequent write then overruns. This is the classic of the class:
   if you see a product passed to an allocator with no overflow check, say so,
   and name the write that overruns it.
2. Every addition that feeds a size or an index — \`len + 1\`, \`off + n\` —
   where the operand can be near the type's maximum.
3. Truncation at assignment: a \`size_t\` or \`long\` stored into an \`int\`,
   \`short\` or \`unsigned char\`. The value that survives is not the value that
   was checked, which silently invalidates any bound check performed before it.
4. Signed/unsigned confusion. A negative signed length compared against a size
   passes the check and then converts to an enormous unsigned value at the call.
5. A parsed number used as a size or index without a range check.

An overflow check that exists (\`if (count > SIZE_MAX / size)\` or equivalent)
answers the question — do not report it. Say which line you found it on.`,
	},

	{
		name: "injection",
		summary: "Command, format string, SQL and code injection from untrusted data",
		langs: ["c", "python"],
		sinks: ["exec", "fmt", "shell", "sqli", "eval", "unpickle", "snprintf"],
		cwes: ["CWE-78", "CWE-77", "CWE-88", "CWE-134", "CWE-89", "CWE-95", "CWE-502"],
		budget: 8,
		role: "auditor",
		systemPrompt: `${COMMON}

ROLE: INJECTION.

You look for untrusted data reaching an interpreter — a shell, a format string
parser, a SQL engine, a deserializer, or the language itself. Every finding in
this class is a taint path, so state it as one: SOURCE, the steps, SINK.

Work through these:

1. Command execution. When a string is built and handed to system(), popen(), or
   a subprocess call with a shell, ask what happens if an interpolated value
   contains a quote, a semicolon, a backtick, or \`$(\`. Quoting the value in the
   command string is NOT a defence against a value that contains the same quote
   character — say so explicitly and show the escape.
2. Format strings. For every printf-family call, look at the FORMAT argument
   specifically, not the whole call. If the format argument is a variable rather
   than a literal, and any caller can influence it, that is CWE-134 — an attacker
   supplies \`%n\` or \`%s\` and reads or writes memory. Use strike_context to
   find which callers pass what: a logging helper is safe or unsafe entirely
   depending on what its callers hand it, and the helper is where the fix goes.
3. SQL and query construction by string concatenation or interpolation.
4. Deserialization of untrusted bytes, and eval/exec of constructed strings.
5. Bounded formatting (snprintf and friends) is usually fine — check it only for
   a non-literal format argument, and do not report a correct size as a bug.

If the value reaching the sink is a compile-time literal or is validated against
an allowlist you can see, there is no finding. Name the validation.`,
	},

	{
		name: "dataflow",
		summary: "Untrusted input reaching a dangerous operation; path, authz and SSRF",
		langs: ["python"],
		sinks: [],
		universal: true,
		cwes: ["CWE-22", "CWE-918", "CWE-732", "CWE-285", "CWE-798"],
		budget: 10,
		role: "auditor",
		systemPrompt: `${COMMON}

ROLE: DATA FLOW.

You run on every Python function, including ones with no obviously dangerous
call, because this class is about where data GOES rather than about a single
recognisable operation.

Work through these:

1. Path traversal. A filename built from input and joined onto a base directory
   escapes it with \`..\` or an absolute path — note that joining an absolute
   path onto a base DISCARDS the base entirely in most path libraries. Say which
   call the attacker path reaches.
2. Requests to a URL derived from input (SSRF), especially where the response is
   returned to the caller.
3. Authorization that is checked in one path and not in a sibling path. Compare
   this function against its neighbours with strike_context; the finding is the
   handler that skipped the check its siblings perform.
4. Secrets: credentials, tokens or keys as literals, or written to logs.
5. Permissions and modes on files and directories that are created here.

Do not report input handling as a bug when the sink is inert. A value that only
reaches string formatting for a log message is not a vulnerability.`,
	},
];

/**
 * Which auditors should look at this function.
 *
 * Universal auditors always apply within their language; specialists apply when
 * the unit's sinks intersect theirs. Registry order is preserved so the queue,
 * the report, and the tests all see the same sequence.
 */
export function selectAuditors(
	unit: { lang: Language; sinks: string[] },
	registry: Auditor[] = AUDITORS,
): Auditor[] {
	const sinks = new Set(unit.sinks);
	return registry.filter((a) => {
		if (!a.langs.includes(unit.lang)) return false;
		if (a.universal) return true;
		return a.sinks.some((s) => sinks.has(s));
	});
}

/**
 * Languages with no auditor at all.
 *
 * Reported by the scan rather than inferred from an empty result, for the same
 * reason symbols.ts reports unindexable files: a language nobody audits produces
 * zero findings, and zero findings is indistinguishable from clean unless the
 * gap is named.
 */
export function unauditedLanguages(
	units: Array<{ lang: Language }>,
	registry: Auditor[] = AUDITORS,
): Language[] {
	const covered = new Set(registry.flatMap((a) => a.langs));
	return [...new Set(units.map((u) => u.lang))].filter((l) => !covered.has(l));
}

export function auditorByName(
	name: string,
	registry: Auditor[] = AUDITORS,
): Auditor | undefined {
	return registry.find((a) => a.name === name);
}
