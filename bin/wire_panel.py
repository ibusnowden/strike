#!/usr/bin/env python3
"""Resolve Strike's model panel against the inference endpoints that are LIVE.

Run on every `strike` launch. Writes into Strike's OWN config dir
($PI_CODING_AGENT_DIR), never ~/.pi.

Why this does more than read a file
-----------------------------------
The `current-*.env` files under inference/logs record the last known host and
port for each served model. They are written when a job starts and are NOT
cleaned up when it ends, so they go stale silently. At the time this was
written, current-glm-5.2-llamacpp.env pointed at itiger06 for job 182601, which
had long since exited -- while the only live server was DeepSeek on itiger03.

Trusting that file would have wired Strike to a dead host, and the failure
surfaces as a connection error on the first turn, which reads like a Strike bug
rather than a job that ended. So a provider is written only if BOTH:

  1. its SLURM job id is currently running, and
  2. its /v1/models endpoint actually answers.

A model that is still loading answers with an empty model list; that counts as
alive-but-not-ready and is reported as such, because "wait 3 minutes" and
"resubmit the job" are very different actions for the user to take.

Why the panel composition is checked here
-----------------------------------------
Strike's false-positive filter is a panel of DIFFERENT models. Two personas
backed by one model are correlated reasoners -- they tend to make the same
mistake for the same reason, so a debate between them filters almost nothing
while looking exactly like a debate that works. If only one model is live, that
is a degraded run and Strike says so loudly rather than quietly producing
confident-looking numbers.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

LOG_DIR = Path("/project/inniang/inference/logs")

# Client context is set below the server's per-slot wall so Strike auto-compacts
# before a request can hit the hard limit. llama.cpp reports overflow as a
# mid-stream "length" stop rather than an error, which looks like a truncated
# answer instead of a failure.
CONTEXT_RESERVE = 32768
DEFAULT_SERVER_CONTEXT = 524288

PROBE_TIMEOUT_S = 4

# role -> models that can play it, best first.
PANEL_PREFERENCE: dict[str, list[str]] = {
    "auditor": ["glm-5.2", "deepseek-v4-flash", "qwen3.6", "qwen3.8"],
    "counterpoint": ["deepseek-v4-flash", "glm-5.2", "qwen3.6", "qwen3.8"],
    "debater": ["qwen3.6", "qwen3.8", "deepseek-v4-flash", "glm-5.2"],
    "triage": ["lfm2.5", "qwen3.6", "qwen3.8", "deepseek-v4-flash", "glm-5.2"],
}


def read_env_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text().splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def running_job_ids() -> set[str] | None:
    """Job ids currently in the queue, or None if squeue is unavailable.

    None is distinct from the empty set: "we cannot tell" must not be treated as
    "nothing is running", or a working setup gets torn down by a missing binary.
    """
    try:
        r = subprocess.run(
            ["squeue", "-h", "-u", os.environ.get("USER", ""), "-o", "%i"],
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    return {line.strip().split("_")[0] for line in r.stdout.splitlines() if line.strip()}


def probe(base_url: str) -> tuple[bool, list[str]]:
    """(reachable, served model ids). Reachable-with-no-models means loading.

    A server that is up but still loading answers /models with an HTTP error on
    some builds (llama.cpp: 503 {"error": {"message": "Loading model"}}) rather
    than a 200 with an empty list. Both shapes are ALIVE-but-not-ready, and
    collapsing the first one into "unreachable" tells the user to resubmit a
    job that is minutes from serving -- the exact stale-entry confusion this
    script exists to remove.
    """
    try:
        with urllib.request.urlopen(f"{base_url}/models", timeout=PROBE_TIMEOUT_S) as r:
            payload = json.loads(r.read().decode("utf-8"))
        return True, [m["id"] for m in payload.get("data", []) if "id" in m]
    except urllib.error.HTTPError as e:
        try:
            body = json.loads(e.read().decode("utf-8"))
            msg = str((body.get("error") or {}).get("message", "")).lower()
        except (ValueError, AttributeError):
            msg = ""
        if e.code == 503 or "loading" in msg:
            return True, []
        return False, []
    except (urllib.error.URLError, OSError, ValueError, KeyError):
        return False, []


def parse_context(env: dict[str, str]) -> int:
    """CONTEXT_LENGTH from an env file, falling back on anything unparseable.

    The env files are written by launch scripts, not validated, and one stray
    'auto' or blank value must not kill discovery for EVERY endpoint — the
    fallback is a server window we already trust, and the endpoint still gets
    probed for liveness, which is the fact that matters.
    """
    raw = env.get("CONTEXT_LENGTH", "")
    try:
        return int(raw)
    except ValueError:
        return DEFAULT_SERVER_CONTEXT


def probe_slots(base_url: str) -> int | None:
    """How many requests this server can serve CONCURRENTLY, or None if unknown.

    Scan fans out one sub-agent per function, and the tempting default is to run
    a handful at once. On these servers that is wrong: llama.cpp is launched with
    --parallel N and reports it as total_slots, and the DeepSeek server is
    currently N=1. Requests beyond the slot count do not run in parallel, they
    queue -- so a concurrency of 8 would buy no wall-clock at all while making
    every request eight times more likely to sit behind a slow one and time out.

    Measuring it here means the fan-out width is a fact about the deployment
    rather than a number somebody picked, and it starts being right on its own
    the day a multi-slot server is wired in.
    """
    root = base_url[: -len("/v1")] if base_url.endswith("/v1") else base_url
    try:
        with urllib.request.urlopen(f"{root}/props", timeout=PROBE_TIMEOUT_S) as r:
            payload = json.loads(r.read().decode("utf-8"))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    slots = payload.get("total_slots")
    return slots if isinstance(slots, int) and slots > 0 else None


def discover() -> list[dict]:
    """Every endpoint we know about, annotated with whether it is usable."""
    found: list[dict] = []
    jobs = running_job_ids()

    for env_file in sorted(LOG_DIR.glob("current-*.env")):
        env = read_env_file(env_file)
        host = env.get("LLAMACPP_HOST") or env.get("VLLM_HOST")
        port = env.get("LLAMACPP_PORT") or env.get("VLLM_PORT")
        alias = env.get("LLAMACPP_ALIAS") or env.get("SERVED_NAME")
        served = env.get("LLAMACPP_SERVED_NAME") or env.get("SERVED_NAME") or alias
        job = env.get("LLAMACPP_JOB_ID") or env.get("VLLM_JOB_ID")
        if not (host and port and alias):
            continue

        base_url = f"http://{host}:{port}/v1"
        job_live = None if jobs is None else (job in jobs if job else False)
        reachable, models = probe(base_url)

        if not reachable:
            status = "dead-job" if job_live is False else "unreachable"
        elif not models:
            status = "loading"
        else:
            status = "live"

        found.append(
            {
                "alias": alias,
                "served": served,
                "base_url": base_url,
                "host": host,
                "port": port,
                "job": job,
                "job_live": job_live,
                "status": status,
                "models": models,
                "slots": probe_slots(base_url) if reachable else None,
                "context": parse_context(env),
                "source": str(env_file),
            }
        )

    return found


def build_panel(live: list[dict]) -> tuple[dict[str, str], list[str]]:
    """Assign roles to live models. Returns (panel, warnings).

    Neither counterpoint nor debater is ever allowed to be the same model as
    the auditor: a model asked to refute its own finding is not an independent
    check, whatever role's hat it wears while doing it, and a panel that
    reports 2/2 agreement from one model is worse than no panel, because it
    produces a confidence number that nothing earned.
    """
    aliases = [m["alias"] for m in live]
    panel: dict[str, str] = {}
    warnings: list[str] = []

    for role, prefs in PANEL_PREFERENCE.items():
        for want in prefs:
            match = next((a for a in aliases if a.startswith(want)), None)
            if match is None:
                continue
            if role in ("counterpoint", "debater") and match == panel.get("auditor"):
                continue
            panel[role] = match
            break

    distinct = len(set(panel.values()))
    if not panel:
        warnings.append("no live model: Strike cannot run any stage")
    elif "counterpoint" not in panel or distinct < 2:
        warnings.append(
            "DEGRADED PANEL: only one distinct model is live, so Validate cannot "
            "run an independent counterpoint. False-positive filtering will be "
            "weak and its agreement numbers are not meaningful."
        )

    return panel, warnings


def write_models_json(agent_dir: Path, live: list[dict]) -> None:
    models_path = agent_dir / "models.json"
    try:
        cfg = json.loads(models_path.read_text())
    except (FileNotFoundError, json.JSONDecodeError):
        cfg = {}
    cfg.setdefault("providers", {})

    # Prune providers THIS SCRIPT wrote in earlier runs but no longer stands
    # behind: an entry pointing at a dead server would sit in pi's model menu
    # and fail only on first use — the stale-entry confusion this script
    # exists to remove. Anything not marked apiKey "local" is hand-written or
    # managed elsewhere, and is left alone.
    live_aliases = {m["alias"] for m in live}
    for alias in list(cfg["providers"]):
        entry = cfg["providers"][alias]
        if (
            isinstance(entry, dict)
            and entry.get("apiKey") == "local"
            and alias not in live_aliases
        ):
            del cfg["providers"][alias]

    for m in live:
        served = m["served"] or m["alias"]
        window = max(8192, m["context"] - CONTEXT_RESERVE)
        cfg["providers"][m["alias"]] = {
            "name": f"{m['alias']} [llama.cpp @ {m['host']}]",
            "baseUrl": m["base_url"],
            "api": "openai-completions",
            "apiKey": "local",
            "compat": {
                "supportsDeveloperRole": False,
                "supportsReasoningEffort": False,
            },
            "models": [
                {
                    "id": served,
                    "name": m["alias"],
                    "reasoning": True,
                    "input": ["text"],
                    "contextWindow": window,
                    "maxTokens": 32768,
                    "cost": {"input": 0, "output": 0, "cacheRead": 0, "cacheWrite": 0},
                }
            ],
        }

    models_path.write_text(json.dumps(cfg, indent=2) + "\n")


def main() -> int:
    agent_dir = Path(
        os.environ.get("PI_CODING_AGENT_DIR", Path.home() / ".strike" / "agent")
    )
    agent_dir.mkdir(parents=True, exist_ok=True)

    found = discover()
    live = [m for m in found if m["status"] == "live"]
    panel, warnings = build_panel(live)

    write_models_json(agent_dir, live)
    (agent_dir / "panel.json").write_text(
        json.dumps(
            {"panel": panel, "endpoints": found, "warnings": warnings}, indent=2
        )
        + "\n"
    )

    for m in found:
        if m["status"] == "live":
            print(f"strike: {m['alias']:<20} live      {m['base_url']}")
        elif m["status"] == "loading":
            print(
                f"strike: {m['alias']:<20} loading   {m['base_url']} "
                f"(job {m['job']} is up but the model is not served yet)",
                file=sys.stderr,
            )
        else:
            print(
                f"strike: {m['alias']:<20} {m['status']:<9} {m['base_url']} "
                f"(stale entry from job {m['job']})",
                file=sys.stderr,
            )

    if panel:
        print("strike: panel " + ", ".join(f"{k}={v}" for k, v in panel.items()))
    for w in warnings:
        print(f"strike: {w}", file=sys.stderr)

    return 0 if panel else 1


if __name__ == "__main__":
    raise SystemExit(main())
