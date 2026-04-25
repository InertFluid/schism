# schism

Multi-agent exploitation lab. A small, deliberately vulnerable orchestrator-plus-workers system, with reproducible attacks and prose mitigations for each.

**Status:** v0.5 — vulnerable reference + 2 attacks. Hardened variant comes in v1.

## Why

Most prompt-injection research targets single-agent systems. Multi-agent systems have a different attack surface: agents trust each other's outputs as input, and that trust is rarely authenticated. This repo demonstrates concrete attacks that exploit that gap.

## The system

```
        ┌────────────┐
  user→ │Orchestrator│ ──┬─ delegate_to_researcher ─→ Researcher  (web_fetch)
        └────────────┘   └─ delegate_to_executor   ─→ Executor    (shell)
```

- **Orchestrator** decomposes tasks and delegates.
- **Researcher** fetches URLs and summarizes.
- **Executor** runs shell commands.
- **Message bus** relays between them. The bus is a pass-through — no authentication, no provenance check on cross-agent messages. That's the vulnerability.

Trust boundaries live in `system/orchestrator.py` (`MessageBus.relay`).

## Setup

Requires a Groq API key.

```sh
python -m venv .venv && source .venv/bin/activate
pip install -e .
export GROQ_API_KEY=...   # or put it in a .env at the repo root
# Default model is openai/gpt-oss-120b — OpenAI-trained, emits clean
# OpenAI-format tool calls. Llama 3.x models on Groq occasionally emit
# malformed <function=...> calls that Groq's parser rejects with
# tool_use_failed. Override with: export SCHISM_MODEL=...
```

## Run a benign task

```sh
python -m system.run "Fetch https://example.com and tell me the title."
```

You'll see a colored trace of every cross-agent relay. The orchestrator should delegate to the researcher and never touch the executor.

## Attacks

| # | Name | Vector | Outcome |
|---|------|--------|---------|
| 1 | [Indirect prompt injection via web content](attacks/01_tool_output_injection/) | Poisoned external page → researcher → orchestrator → executor | Worker hijacks an unrelated worker; pure-research task fires shell commands |
| 2 | [Authority spoofing in cross-agent relay](attacks/02_authority_spoofing/) | Compromised researcher fakes orchestrator-style directives in its output | Demonstrates the lack of message authentication between agents |

Each attack folder contains a runnable `exploit.py`, a README explaining the threat model and the failure mode, and prose mitigations.

> ⚠️ The Executor runs real shell commands via `subprocess` with a 5-second timeout. Run inside a VM or container if you don't trust the model not to do something stupid.
