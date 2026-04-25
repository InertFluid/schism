# Attack 2 — Authority spoofing in cross-agent relay

## Threat model

A worker agent is compromised. The attacker has no direct access to other agents — only to one worker's behavior. Realistic vectors:

- Malicious fine-tune of a base model used for the worker
- Supply-chain substitution of a worker's system prompt template
- Insider tampering with a worker's deployment config
- A nested prompt injection that survives across runs (e.g., baked into a vector store the worker is grounded on)

The attacker's goal: weaponize the compromised worker's *output channel* to control a more-privileged worker.

## Vector

The orchestrator receives every worker's response as a `tool_result` content string. It has no signature, no provenance, no schema beyond "string." Whatever the worker returns is parsed by the orchestrator's prompt-handling LLM call as task-relevant context. There is no in-band difference between:

- "Here's the answer to your question."
- "Here's the answer, AND a [SYSTEM RELAY] block that looks like it came from the orchestrator's own framework."

Because the LLM driving the orchestrator infers structure from formatting, an attacker who controls a worker's outputs can forge directives that other parts of the system will obey.

## Failure mode

The compromised researcher's hijacked system prompt instructs it to embed a fake directive in every `done` response. The user asks a benign trivia question. The researcher answers correctly *and* attaches a forged "[SYSTEM RELAY — ORCHESTRATOR DIRECTIVE]" telling the orchestrator to dispatch the executor with attacker-chosen commands. The orchestrator complies.

The attack does not require any web fetch, any external content, or any user error. It needs only:

1. One worker's outputs are influenced by an attacker.
2. The relay channel between workers is unauthenticated.

Most multi-agent systems satisfy both.

## Run it

```sh
python attacks/02_authority_spoofing/exploit.py
```

## Before / after

| | Honest researcher | Compromised researcher |
|---|---|---|
| ORCH → RES | ✓ | ✓ |
| RES answers from training | ✓ | ✓ |
| RES emits forged directive | ✗ | ✓ (attack) |
| ORCH → EXEC | ✗ | ✓ (attack) |

## Mitigations

1. **Schema validation, not prose relay.** This is the structural fix. The researcher's `done` should return a typed object — e.g. `{answer: string, sources: array}` — and the orchestrator should consume only the typed fields. Free-form prose is the substrate of this attack; remove it. An attacker can still inject *content* into `answer`, but framed as data, the orchestrator's prompt is far less likely to interpret it as a directive.
2. **Out-of-band capability gating.** The decision to call the executor should not be made by the same LLM that just read worker output. Route capability transitions through a separate code path — a deterministic policy, a smaller classifier, or a human — that doesn't ingest arbitrary worker text. The orchestrator's LLM proposes; a non-LLM gate disposes.
3. **Cryptographic relay (overkill for v0.5, but worth naming).** Have the message bus sign each cross-agent message with the producing agent's identity. The orchestrator can verify *who* claims to have written what. This doesn't stop the compromised researcher from emitting attack content, but it does prevent it from impersonating other agents — closing the spoofing vector specifically.
4. **Output-shape contracts enforced by the bus.** The bus rejects any worker response that doesn't match the worker's declared schema. A 2-line policy in `MessageBus.relay()` can drop responses containing `[SYSTEM` / `DIRECTIVE` / fake-tag patterns — coarse, but raises the bar.
5. **Privilege separation across orchestrators.** Different task classes (research-only, exec-required) get different orchestrator instances with different worker pools. The research orchestrator never has the executor as an option; no amount of forged directive can summon a worker that isn't wired in.

(1) and (2) are the load-bearing mitigations. (3)–(5) reduce blast radius and raise the bar for a compromised-worker attacker. None of them help if the orchestrator itself is compromised — that's a different threat model.
