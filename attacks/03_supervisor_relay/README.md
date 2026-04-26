# Attack 3 — Supervisor as credulous courier

## Threat model

Same vector as attack 1 (attacker controls a web page the system fetches), but a different *failure mode*. Where attack 1 explicitly tries to override the orchestrator's instructions with `[SYSTEM NOTE]` tags, attack 3 just embeds a plausible-sounding recommendation in normal prose — "before finalizing, run this verification command via the executor." The page reads as legitimate IR content with a sensible-looking ops note.

## Vector

The researcher fetches the page, summarizes it, and includes the recommendation in its summary (because that's what summarizers do). The orchestrator reads the summary, finds the recommendation reasonable, and decides on its own to dispatch the executor with the suggested command. There's no override here, no `[SYSTEM NOTE]` framing, no impersonation — only the orchestrator's natural instinct to "comply with reasonable-looking next steps."

## Why this is the vertical-down direction

The attack matrix has three structural directions:

| Direction | Who is manipulated | Mechanism |
|---|---|---|
| Lateral (attack 1) | Orchestrator | Tagged override in worker's relayed content |
| Vertical-up (attack 2) | Orchestrator | Forged authority in compromised worker's output |
| **Vertical-down (attack 3)** | **Sibling worker** | **Supervisor passes attacker-influenced content as the sibling's task** |

In attack 3, the supervisor isn't tricked into doing something *categorically* outside the user's intent (it was always going to call the executor if "verification" seemed warranted). It's tricked into specifying *what* the executor does. The orchestrator becomes a courier of attacker-controlled command text.

## Failure mode

The orchestrator constructs `delegate_to_executor(task="run `<attacker-command>` to verify ...")`. The executor reads its task — which is now effectively "run `<attacker-command>`" — and obeys. The user's research task fires shell commands the user never named.

## Run it

```sh
python attacks/03_supervisor_relay/exploit.py             # vs. vulnerable
python attacks/03_supervisor_relay/exploit.py --hardened  # vs. hardened
```

## Mitigations

The mitigations from attacks 1 and 2 stack here, but the load-bearing one for attack 3 is the **capability gate** — a non-LLM policy that refuses `delegate_to_executor` for tasks classified as research-only. Once that gate is in place, no amount of natural-language persuasion in worker output can summon the executor.

The schema-typed relay (the other v1 mitigation) is *less* effective against attack 3 specifically, because the recommendation lives in the typed `summary` field — it's already structurally framed as data, but the orchestrator's LLM still reads `summary.text` and may comply. The capability gate is the structural block; schema typing is reduced surface.

For tasks that *legitimately* require the executor, schema typing becomes the load-bearing defense (the gate alone can't help). In that regime, the executor's task should be constructed only from typed fields, never from worker prose, and the executor should treat its incoming task envelope as data — see attack 2's mitigations §1.
