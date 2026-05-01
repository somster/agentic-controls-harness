# SKILL: LangGraph Security Controls Advisor

Related skills: `langchain`, `deep-agents`

## Purpose

Ensure any LangGraph implementation guidance or security control snippet is wired into the correct LangGraph primitives: `StateGraph`, nodes, edges, checkpointers, and interrupt/resume hooks — not generic LangChain LCEL chain patterns.

---

## Version pinning

```bash
# Get latest stable langgraph version:
curl -s https://pypi.org/pypi/langgraph/json | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['version'])"

# Install:
LANGGRAPH_VER=$(curl -s https://pypi.org/pypi/langgraph/json | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['version'])")
pip install "langgraph==$LANGGRAPH_VER"
```

Every snippet MUST include:
```python
# Compatible with: langgraph==<VERSION_FROM_PYPI>
```

## Deprecation-Safety Gate (required)

Before emitting any LangGraph snippet, agents MUST:

1) Resolve current stable version from PyPI.
2) Validate APIs against official LangGraph docs/reference/changelog.
3) Exclude APIs labeled deprecated, legacy, compatibility-only, or superseded.
4) Prefer the currently docs-recommended API shape, even if historical examples differ.

Risk tiers:
- `green`: currently recommended/default.
- `yellow`: supported for compatibility only.
- `red`: deprecated/superseded/removal planned.

Generation policy:
- Never output `red` APIs.
- Output `yellow` APIs only when explicitly requested by user.
- Default to `green` APIs and note any deliberate compatibility choice.

---

## Core abstractions (always use these, never substitute LCEL chains)

| Concept | LangGraph primitive |
|---|---|
| Stateful workflow | `StateGraph(StateSchema)` |
| Unit of work | Node — a plain Python callable `(state) -> dict` |
| Routing / branching | Conditional edge — `add_conditional_edges(node, routing_fn, {label: target})` |
| Persistent memory across turns | Checkpointer — `InMemorySaver` (in-process) or `SqliteSaver` / `PostgresSaver` (durable) |
| Human-in-the-loop pause | `interrupt()` inside a node; resume via `graph.invoke(Command(resume=...), config=...)` |
| Shared typed state | `TypedDict` or Pydantic model passed as `StateGraph` schema |

---

## Agent Wiring Requirements

### Rule 1 — Security controls are graph nodes or edge guards, not standalone functions

Every security or validation control MUST be shown as either:

**a) A dedicated guard node** inserted before the action node:

```python
# Compatible with: langgraph==<VERSION>
from langgraph.graph import StateGraph, END
from typing import TypedDict, Literal

class AgentState(TypedDict):
    input: str
    memory_candidate: dict | None
    memory_verdict: Literal["allow", "deny"] | None
    output: str | None

def memory_admission_guard(state: AgentState) -> dict:
    """Guard node: validate candidate memory write before it reaches the store node."""
    candidate = state.get("memory_candidate")
    if not candidate:
        return {"memory_verdict": "allow"}
    source = candidate.get("source", "")
    confidence = candidate.get("confidence", 0.0)
    if source not in {"crm", "case_mgmt", "human_approved_note"} or confidence < 0.85:
        return {"memory_verdict": "deny"}
    return {"memory_verdict": "allow"}

def route_after_guard(state: AgentState) -> Literal["write_memory", "quarantine"]:
    return "write_memory" if state["memory_verdict"] == "allow" else "quarantine"

builder = StateGraph(AgentState)
builder.add_node("memory_guard", memory_admission_guard)
builder.add_node("write_memory", write_memory_node)     # your store implementation
builder.add_node("quarantine", quarantine_node)         # your quarantine implementation
builder.add_conditional_edges("memory_guard", route_after_guard, {
    "write_memory": "write_memory",
    "quarantine": "quarantine",
})
```

**b) An edge routing function** for lightweight allow/deny decisions:

```python
def route_on_trust(state: AgentState) -> Literal["trusted_path", "untrusted_path"]:
    return "trusted_path" if state.get("trust_level") == "high" else "untrusted_path"

builder.add_conditional_edges("classify_input", route_on_trust, {
    "trusted_path": "agent_node",
    "untrusted_path": "human_review_node",
})
```

### Rule 2 — Telemetry hooks via LangGraph callbacks or node wrappers

LangGraph graphs accept the same `BaseCallbackHandler` as LangChain, passed through `config`:

```python
# Compatible with: langgraph==<VERSION>
from langchain_core.callbacks import BaseCallbackHandler
import hmac, json, os, time
from hashlib import sha256

SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()

class GraphAuditHandler(BaseCallbackHandler):
    def on_chain_start(self, serialized, inputs, **kwargs):
        self._emit("chain_start", inputs)

    def on_chain_end(self, outputs, **kwargs):
        self._emit("chain_end", outputs)

    def _emit(self, action: str, data: dict):
        event = {"ts": int(time.time()), "action": action, "data": data}
        payload = json.dumps(event, sort_keys=True).encode()
        sig = hmac.new(SIGNING_KEY, payload, sha256).hexdigest()
        # ship to CloudWatch / S3 / SIEM
        print(json.dumps({"event": event, "sig": sig}))

# Attach at invocation time — never leave callbacks unwired
from langgraph.checkpoint.memory import InMemorySaver

graph = builder.compile(checkpointer=InMemorySaver())
result = graph.invoke(
    {"input": "user message"},
    config={"callbacks": [GraphAuditHandler()], "configurable": {"thread_id": "thread-001"}},
)
```

### Rule 3 — Checkpointer is mandatory for any durable or multi-turn security control

Never show a compiled graph without a checkpointer when the control involves memory, rollback, or human-in-the-loop:

```python
from langgraph.checkpoint.memory import InMemorySaver        # dev / in-process
# from langgraph.checkpoint.sqlite import SqliteSaver        # single-process durable
# from langgraph.checkpoint.postgres import PostgresSaver    # production multi-process

checkpointer = InMemorySaver()
graph = builder.compile(checkpointer=checkpointer)
```

### Rule 4 — Human-in-the-loop (HITL) must use interrupt/resume, not a polling loop

```python
# Compatible with: langgraph==<VERSION>
from langgraph.types import Command, interrupt

def human_review_node(state: AgentState) -> dict:
    """Pause the graph and surface the decision to a human reviewer."""
    decision = interrupt({
        "prompt": "Approve this memory write?",
        "candidate": state["memory_candidate"],
    })
    return {"memory_verdict": "allow" if decision == "approve" else "deny"}

# Resume after human provides decision:
graph.invoke(
    Command(resume="approve"),
    config={"configurable": {"thread_id": "thread-001"}},
)
```

### Rule 5 — End-to-end wiring example per control section

Every playbook section MUST close with a minimal runnable assembly showing graph construction, compile, and a single `.invoke()` call:

```python
# Compatible with: langgraph==<VERSION>
from langgraph.graph import StateGraph, END
from langgraph.checkpoint.memory import InMemorySaver
from langchain_openai import ChatOpenAI

from your_project.nodes import agent_node, memory_guard_node, write_memory_node, quarantine_node
from your_project.callbacks import GraphAuditHandler

builder = StateGraph(AgentState)
builder.set_entry_point("memory_guard")
builder.add_node("memory_guard", memory_guard_node)
builder.add_node("agent", agent_node)
builder.add_node("write_memory", write_memory_node)
builder.add_node("quarantine", quarantine_node)
builder.add_conditional_edges("memory_guard", route_after_guard, {
    "write_memory": "write_memory",
    "quarantine": "quarantine",
})
builder.add_edge("write_memory", "agent")
builder.add_edge("quarantine", END)
builder.add_edge("agent", END)

graph = builder.compile(checkpointer=InMemorySaver())

result = graph.invoke(
    {"input": "What is the refund policy?", "memory_candidate": None},
    config={
        "callbacks": [GraphAuditHandler()],
        "configurable": {"thread_id": "session-abc"},
    },
)
```

---

## Common mistakes to avoid

- Do NOT use `RunnableWithMessageHistory` for LangGraph — use the checkpointer instead.
- Do NOT put security logic only in LCEL pipes — it will be bypassed when the graph routes around it.
- Do NOT compile a graph without a `checkpointer` if rollback or HITL is in scope.
- Do NOT use the legacy `MemorySaver` alias in new examples — use `InMemorySaver`.
- Do NOT use `LLMChain` — it has no place in a LangGraph workflow.
