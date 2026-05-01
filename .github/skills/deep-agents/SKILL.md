# SKILL: Deep / Autonomous Multi-Agent Security Controls Advisor

Related skills: `langchain`, `langgraph`

## Purpose

Ensure security controls for deep or autonomous multi-agent systems are wired into the correct orchestration primitives: supervisor–worker hierarchies, agent-to-agent delegation, trust boundary enforcement, cross-agent identity propagation, and long-horizon shared memory — not single-chain or single-graph patterns.

---

## Scope

This skill applies when the user mentions any of the following:

- multi-agent systems, agent orchestration, or agent supervisors
- agent-to-agent delegation or task handoff
- long-horizon planning (many turns, sub-tasks, parallel agents)
- shared memory or knowledge stores accessed by more than one agent
- cross-agent trust, identity, or privilege scope
- autonomous agents that spawn or recruit other agents at runtime

If only a single stateful agent is in scope, prefer the `langgraph` skill instead.

---

## Version pinning

```bash
# LangChain and LangGraph (recommended baseline):
curl -s https://pypi.org/pypi/langchain/json | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['version'])"
curl -s https://pypi.org/pypi/langgraph/json | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['version'])"

# Optional legacy compatibility package (migration use):
curl -s https://pypi.org/pypi/langgraph-supervisor/json | python3 -c "import sys,json; print(json.load(sys.stdin)['info']['version'])"
```

Every snippet MUST declare:
```python
# Compatible with: langchain==<VERSION>, langgraph==<VERSION>
# Optional (legacy migration only): langgraph-supervisor==<VERSION>
```

## Deprecation-Safety Gate (required)

Before emitting deep-agent snippets, agents MUST:

1) Resolve current stable package versions from PyPI for the libraries used.
2) Validate every orchestration API against official docs/changelog guidance.
3) Treat any library or API marked compatibility-only as non-default.

Risk tiers:
- `green`: docs-recommended for new builds.
- `yellow`: supported but positioned for compatibility/migration.
- `red`: deprecated/superseded/removal planned.

Generation policy:
- Never generate `red` APIs.
- Use `yellow` only if user explicitly asks for compatibility or migration output.
- Default to `green` patterns and include a short note when a compatibility choice is made.

---

## Core abstractions

| Concept | Primitive |
|---|---|
| Orchestrator that delegates to workers | `langchain.agents.create_agent(...)` with worker agents wrapped as tools |
| Worker agent | `langgraph.prebuilt.create_react_agent(model, tools)` |
| Isolated worker state | Subgraph compiled separately and added as a node |
| Cross-agent shared memory | Typed `StateGraph` schema fields shared via supervisor state; or external store (DynamoDB, Redis) with keyed namespaces |
| Agent identity | Per-agent `thread_id` in checkpointer config; per-agent IAM role / API key scoped to that agent's tools only |
| Trust tier | Enumerated field in shared state (`trust_level: Literal["untrusted","verified","privileged"]`) enforced in routing functions |
| Delegation audit trail | Signed event emitted at every handoff node |
| HITL escalation | `interrupt()` in supervisor node before delegating high-risk tasks |

Legacy compatibility note:
- `langgraph_supervisor.create_supervisor(...)` is allowed only for upgrading existing codebases. New snippets should default to the tool-based supervisor pattern from the LangChain multi-agent guide.

---

## Agent Wiring Requirements

### Rule 0 — Deprecation-safe default pattern

For new code generation, default to:
- `create_agent` for the supervisor and domain subagents.
- subagents exposed to the supervisor as tools.
- `InMemorySaver` (or durable saver) as checkpointer.

Only generate `langgraph-supervisor` snippets when the user explicitly asks for that library or requests migration support for existing `create_supervisor` code.

### Rule 1 — Every agent has an explicit, minimal identity and privilege scope

Never create a worker agent with access to all tools. Scope tools to the agent's declared function:

```python
# Compatible with: langchain==<VERSION>, langgraph==<VERSION>
from langgraph.prebuilt import create_react_agent
from langchain_openai import ChatOpenAI

llm = ChatOpenAI(model="gpt-4o")

# Memory agent — only memory read/write tools, no external API access
memory_agent = create_react_agent(
    llm,
    tools=[read_memory_tool, write_memory_tool],   # scoped allowlist
    name="memory_agent",
    prompt="You manage agent memory. Never access external APIs or execute code.",
)

# Research agent — only search tools, no memory write access
research_agent = create_react_agent(
    llm,
    tools=[web_search_tool, document_lookup_tool],
    name="research_agent",
    prompt="You retrieve information. Never modify memory or execute actions.",
)
```

### Rule 2 — Supervisor enforces trust boundaries before delegation

The supervisor MUST validate state before handing off to a worker. Show this as an explicit guard step:

```python
# Compatible with: langchain==<VERSION>, langgraph==<VERSION>
from langgraph.types import interrupt
from typing import TypedDict, Literal

class OrchestratorState(TypedDict):
    task: str
    trust_level: Literal["untrusted", "verified", "privileged"]
    delegated_to: str | None
    result: str | None

def trust_gate(state: OrchestratorState) -> Literal["memory_agent", "research_agent", "human_review"]:
    """Route based on trust tier — never delegate high-risk tasks without verification."""
    if state["trust_level"] == "untrusted":
        return "human_review"
    if "memory" in state["task"].lower():
        return "memory_agent"
    return "research_agent"

def human_review_node(state: OrchestratorState) -> dict:
    decision = interrupt({"prompt": "Approve delegation?", "task": state["task"]})
    return {"trust_level": "verified" if decision == "approve" else "untrusted"}
```

### Rule 3 — Every agent-to-agent handoff emits a signed delegation event

Trust is only auditable if every handoff is logged with the delegating agent's identity, the receiving agent's identity, the task scope, and a timestamp. Show this at the handoff boundary:

```python
# Compatible with: langgraph==<VERSION>
import hmac, json, os, time
from hashlib import sha256

SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()

def emit_delegation_event(
    from_agent: str,
    to_agent: str,
    task: str,
    trust_level: str,
) -> dict:
    event = {
        "ts": int(time.time()),
        "type": "agent.delegation",
        "from": from_agent,
        "to": to_agent,
        "task_summary": task[:200],
        "trust_level": trust_level,
    }
    payload = json.dumps(event, sort_keys=True).encode()
    sig = hmac.new(SIGNING_KEY, payload, sha256).hexdigest()
    record = {"event": event, "sig": sig}
    # ship to CloudWatch Logs / S3 append-only bucket / SIEM
    print(json.dumps(record))
    return record
```

### Rule 4 — Shared memory is namespaced and write-protected per agent

No worker agent may write to another agent's memory namespace. Enforce this in the shared store accessor, not via convention:

```python
# Compatible with: langgraph==<VERSION>
WRITE_GRANTS: dict[str, set[str]] = {
    "memory_agent": {"agent.memory.*"},
    "research_agent": {"agent.research.cache.*"},
    # supervisor can read all but write to none (read-only orchestrator)
    "supervisor": set(),
}

def check_write_grant(agent_name: str, namespace: str) -> bool:
    allowed = WRITE_GRANTS.get(agent_name, set())
    return any(
        namespace.startswith(pattern.rstrip("*"))
        for pattern in allowed
    )

def guarded_memory_write(agent_name: str, namespace: str, value: dict) -> None:
    if not check_write_grant(agent_name, namespace):
        raise PermissionError(f"{agent_name} is not permitted to write to {namespace}")
    # proceed with actual store write
```

### Rule 5 — End-to-end wiring example per control section

Every playbook section MUST close with a full assembly showing supervisor creation, agent registration, checkpointer, and a single `.invoke()`:

```python
# Compatible with: langchain==<VERSION>, langgraph==<VERSION>
from langchain.agents import create_agent
from langgraph.checkpoint.memory import InMemorySaver
from langchain_openai import ChatOpenAI
from your_project.callbacks import GraphAuditHandler
from your_project.tools import read_memory_tool, write_memory_tool, web_search_tool
from your_project.adapters import memory_agent_tool, research_agent_tool

llm = ChatOpenAI(model="gpt-4o")

memory_agent = create_agent(
    llm,
    tools=[read_memory_tool, write_memory_tool],
    system_prompt="You are memory_agent. Never call external web APIs.",
)
research_agent = create_agent(
    llm,
    tools=[web_search_tool],
    system_prompt="You are research_agent. Never write to memory.",
)

supervisor_agent = create_agent(
    llm,
    tools=[memory_agent_tool(memory_agent), research_agent_tool(research_agent)],
    system_prompt="Route tasks to the correct worker. Require human approval for untrusted inputs.",
    checkpointer=InMemorySaver(),
)

result = supervisor_agent.invoke(
    {"messages": [{"role": "user", "content": "Summarise last week's incidents"}]},
    config={
        "callbacks": [GraphAuditHandler()],
        "configurable": {"thread_id": "session-supervisor-001"},
    },
)
```

---

## Identity and access control enforcement

When deploying to any platform (AWS, GCP, Kubernetes, on-premise, etc.), each worker agent MUST have:

1. **Unique identity** — a verifiable, persistent agent identifier (IAM role ARN in AWS; service account in GCP/K8s; certificate or LDAP principal on-premise)
2. **Scoped credential** — token, API key, or certificate issued exclusively for that agent, not shared across agents
3. **Least-privilege access policy** — explicitly enumerate which resources (tools, APIs, storage, compute) the agent is permitted to access
4. **No privilege escalation** — agent credential MUST NOT include permissions to assume other identities, grant permissions, or modify its own policy

Example mapping (applies across platforms):

```
memory_agent
  ├─ Identity: agent-memory-reader
  ├─ Resources: memory store (read/write only), audit log (append only)
  ├─ Denied: credential escalation, external APIs, code execution

research_agent
  ├─ Identity: agent-research-reader
  ├─ Resources: document store (read only), search API (query only)
  ├─ Denied: write to any resource, credential assumption

supervisor
  ├─ Identity: agent-orchestrator
  ├─ Resources: metrics/telemetry (write), event bus (publish)
  ├─ Denied: credential assumption, resource access for supervised agents
```

Implement this mapping in your infrastructure as code or access control system (Terraform + AWS IAM, GCP Workload Identity, Kubernetes RBAC, HashiCorp Vault, etc.) — the principle is identical across platforms.

---

## Common mistakes to avoid

- Do NOT give every agent the same tool set — this collapses trust boundaries.
- Do NOT use a single `thread_id` for all agents — each agent needs its own checkpointer namespace to prevent cross-agent state bleed.
- Do NOT rely on LLM instructions alone to enforce agent scope — enforce it in Python at the tool registration layer.
- Do NOT skip delegation event logging — without it, a compromised worker agent is undetectable.
- Do NOT let a worker agent spawn sub-agents dynamically unless the supervisor explicitly permits it and logs the delegation.
- Do NOT default to `langgraph-supervisor` for new code generation — treat it as migration/compatibility only.
