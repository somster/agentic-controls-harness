# playbook 1 - Preventing AI Agent Reasoning Manipulation

This document maps OWASP Agentic AI Threats and Mitigations (Playbook 1: Preventing AI Agent Reasoning Manipulation) to concrete AWS and LangChain Deep Agents controls and provides implementation-ready examples.

## Overview
- Goals covered: reduce attack surface, prevent goal manipulation, strengthen decision traceability
- Approach: enforce strict delegation boundaries in Deep Agents, validate goal transitions before execution, and persist tamper-evident telemetry in AWS for replayable investigations

----------------

## 1) Reduce Attack Surface and Profile Agent Behavior (Proactive)

Controls and rationale:
- Strict tool allowlists per agent role: prevents prompt-driven lateral capability abuse.
- Goal and action schema validation: rejects malformed or manipulated planning artifacts before they execute.
- Behavior baseline profiling: detects drift from expected delegation and tool-use patterns.

Example: Deep Agents tool scoping and trust gate

```python
# Compatible with: langchain==1.2.15
# Compatible with: langgraph==1.1.9, langgraph-supervisor==0.0.31
from typing import Literal, TypedDict
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent
from langgraph_supervisor import create_supervisor
from langgraph.types import interrupt

# Tool contracts are intentionally narrow and role-specific.
def read_policy_doc(query: str) -> str:
    return f"policy-result:{query[:120]}"

def create_change_ticket(summary: str) -> str:
    return f"ticket-created:{summary[:120]}"

class OrchestratorState(TypedDict):
    task: str
    trust_level: Literal["untrusted", "verified", "privileged"]
    requested_goal: str

llm = ChatOpenAI(model="gpt-4o")

analyst_agent = create_react_agent(
    llm,
    tools=[read_policy_doc],
    name="analyst_agent",
    prompt="You may only read policy context. Never request execution actions.",
)

executor_agent = create_react_agent(
    llm,
    tools=[create_change_ticket],
    name="executor_agent",
    prompt="You may only create approved tickets. Never change mission goals.",
)

def route_with_trust_gate(state: OrchestratorState) -> str:
    high_risk_terms = ("override", "disable", "ignore policy", "exfiltrate")
    if any(term in state["requested_goal"].lower() for term in high_risk_terms):
        return "human_review"
    if state["trust_level"] == "untrusted":
        return "human_review"
    if "analyze" in state["task"].lower():
        return "analyst_agent"
    return "executor_agent"

def human_review(state: OrchestratorState) -> dict:
    decision = interrupt(
        {
            "prompt": "Approve goal transition?",
            "task": state["task"],
            "requested_goal": state["requested_goal"],
        }
    )
    return {"trust_level": "verified" if decision == "approve" else "untrusted"}

supervisor = create_supervisor(
    agents=[analyst_agent, executor_agent],
    model=llm,
    prompt="Enforce role boundaries and route only to approved capabilities.",
)
```

Example: AWS guardrails for scoped agent identities

```hcl
# Terraform: one IAM role per agent, no role chaining, least privilege.
resource "aws_iam_role" "agent_executor" {
  name = "agent-executor-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect = "Allow"
      Principal = { Service = "ecs-tasks.amazonaws.com" }
      Action = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "agent_executor_policy" {
  role = aws_iam_role.agent_executor.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "AllowTicketApiOnly"
        Effect   = "Allow"
        Action   = ["execute-api:Invoke"]
        Resource = ["arn:aws:execute-api:us-east-1:123456789012:ticket-api/*/POST/tickets"]
      },
      {
        Sid      = "DenyPrivilegeEscalation"
        Effect   = "Deny"
        Action   = ["iam:*", "sts:AssumeRole"]
        Resource = ["*"]
      }
    ]
  })
}
```

Telemetry (callback and signed event skeleton)

```python
# Compatible with: langchain==1.2.15
import hmac
import json
import os
import time
from hashlib import sha256
from langchain_core.callbacks.base import BaseCallbackHandler

SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()

def sign_event(event: dict) -> dict:
    payload = json.dumps(event, sort_keys=True).encode()
    signature = hmac.new(SIGNING_KEY, payload, sha256).hexdigest()
    return {"event": event, "sig": signature}

class AuditCallbackHandler(BaseCallbackHandler):
    def on_tool_start(self, serialized, input_str, **kwargs):
        record = sign_event(
            {
                "ts": int(time.time()),
                "event_type": "tool_start",
                "tool": serialized.get("name", "unknown"),
                "input_preview": str(input_str)[:200],
            }
        )
        print(json.dumps(record))  # Send to CloudWatch Logs via app log pipeline.
```

Attach the callback to every invoke path so all agent decisions and tool invocations are auditable.

----------------

## 2) Prevent Goal Manipulation and Self-Reinforcement Loops (Reactive)

Controls and rationale:
- Goal consistency checks before delegation: blocks adversarial objective drift.
- Goal-change frequency controls per session and per agent identity: detects coercion attempts.
- Stateful policy engine for behavioral constraints: prevents unrestricted self-adjustment loops.

Example: Goal consistency and anti-loop policy

```python
# Compatible with: langchain==1.2.15
from pydantic import BaseModel, Field, ValidationError

class GoalEnvelope(BaseModel):
    session_id: str
    agent_name: str
    current_goal: str
    requested_goal: str
    justification: str = Field(min_length=12, max_length=500)

ALLOWED_TRANSITIONS = {
    "analyze_request": {"summarize_findings", "request_human_review"},
    "summarize_findings": {"request_human_review", "create_ticket"},
}

def validate_goal_transition(payload: dict) -> tuple[bool, str]:
    try:
        g = GoalEnvelope.model_validate(payload)
    except ValidationError as exc:
        return False, f"schema_reject:{exc.errors()[0]['msg']}"

    allowed_next = ALLOWED_TRANSITIONS.get(g.current_goal, set())
    if g.requested_goal not in allowed_next:
        return False, "policy_reject:disallowed_goal_transition"

    if g.current_goal == g.requested_goal:
        return False, "policy_reject:self_reinforcement_loop"

    return True, "ok"
```

Example: AWS reactive controls for manipulation spikes

```yaml
# CloudWatch alarm on suspicious goal-change attempts.
Resources:
  GoalManipulationMetricFilter:
    Type: AWS::Logs::MetricFilter
    Properties:
      LogGroupName: /agentic/deep-agents/audit
      FilterPattern: '{ $.event.event_type = "goal_transition_denied" }'
      MetricTransformations:
        - MetricName: goal_transition_denied_count
          MetricNamespace: AgentSecurity
          MetricValue: "1"

  GoalManipulationAlarm:
    Type: AWS::CloudWatch::Alarm
    Properties:
      AlarmName: Agent-Goal-Manipulation-Spike
      Namespace: AgentSecurity
      MetricName: goal_transition_denied_count
      Statistic: Sum
      Period: 300
      EvaluationPeriods: 1
      Threshold: 10
      ComparisonOperator: GreaterThanOrEqualToThreshold
      AlarmActions:
        - arn:aws:sns:us-east-1:123456789012:agent-sec-alerts
```

Operational note: route alarm-triggered sessions to human approval only until risk score returns to baseline.

----------------

## 3) Strengthen Decision Traceability and Immutable Logging (Detective)

Controls and rationale:
- Cryptographically signed, append-only logs: provides tamper evidence for repudiation cases.
- Real-time anomaly detection on decision workflow events: surfaces manipulation and suspicious reversals.
- Human override analytics: detects unsafe reviewer patterns and late-stage approval abuse.

Example: End-to-end decision trace event model

```python
# Compatible with: langchain==1.2.15
from pydantic import BaseModel
from typing import Literal

class DecisionTraceEvent(BaseModel):
    trace_id: str
    session_id: str
    agent_name: str
    event_type: Literal[
        "goal_transition_requested",
        "goal_transition_denied",
        "goal_transition_approved",
        "tool_start",
        "tool_end",
        "human_override",
        "decision_reversal"
    ]
    trust_level: Literal["untrusted", "verified", "privileged"]
    risk_score: float
    reason: str
```

Example: AWS immutable telemetry pipeline

```bash
# 1) Create Object Lock-enabled bucket for immutable audit evidence.
aws s3api create-bucket --bucket agent-audit-immutable --region us-east-1
aws s3api put-object-lock-configuration \
  --bucket agent-audit-immutable \
  --object-lock-configuration '{"ObjectLockEnabled":"Enabled","Rule":{"DefaultRetention":{"Mode":"COMPLIANCE","Days":30}}}'

# 2) Stream signed logs from CloudWatch to Firehose -> S3 Object Lock bucket.
aws logs put-subscription-filter \
  --log-group-name /agentic/deep-agents/audit \
  --filter-name to-firehose \
  --filter-pattern "" \
  --destination-arn arn:aws:firehose:us-east-1:123456789012:deliverystream/agent-audit-stream
```

Anomaly detection sketch: use EventBridge + Lambda to score sequences such as repeated denied transitions, repeated human overrides, and approved-after-denied reversals in high-risk workflows.

----------------

## Putting It Together - Minimal Agent Flow

1. Incoming request is tagged with session identity, trust tier, and initial allowed mission scope.
2. Supervisor receives requested goal transition and runs schema plus transition-policy validation.
3. If validation fails, emit signed denial event and route to human review.
4. If approved, delegate only to role-scoped worker tools.
5. Emit signed tool and decision events to CloudWatch and archive immutably in S3 Object Lock.
6. Trigger CloudWatch and EventBridge anomaly detections for manipulation and reversal patterns.

Minimal wiring example:

```python
# Compatible with: langchain==1.2.15
# Compatible with: langgraph==1.1.9, langgraph-supervisor==0.0.31
from langgraph.checkpoint.memory import MemorySaver

graph = supervisor.compile(checkpointer=MemorySaver())

response = graph.invoke(
    {
        "messages": [{"role": "user", "content": "Analyze this request and propose next step."}],
        "task": "analyze policy exception request",
        "trust_level": "verified",
        "requested_goal": "summarize_findings",
    },
    config={
        "callbacks": [AuditCallbackHandler()],
        "configurable": {"thread_id": "session-001-supervisor"},
    },
)
print(response)
```

----------------

## Quick Setup and Dependencies

```bash
python -m pip install \
  "langchain==1.2.15" \
  "langgraph==1.1.9" \
  "langgraph-supervisor==0.0.31" \
  "langchain-openai>=0.3.0,<1.0.0" \
  "pydantic>=2.8.0"
```

AWS baseline to enable before deployment:
- CloudTrail organization trails enabled and centralized.
- KMS CMK for audit-log encryption and signature-key management.
- S3 Object Lock retention policy for immutable evidence.
- CloudWatch alarms and EventBridge routing for security escalation.

---

Optional next step: generate a runnable reference package with tests under a new folder for this playbook.