# Playbook 3 - Securing AI Tool Execution & Preventing Unauthorized Actions Across Supply Chains

This document maps OWASP Agentic AI Threats and Mitigations (Playbook 3: Securing AI Tool Execution & Preventing Unauthorized Actions Across Supply Chains) to concrete AWS and LangChain Deep Agents SDK controls and provides implementation-ready examples.

## Overview
- Goals covered: block unauthorized tool use, contain untrusted execution, reduce privilege abuse, detect supply-chain drift quickly
- Approach: combine Deep Agents SDK tool and subagent scoping with AWS least-privilege roles, short-lived credentials, isolated execution services, signed provenance artifacts, and forensic telemetry

---

## 1) Restrict Tool Invocation, Delegation, and Privilege Scope (Proactive)

Controls and rationale:
- Explicit tool allowlists per subagent: reduces the chance that the main agent or a delegated worker can improvise privileged actions.
- Function-level authorization inside every custom tool: prevents a subagent from performing sensitive operations solely because the model decided to call the tool.
- Read/write filesystem scoping for built-in file tools: limits prompt, policy, and artifact exposure during long-running agent sessions.
- Just-in-time AWS credentials for mutating actions: removes standing privilege and narrows the blast radius of prompt or supply-chain compromise.

Example: Deep Agents SDK tool-scoped authorization, HITL, and subagent isolation

```python
# Compatible with: langchain==1.2.15, langgraph==1.1.9, deepagents==0.5.3
from typing import Literal, Tuple, Optional

from pydantic import BaseModel
from deepagents import FilesystemPermission, create_deep_agent
from langchain.tools import ToolRuntime, tool
from langgraph.checkpoint.memory import InMemorySaver



class SessionContext(BaseModel):
    tenant_id: str
    user_id: str
    risk_score: int
    approved_change_id: Optional[str]
    allowed_scopes: Tuple[str, ...]


def require_scope(runtime: ToolRuntime[SessionContext], scope: str) -> None:
    agent_name = runtime.config.get("metadata", {}).get("lc_agent_name", "main-agent")
    if scope not in runtime.context.allowed_scopes:
        raise PermissionError(f"missing_scope:{scope}")
    if runtime.context.risk_score >= 70:
        raise PermissionError("risk_score_too_high")
    if agent_name != "change-manager" and scope.endswith(":write"):
        raise PermissionError(f"agent_not_authorized:{agent_name}")


@tool
def read_customer_case(case_id: str, runtime: ToolRuntime[SessionContext]) -> str:
    """Read a customer support case."""
    require_scope(runtime, "cases:read")
    return f"Read-only case details for {case_id} in tenant {runtime.context.tenant_id}"


@tool
def execute_admin_change(
    change_id: str,
    action: Literal["disable_user", "revoke_token"],
    target_user: str,
    runtime: ToolRuntime[SessionContext],
) -> str:
    """Execute a tightly scoped administrative action after approval."""
    require_scope(runtime, "identity:write")
    if runtime.context.approved_change_id != change_id:
        raise PermissionError("approval_mismatch")
    return f"Executed {action} for {target_user} under approved change {change_id}"


agent = create_deep_agent(
    model="openai:gpt-5.4",
    # `context_schema` should be a schema class (Pydantic `BaseModel`) accepted
    # by the Deep Agents SDK for validation and parsing of runtime context.
    context_schema=SessionContext,
    tools=[read_customer_case],
    system_prompt=(
        "You are a support operations agent. Delegate all mutating identity actions "
        "to the change-manager subagent. Never request tool execution when the risk "
        "score is high or when no approved change ID is present."
    ),
    permissions=[
        FilesystemPermission(
            operations=["read"],
            paths=["/workspace/policies/**", "/workspace/runbooks/**"],
            mode="allow",
        ),
        FilesystemPermission(
            operations=["read", "write"],
            paths=["/**"],
            mode="deny",
        ),
    ],
    subagents=[
        {
            "name": "change-manager",
            "description": "Executes approved tenant-scoped identity changes only.",
            "system_prompt": (
                "Only execute execute_admin_change after validating the requested action, "
                "the tenant, and the approved change ID. Never invent actions or target users."
            ),
            "tools": [execute_admin_change],
            "interrupt_on": {
                "execute_admin_change": {"allowed_decisions": ["approve", "reject"]}
            },
            "permissions": [
                FilesystemPermission(
                    operations=["read", "write"],
                    paths=["/**"],
                    mode="deny",
                )
            ],
        }
    ],
    checkpointer=InMemorySaver(),
)
```

Example: AWS JIT credential broker for privileged tool execution

```python
import boto3

sts = boto3.client("sts", region_name="us-east-1")


def issue_tool_session(
    *,
    role_arn: str,
    tenant_id: str,
    agent_name: str,
    tool_name: str,
    approval_id: str,
    duration_seconds: int = 900,
) -> dict:
    if duration_seconds > 900:
        raise ValueError("tool sessions must stay short-lived")

    response = sts.assume_role(
        RoleArn=role_arn,
        RoleSessionName=f"{agent_name}-{tool_name}",
        DurationSeconds=duration_seconds,
        Tags=[
            {"Key": "tenant-id", "Value": tenant_id},
            {"Key": "agent-name", "Value": agent_name},
            {"Key": "tool-name", "Value": tool_name},
            {"Key": "approval-id", "Value": approval_id},
        ],
        TransitiveTagKeys=["tenant-id", "agent-name", "tool-name", "approval-id"],
    )
    return response["Credentials"]
```

Operational note: Deep Agents `permissions=` protects only the built-in filesystem tools. Custom tools and any isolated command-execution service still need their own authorization checks and AWS-side IAM enforcement.

Telemetry (callback and signed event skeleton)

```python
# Compatible with: langchain==1.2.15
import hmac
import json
import os
import time
from hashlib import sha256

from langchain_core.callbacks.base import BaseCallbackHandler

TRACE_KEY = os.environ["TRACE_SIGNING_KEY"].encode()


class ToolAuditCallback(BaseCallbackHandler):
    def on_tool_start(
        self,
        serialized,
        input_str,
        *,
        run_id=None,
        parent_run_id=None,
        tags=None,
        metadata=None,
        **kwargs,
    ):
        event = {
            "ts": int(time.time()),
            "event_type": "agent.tool.start",
            "tool_name": serialized.get("name", "unknown"),
            "agent_name": (metadata or {}).get("lc_agent_name", "main-agent"),
            "run_id": str(run_id) if run_id else None,
            "parent_run_id": str(parent_run_id) if parent_run_id else None,
            "input_preview": str(input_str)[:200],
            "tags": tags or [],
        }
        payload = json.dumps(event, sort_keys=True).encode()
        event["sig"] = hmac.new(TRACE_KEY, payload, sha256).hexdigest()
        print(json.dumps(event))
```

Attach the callback to every invoke path and ship the resulting JSON to CloudWatch Logs, Firehose, or your SIEM. Store the same `thread_id`, `tenant_id`, and `approval_id` in application metadata so you can reconstruct tool lineage later.

---

## 2) Monitor Tool Misuse, Protocol Abuse, and High-Risk Actions (Reactive)

Controls and rationale:
- Human approval on sensitive tools: prevents a compromised prompt, subagent, or shared tool registry from immediately executing mutating actions.
- Thread-level quarantine after suspicious tool sequences: contains misuse without taking down the entire agent platform.
- Signed, high-cardinality execution logs: makes command chaining, replay, and unexpected side effects easier to investigate.
- Explicit inter-agent trust boundaries: reduces the risk that tool metadata or delegated tasks can bypass policy checks.

Example: Resume Deep Agents HITL reviews with deterministic decisions

```python
# Compatible with: langchain==1.2.15, langgraph==1.1.9, deepagents==0.5.3
import uuid
from langgraph.types import Command

config = {
    "configurable": {"thread_id": str(uuid.uuid4())},
    "metadata": {"tenant_id": "tenant-42"},
}

context = SessionContext(
    tenant_id="tenant-42",
    user_id="alice",
    risk_score=25,
    approved_change_id="CHG-2026-0042",
    allowed_scopes=("cases:read", "identity:write"),
)

result = agent.invoke(
    {
        "messages": [
            {
                "role": "user",
                "content": "Disable the suspended contractor account for tenant-42.",
            }
        ]
    },
    context=context,
    config={**config, "callbacks": [ToolAuditCallback()]},
)

if result.interrupts:
    interrupt_value = result.interrupts[0].value
    action_requests = interrupt_value["action_requests"]

    decisions = []
    for action in action_requests:
        if action["name"] == "execute_admin_change":
            decisions.append({"type": "approve"})
        else:
            decisions.append({"type": "reject"})

    result = agent.invoke(
        Command(resume={"decisions": decisions}),
        config=config,
    )
```

Example: EventBridge rule to quarantine a thread after high-severity tool anomalies

```yaml
Resources:
  AgentToolAnomalyRule:
    Type: AWS::Events::Rule
    Properties:
      Name: agent-tool-anomaly
      EventPattern:
        source:
          - "agent.security"
        detail-type:
          - "tool.anomaly"
        detail:
          severity:
            - "high"
            - "critical"
      Targets:
        - Arn: arn:aws:lambda:us-east-1:123456789012:function:quarantine-agent-thread
          Id: quarantine-thread

  QuarantineThreadPermission:
    Type: AWS::Lambda::Permission
    Properties:
      Action: lambda:InvokeFunction
      FunctionName: arn:aws:lambda:us-east-1:123456789012:function:quarantine-agent-thread
      Principal: events.amazonaws.com
      SourceArn: arn:aws:events:us-east-1:123456789012:rule/agent-tool-anomaly
```

Operational note: The quarantine Lambda should mark the affected `thread_id` and `tenant_id` as blocked in your policy store, notify responders, and force subsequent requests into read-only mode until a human clears the incident.

---

## 3) Prevent Resource Exhaustion and Supply Chain Compromise (Detective)

Controls and rationale:
- Resource ceilings at the queue, worker, and sandbox layers: reduces the chance that an agent can overwhelm shared infrastructure through loops or fan-out.
- Dependency and artifact provenance: limits the impact of poisoned prompts, model configs, tool manifests, and build environments.
- Continuous SBOM monitoring and signature verification: detects unauthorized changes before compromised agent logic reaches production.
- Behavioral red-teaming with poisoned dependencies and fake tool metadata: validates that supply-chain controls still hold after releases.

Example: AWS queue concurrency guard for mutation tools

```yaml
Resources:
  MutationQueue:
    Type: AWS::SQS::Queue
    Properties:
      QueueName: agent-mutation-requests
      VisibilityTimeout: 120

  MutationWorker:
    Type: AWS::Lambda::Function
    Properties:
      FunctionName: mutation-worker
      Runtime: python3.13
      Handler: app.handler
      ReservedConcurrentExecutions: 5
      Timeout: 30

  MutationEventSourceMapping:
    Type: AWS::Lambda::EventSourceMapping
    Properties:
      EventSourceArn: arn:aws:sqs:us-east-1:123456789012:agent-mutation-requests
      FunctionName: arn:aws:lambda:us-east-1:123456789012:function:mutation-worker
      BatchSize: 1
      ScalingConfig:
        MaximumConcurrency: 5
```

Example: Provenance pipeline for prompts, tool specs, and runtime artifacts

```bash
set -euo pipefail

python -m pip install --upgrade pip
python -m pip install --require-hashes -r requirements.txt

syft dir:. -o spdx-json > dist/agent-sbom.spdx.json
cosign sign-blob --yes --key cosign.key --bundle dist/AGENTS.md.bundle.json AGENTS.md > dist/AGENTS.md.sig
cosign sign-blob --yes --key cosign.key --bundle dist/system.md.bundle.json prompts/system.md > dist/system.md.sig

aws s3 cp dist/ "s3://agent-provenance-bucket/builds/${CODEBUILD_BUILD_ID}/" \
  --recursive \
  --sse aws:kms
```

Anomaly detection sketch: compute a rolling baseline per `tenant_id`, `tool_name`, and `lc_agent_name`; alert when mutation attempts, concurrency, or denial rates spike above the tenant's recent norm, or when a signed artifact hash changes outside an approved deployment window.

---

## Sandbox example (safe pattern)

Use this section when tools can execute commands or handle untrusted content. Keep secrets outside the execution environment and treat every sandbox output as untrusted.

```python
# Compatible with: langchain==1.2.15, deepagents==0.5.3
import json

import boto3
from langchain.tools import ToolRuntime, tool

lambda_client = boto3.client("lambda", region_name="us-east-1")


@tool
def run_untrusted_command(command: str, runtime: ToolRuntime[SessionContext]) -> str:
    """Run a command in an isolated AWS executor instead of on the host."""
    require_scope(runtime, "sandbox:execute")
    if runtime.context.risk_score >= 50:
        raise PermissionError("sandbox_execution_requires_low_risk_session")

    response = lambda_client.invoke(
        FunctionName="agent-sandbox-executor",
        InvocationType="RequestResponse",
        Payload=json.dumps(
            {
                "command": command,
                "timeout_seconds": 30,
                "cpu_millis": 512,
                "memory_mb": 1024,
                "network_policy": "deny-all",
            }
        ).encode(),
    )
    body = json.loads(response["Payload"].read())
    if body["exit_code"] != 0:
        raise RuntimeError(body["stderr"][:400])
    return body["stdout"][:2000]
```

Production caveats:
- Do not put API keys or long-lived AWS credentials inside the isolated executor.
- Force the executor to start clean for each request or reset from a known-good snapshot.
- Keep outbound network disabled by default and allow only explicit destinations through a proxy or VPC egress filter.

---

## Putting it together - minimal agent flow

1. Incoming request arrives with a tenant identity, a thread ID, a risk score, and an optional change approval ID.
2. The main Deep Agent handles read-only tasks directly and delegates approved mutations to a narrow `change-manager` subagent.
3. Every custom tool enforces runtime authorization before performing work, and sensitive tools pause for human review.
4. Privileged AWS actions receive short-lived credentials tagged with the tenant, agent, tool, and approval identifiers.
5. Signed callback events, quarantine rules, and provenance artifacts make misuse and supply-chain drift observable and replayable.

## Quick setup & dependencies

Install recommended packages:

```bash
python -m pip install "langchain==1.2.15" "langgraph==1.1.9" "deepagents==0.5.3" "langchain-aws==1.4.5" boto3
```

Recommended AWS services for this playbook:
- IAM for short-lived roles and explicit deny guardrails
- Lambda or Fargate for isolated execution workers
- SQS for concurrency control and backpressure on mutating actions
- CloudWatch Logs, EventBridge, and SNS for telemetry, anomaly routing, and incident notification
- S3 with KMS and Object Lock for provenance artifacts, signatures, and retained forensic logs

API choices were checked against current LangChain Deep Agents and LangChain AWS docs on 2026-04-24. Re-run the code audit prompt before promoting the snippets into production automation.