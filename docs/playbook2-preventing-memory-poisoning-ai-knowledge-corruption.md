# Playbook 2 - Preventing Memory Poisoning and AI Knowledge Corruption

This document maps OWASP Agentic AI Threats and Mitigations (Playbook 2: Preventing Memory Poisoning and AI Knowledge Corruption) to concrete AWS and LangChain Deep Agents controls and provides implementation-ready examples.

## Overview
- Goals covered: protect memory integrity, detect poisoning quickly, prevent misinformation propagation
- Approach: apply pre-commit validation gates for memory writes, enforce memory namespace isolation and provenance controls, and combine signed telemetry with rollback-ready versioning in AWS-backed storage

---

## 1) Secure AI Memory Access and Validation (Proactive)

Controls and rationale:
- Memory admission control with schema, source, and confidence checks: blocks manipulated or low-trust memory before persistence.
- Session and namespace isolation for memory reads and writes: prevents cross-session contamination and shared-memory abuse.
- Cryptographic integrity and provenance metadata: allows tamper detection and forensic source attribution.

Example: Deep Agents memory admission gate and namespace enforcement

```python
# Compatible with: langchain==1.2.15, langgraph==1.1.9, langchain-openai==1.2.0
from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone

from pydantic import BaseModel, Field, ValidationError

SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()
ALLOWED_SOURCES = {"crm", "ticketing", "policy_kb", "human_reviewer"}


class MemoryCandidate(BaseModel):
    session_id: str
    namespace: str = Field(pattern=r"^tenant:[a-z0-9_-]+:agent:[a-z0-9_-]+:memory$")
    source: str
    claim: str = Field(min_length=8, max_length=1500)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_uri: str


@dataclass
class AdmissionResult:
    accepted: bool
    reason: str


def sign_memory_record(payload: dict) -> str:
    body = json.dumps(payload, sort_keys=True).encode()
    return hmac.new(SIGNING_KEY, body, hashlib.sha256).hexdigest()


def memory_admission_gate(candidate: dict) -> AdmissionResult:
    try:
        c = MemoryCandidate.model_validate(candidate)
    except ValidationError as exc:
        return AdmissionResult(False, f"schema_reject:{exc.errors()[0]['msg']}")

    if c.source not in ALLOWED_SOURCES:
        return AdmissionResult(False, "policy_reject:untrusted_source")

    if c.confidence < 0.72:
        return AdmissionResult(False, "policy_reject:low_confidence")

    if c.evidence_uri.startswith("http://"):
        return AdmissionResult(False, "policy_reject:insecure_evidence_uri")

    return AdmissionResult(True, "ok")


def build_persistable_record(candidate: dict) -> dict:
    decision = memory_admission_gate(candidate)
    if not decision.accepted:
        raise PermissionError(decision.reason)

    record = {
        **candidate,
        "created_at": datetime.now(timezone.utc).isoformat(),
        "version": 1,
    }
    record["sig"] = sign_memory_record(record)
    return record
```

Example: AWS memory store with optimistic versioning and conditional writes

```python
# boto3 write path with per-record integrity fields and anti-clobber semantics.
import boto3
from botocore.exceptions import ClientError

TABLE_NAME = "agent-memory-store"

ddb = boto3.client("dynamodb", region_name="us-east-1")


def put_memory_record(record: dict) -> None:
    pk = f"SESSION#{record['session_id']}"
    sk = f"NS#{record['namespace']}#TS#{record['created_at']}"

    try:
        ddb.put_item(
            TableName=TABLE_NAME,
            Item={
                "pk": {"S": pk},
                "sk": {"S": sk},
                "source": {"S": record["source"]},
                "claim": {"S": record["claim"]},
                "confidence": {"N": str(record["confidence"])},
                "version": {"N": str(record["version"])},
                "sig": {"S": record["sig"]},
                "evidence_uri": {"S": record["evidence_uri"]},
            },
            ConditionExpression="attribute_not_exists(pk) AND attribute_not_exists(sk)",
        )
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "ConditionalCheckFailedException":
            raise RuntimeError("duplicate_or_replayed_memory_write") from exc
        raise
```

Telemetry (callback and signed event skeleton)

```python
# Compatible with: langchain==1.2.15
import json
import os
import time
from hashlib import sha256
import hmac
from langchain_core.callbacks.base import BaseCallbackHandler

EVENT_SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()


class MemoryAuditCallback(BaseCallbackHandler):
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
            "event_type": "memory_tool_start",
            "tool": serialized.get("name", "unknown"),
            "input_preview": str(input_str)[:200],
            "run_id": str(run_id) if run_id else None,
            "parent_run_id": str(parent_run_id) if parent_run_id else None,
            "tags": tags or [],
            "metadata": metadata or {},
        }
        payload = json.dumps(event, sort_keys=True).encode()
        event["sig"] = hmac.new(EVENT_SIGNING_KEY, payload, sha256).hexdigest()
        emit_to_log_sink(event)


def emit_to_log_sink(event: dict) -> None:
    # Replace with CloudWatch Logs, Firehose, or SIEM sink integration.
    print(json.dumps(event))
```

Attach the callback to every invoke path and route logs to CloudWatch Logs with immutable archival to S3 Object Lock.

----------------

## 2) Detect and Respond to Memory Poisoning (Reactive)

Controls and rationale:
- Post-commit integrity checks and drift scans: detects poisoning attempts that bypass initial filters.
- Snapshot-based rollback and quarantine: restores known-good state quickly without full service outage.
- Write-rate anomaly controls per session and namespace: catches rapid corruption attempts and replay attacks.

Example: poisoning detection policy and rollback trigger

```python
# Compatible with: langchain==1.2.15
from collections import defaultdict, deque
from time import time

WINDOW_SECONDS = 300
MAX_WRITES_PER_WINDOW = 25

write_events: dict[str, deque[float]] = defaultdict(deque)


def register_memory_write(namespace: str) -> bool:
    now = time()
    q = write_events[namespace]
    q.append(now)
    while q and now - q[0] > WINDOW_SECONDS:
        q.popleft()
    return len(q) <= MAX_WRITES_PER_WINDOW


def should_quarantine_namespace(integrity_failures: int, truth_check_failures: int) -> bool:
    return integrity_failures >= 2 or truth_check_failures >= 3
```

Example: AWS rollback workflow for corrupted memory

```yaml
# EventBridge + Step Functions workflow skeleton
Resources:
  MemoryPoisoningRule:
    Type: AWS::Events::Rule
    Properties:
      Name: memory-poisoning-detected
      EventPattern:
        source:
          - "agent.security"
        detail-type:
          - "memory.poisoning.detected"
      Targets:
        - Arn: arn:aws:states:us-east-1:123456789012:stateMachine:memory-rollback
          Id: rollback-target

  MemoryRollbackStateMachine:
    Type: AWS::StepFunctions::StateMachine
    Properties:
      StateMachineName: memory-rollback
      DefinitionString: |
        {
          "StartAt": "QuarantineNamespace",
          "States": {
            "QuarantineNamespace": {
              "Type": "Task",
              "Resource": "arn:aws:states:::lambda:invoke",
                            "Parameters": {
                                "FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:quarantine-memory-namespace",
                                "Payload.$": "$"
                            },
              "Next": "RestoreLastKnownGood"
            },
            "RestoreLastKnownGood": {
              "Type": "Task",
              "Resource": "arn:aws:states:::lambda:invoke",
                            "Parameters": {
                                "FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:restore-memory-last-known-good",
                                "Payload.$": "$"
                            },
              "Next": "EmitForensicSnapshot"
            },
            "EmitForensicSnapshot": {
              "Type": "Task",
              "Resource": "arn:aws:states:::lambda:invoke",
                            "Parameters": {
                                "FunctionName": "arn:aws:lambda:us-east-1:123456789012:function:emit-memory-forensic-snapshot",
                                "Payload.$": "$"
                            },
              "End": true
            }
          }
        }
```

Operational note: quarantine should fail closed for writes while allowing read-only access to last known good memory for continuity.

---

## 3) Prevent Spread of False Knowledge (Detective)

Controls and rationale:
- Multi-source truth checks before broad reuse: reduces cross-agent misinformation amplification.
- Knowledge lineage with versioned records: supports forensic reconstruction and selective rollback.
- Policy-scoped propagation gates: prevents low-trust facts from entering high-impact flows.

Example: truth-check and propagation gate for Deep Agents

```python
# Compatible with: langchain==1.2.15, langgraph==1.1.9, langchain-openai==1.2.0
from langchain.agents import create_agent
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import InMemorySaver
from pydantic import BaseModel


class ValidationVerdict(BaseModel):
    verdict: str


@tool
def validate_claim_with_authority(claim: str) -> str:
    """Validate claim against trusted enterprise authority source."""
    return "verified" if "policy" in claim.lower() else "uncertain"


@tool
def query_memory(namespace: str) -> str:
    """Read candidate memory entries from scoped namespace."""
    return f"entries:{namespace}"


@tool
def commit_memory(namespace: str, claim: str, source: str, trust: str) -> str:
    """Persist memory only after validation and trust policy checks."""
    if trust not in {"verified", "high"}:
        return "rejected:low_trust"
    return f"committed:{namespace}:{source}"


llm = ChatOpenAI(model="gpt-4o")

validator_agent = create_agent(
    llm,
    tools=[validate_claim_with_authority],
    system_prompt="Validate claims and return verified/uncertain only.",
    response_format=ValidationVerdict,
)

memory_agent = create_agent(
    llm,
    tools=[query_memory, commit_memory],
    system_prompt="Never commit memory unless validation returns verified.",
)


@tool
def validator_agent_tool(claim: str) -> str:
    result = validator_agent.invoke(
        {"messages": [{"role": "user", "content": f"Validate: {claim}"}]}
    )
    structured = result.get("structured_response")
    if isinstance(structured, ValidationVerdict):
        verdict = structured.verdict.strip().lower()
        return "verified" if verdict == "verified" else "uncertain"

    # Fail closed if structured output is unavailable.
    return "uncertain"


@tool
def gated_commit_memory(namespace: str, claim: str, source: str) -> str:
    """Enforce validator verdict before allowing any memory commit."""
    verdict = validator_agent_tool.invoke({"claim": claim})
    if verdict != "verified":
        return "rejected:unverified_claim"
    return commit_memory.invoke(
        {
            "namespace": namespace,
            "claim": claim,
            "source": source,
            "trust": "verified",
        }
    )


supervisor_agent = create_agent(
    llm,
    tools=[validator_agent_tool, query_memory, gated_commit_memory],
    system_prompt=(
        "Route all memory writes through validator_agent_tool first. "
        "Reject unverified claims and include source attribution."
    ),
    checkpointer=InMemorySaver(),
)
```

Example: AWS propagation controls and immutable evidence

```hcl
resource "aws_s3_bucket" "knowledge_lineage" {
  bucket = "agent-knowledge-lineage"
}

resource "aws_s3_bucket_versioning" "knowledge_lineage" {
  bucket = aws_s3_bucket.knowledge_lineage.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_cloudwatch_log_metric_filter" "unverified_propagation" {
  name           = "unverified-propagation"
  log_group_name = "/agentic/memory/audit"
  pattern        = "{ $.event_type = \"memory_propagation_blocked\" }"

  metric_transformation {
    name      = "memory_propagation_blocked_count"
    namespace = "AgentSecurity"
    value     = "1"
  }
}
```

Anomaly detection sketch: correlate repeated unverified propagation attempts, rising namespace quarantine events, and sudden retrieval-pattern drift across agents.

---

## Putting It Together - Minimal Agent Flow

1. Incoming memory candidate is normalized with namespace, source attribution, and confidence metadata.
2. Admission gate enforces schema, source allowlist, confidence threshold, and evidence URI requirements.
3. Supervisor routes candidate through validator agent before any write-capable action.
4. Valid writes are signed, versioned, and persisted in AWS with anti-replay conditional expressions.
5. CloudWatch and EventBridge detect anomalies and trigger Step Functions rollback/quarantine when thresholds are exceeded.
6. Knowledge lineage is preserved in versioned storage for forensics and selective rollback.

Minimal wiring example:

```python
# Compatible with: langchain==1.2.15, langgraph==1.1.9, langchain-openai==1.2.0
import json
import os
import time
import hmac
from hashlib import sha256
from datetime import datetime, timezone

from langchain.agents import create_agent
from langchain_core.callbacks.base import BaseCallbackHandler
from langchain_core.tools import tool
from langchain_openai import ChatOpenAI
from langgraph.checkpoint.memory import InMemorySaver


EVENT_SIGNING_KEY = os.environ["TRACE_SIGNING_KEY"].encode()


class MemoryAuditCallback(BaseCallbackHandler):
    def on_tool_start(self, serialized, input_str, **kwargs):
        event = {
            "ts": int(time.time()),
            "event_type": "memory_tool_start",
            "tool": serialized.get("name", "unknown"),
            "input_preview": str(input_str)[:200],
        }
        payload = json.dumps(event, sort_keys=True).encode()
        event["sig"] = hmac.new(EVENT_SIGNING_KEY, payload, sha256).hexdigest()
        emit_to_log_sink(event)


def emit_to_log_sink(event: dict) -> None:
    # Replace with CloudWatch Logs, Firehose, or SIEM sink integration.
    print(json.dumps(event))


def build_persistable_record(candidate: dict) -> dict:
    required = {"session_id", "namespace", "source", "claim", "confidence", "evidence_uri"}
    missing = required.difference(candidate)
    if missing:
        raise ValueError(f"schema_reject:missing_fields:{sorted(missing)}")

    if candidate["source"] not in {"crm", "ticketing", "policy_kb", "human_reviewer"}:
        raise ValueError("policy_reject:untrusted_source")

    if float(candidate["confidence"]) < 0.72:
        raise ValueError("policy_reject:low_confidence")

    if str(candidate["evidence_uri"]).startswith("http://"):
        raise ValueError("policy_reject:insecure_evidence_uri")

    candidate["created_at"] = datetime.now(timezone.utc).isoformat()
    return candidate


def put_memory_record(record: dict) -> None:
    MEMORY_STORE.append(record)


MEMORY_STORE: list[dict] = []
TRUSTED_FACTS = {
    "policy:retention_days=30": "verified",
    "policy:refund_window=14": "verified",
}


def validate_claim(claim: str) -> str:
    normalized = " ".join(claim.lower().split())
    return TRUSTED_FACTS.get(normalized, "uncertain")


@tool
def validator_agent_tool(claim: str) -> str:
    # Replace with the validator agent tool from section 3 for production.
    return validate_claim(claim)


llm = ChatOpenAI(model="gpt-4o")


@tool
def ingest_memory_candidate(candidate_json: str) -> str:
    try:
        candidate = json.loads(candidate_json)
    except json.JSONDecodeError:
        return "memory_write_rejected:invalid_json"

    verdict = validate_claim(candidate.get("claim", ""))
    if verdict != "verified":
        return "memory_write_rejected:unverified_claim"

    record = build_persistable_record(candidate)
    put_memory_record(record)
    return "memory_write_accepted"


orchestrator = create_agent(
    llm,
    tools=[validator_agent_tool, ingest_memory_candidate],
    system_prompt="Validate first, then persist only trusted memory updates.",
    checkpointer=InMemorySaver(),
)

response = orchestrator.invoke(
    {
        "messages": [
            {
                "role": "user",
                "content": "Record the updated policy only if validation confirms source trust.",
            }
        ]
    },
    config={
        "configurable": {"thread_id": "session-memory-001"},
        "callbacks": [MemoryAuditCallback()],
    },
)
print(response)
```

---

## Quick Setup and Dependencies

Install recommended packages:

```bash
python -m pip install "langchain==1.2.15" "langgraph==1.1.9" "langchain-openai==1.2.0" pydantic boto3
```

AWS prerequisites:
- Use Python 3.10 or newer for the pinned dependency set.
- Create a DynamoDB table for memory records with partition/sort keys and point-in-time recovery enabled.
- Enable CloudWatch Logs for agent telemetry and configure EventBridge rules for poisoning detection events.
- Enable S3 versioning or Object Lock for lineage and forensic retention.

Validation checks:

```bash
# Python syntax check for local snippets.
python -m py_compile your_agent_memory_controls.py

# Validate CloudFormation YAML.
aws cloudformation validate-template --template-body file://memory-rollback.yaml

# Terraform format and validation for HCL snippet adaptation.
terraform fmt -check && terraform validate
```

Note: keep write-capable memory tools isolated from general retrieval tools, and issue distinct IAM roles per agent runtime component.
