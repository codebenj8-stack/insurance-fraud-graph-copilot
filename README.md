# Motor Insurance Fraud Graph & Investigator Copilot

A Python + Neo4j graph fraud detection engine and **Amazon Bedrock (Claude Sonnet 4.5)** investigator copilot designed for regulated UK motor insurance environments.

## Architecture & Design Principles
- **Graph Data Model (`Neo4j` + `Cypher`):** Models policyholders, claims, repair garages, phone numbers, and payout IBANs to surface multi-hop "crash-for-cash" fraud rings invisible in tabular databases.
- **Grounded LLM Copilot (`Amazon Bedrock` + Deterministic Fallback):** Translates deterministic graph traversal signals into plain-English Special Investigations Unit (SIU) caseworker notes using Claude Sonnet 4.5 on Amazon Bedrock, with a graceful deterministic fallback for zero-downtime resilience.
- **FCA & UK GDPR Compliance by Design:** Masks sensitive PII/bank identifiers in investigator outputs (`+447****0412`, `GB29****6819`), logs auditable graph paths, and enforces a strict `requires_human_review` flag rather than autonomous claim rejection.
- **Workflow Integration Ready:** Outputs validated `Pydantic` JSON payloads designed to plug directly into **n8n** webhooks or investigator casework tools.

## Quickstart
1. Spin up a free **Neo4j AuraDB** instance (or run Neo4j locally via Docker).
2. Add `NEO4J_URI`, `NEO4J_USER`, `NEO4J_PASSWORD`, and AWS credentials (`AWS_REGION`, `BEDROCK_MODEL_ID`) to a `.env` file.
3. Run `pip install -r requirements.txt && python fraud_detector.py`.

## Live Execution Outputs

### 1. Primary Mode: Grounded Caseworker Summary (Amazon Bedrock — Claude Sonnet 4.5)
> **SIU Caseworker Note – CLM-8801 (Risk Score: 100)**
>
> Claim CLM-8801 exhibits multiple high-severity fraud indicators requiring immediate investigation. Claimant Liam Murphy shares phone contact +447****0412 with a distinct claimant across CLM-8802, while claimant Sophie Patel shares payout account GB29****6819 with a distinct claimant across CLM-8803. Additionally, three claims (CLM-8801, CLM-8802, CLM-8803) involving Murphy and Patel were routed to the same repair facility, Mersey Rapid Repairs Ltd, within a 10-day window. **Human SIU review is required and automated payout is held** pending verification of vehicle telematics, dashcam metadata, and audit of repair invoices for duplicate part serials.

### 2. Resilience Mode: Deterministic Template Fallback (When LLM API is Unavailable)
> SIU Alert for Claim CLM-8801 (Risk Score: 100/100): Graph traversal identified 3 corroborating fraud indicators—Multiple motor claims (3 total) routed to 'Mersey Rapid Repairs Ltd' within 10 days.; Distinct claimants share HAS_PHONE (+447****0412) across claims ['CLM-8802'].; Distinct claimants share PAYOUT_TO (GB29****6819) across claims ['CLM-8803']. In accordance with FCA Consumer Duty governance, automated payout is held pending mandatory human investigator review.

### 3. Auditable Investigator Brief (Structured JSON Payload)
```json
{
  "audit_timestamp": "2026-12-02T23:16:45.318461+00:00",
  "target_claim_id": "CLM-8801",
  "risk_score": 100,
  "requires_human_review": true,
  "signals": [
    {
      "signal_type": "SUSPICIOUS_GARAGE_CLUSTER",
      "severity": "MEDIUM",
      "shared_entity": "Mersey Rapid Repairs Ltd",
      "connected_claims": ["CLM-8801", "CLM-8802", "CLM-8803"],
      "involved_claimants": ["Liam Murphy", "Sophie Patel"],
      "evidence_summary": "Multiple motor claims (3 total) routed to 'Mersey Rapid Repairs Ltd' within 10 days."
    },
    {
      "signal_type": "SHARED_HAS_PHONE_LINK",
      "severity": "HIGH",
      "shared_entity": "+447****0412",
      "connected_claims": ["CLM-8801", "CLM-8802"],
      "involved_claimants": ["Liam Murphy"],
      "evidence_summary": "Distinct claimants share HAS_PHONE (+447****0412) across claims ['CLM-8802']."
    },
    {
      "signal_type": "SHARED_PAYOUT_TO_LINK",
      "severity": "HIGH",
      "shared_entity": "GB29****6819",
      "connected_claims": ["CLM-8801", "CLM-8803"],
      "involved_claimants": ["Sophie Patel"],
      "evidence_summary": "Distinct claimants share PAYOUT_TO (GB29****6819) across claims ['CLM-8803']."
    }
  ],
  "recommended_next_steps": [
    "Hold automated payout pending Special Investigations Unit (SIU) review.",
    "Verify vehicle telematics and dashcam metadata for linked claims.",
    "Audit repair invoices from Mersey Rapid Repairs Ltd for duplicate part serials."
  ]
}
```
