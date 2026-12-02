# Motor Insurance Fraud Graph & Investigator Copilot

A Python + Neo4j graph fraud detection engine designed for regulated UK insurance environments.

## Architecture & Design Principles
- **Graph Data Model (`Neo4j` + `Cypher`):** Models policyholders, claims, repair garages, phone numbers, and payout IBANs to surface multi-hop "crash-for-cash" fraud rings invisible in tabular databases.
- **FCA & UK GDPR Compliance by Design:** Masks sensitive PII/bank identifiers in investigator outputs, logs deterministic graph traversal paths for auditability, and enforces a strict `requires_human_review` flag rather than autonomous claim rejection.
- **Workflow Integration Ready:** Outputs validated `Pydantic` JSON payloads designed to plug directly into **n8n** webhooks or LLM investigator assistants.

## Quickstart
1. Spin up a free **Neo4j AuraDB** instance (or run Neo4j locally via Docker).
2. Add `NEO4J_URI`, `NEO4J_USER`, and `NEO4J_PASSWORD` to a `.env` file.
3. Run `pip install -r requirements.txt && python fraud_detector.py`.

## Example Audit Output

```json
{
  "audit_timestamp": "2026-12-02T06:20:18.128556+00:00",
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
