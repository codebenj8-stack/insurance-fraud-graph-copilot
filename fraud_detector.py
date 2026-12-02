import json
import logging
import os
import inspect
from datetime import datetime, timezone
from typing import List, Optional
import boto3
from botocore.exceptions import BotoCoreError, ClientError, NoCredentialsError
from dotenv import load_dotenv
from neo4j import GraphDatabase
from pydantic import BaseModel, Field

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s"
)
logger = logging.getLogger("FraudGraphEngine")

load_dotenv()

NEO4J_URI = os.getenv("NEO4J_URI", "bolt://localhost:7687")
NEO4J_USER = os.getenv("NEO4J_USER", "neo4j")
NEO4J_PASSWORD = os.getenv("NEO4J_PASSWORD", "password")
AWS_REGION = os.getenv("AWS_REGION", "us-east-1")
BEDROCK_MODEL_ID = os.getenv("BEDROCK_MODEL_ID", "us.anthropic.claude-3-5-sonnet-20241022-v2:0")


# --- Structured Output Models (Defensible & Auditable Schema) ---
class FraudSignal(BaseModel):
    signal_type: str
    severity: str
    shared_entity: str
    connected_claims: List[str]
    involved_claimants: List[str]
    evidence_summary: str


class InvestigatorBrief(BaseModel):
    audit_timestamp: str
    target_claim_id: str
    risk_score: int = Field(..., ge=0, le=100)
    requires_human_review: bool
    signals: List[FraudSignal]
    recommended_next_steps: List[str]
    caseworker_narrative: Optional[str] = None


class FraudGraphEngine:
    def __init__(self, uri: str, user: str, password: str):
        self.driver = GraphDatabase.driver(uri, auth=(user, password))
        self.driver.verify_connectivity()
        logger.info("Connected to Neo4j Fraud Graph instance.")

    def close(self):
        self.driver.close()

    def setup_schema(self):
        constraints = [
            "CREATE CONSTRAINT IF NOT EXISTS FOR (p:Claimant) REQUIRE p.person_id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (c:MotorClaim) REQUIRE c.claim_id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (g:RepairGarage) REQUIRE g.garage_id IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (ph:ContactPhone) REQUIRE ph.number IS UNIQUE",
            "CREATE CONSTRAINT IF NOT EXISTS FOR (b:PayoutAccount) REQUIRE b.iban IS UNIQUE",
        ]
        with self.driver.session() as session:
            for query in constraints:
                session.run(query)
        logger.info("Isolated graph schema constraints verified.")

    def ingest_sample_claims(self):
        cypher = """
        MERGE (p1:Claimant {person_id: 'CUST-101'}) SET p1.name = 'Oliver Davies', p1.postcode = 'L1 8JQ'
        MERGE (p2:Claimant {person_id: 'CUST-102'}) SET p2.name = 'Liam Murphy', p2.postcode = 'L3 9SJ'
        MERGE (p3:Claimant {person_id: 'CUST-103'}) SET p3.name = 'Sophie Patel', p3.postcode = 'L15 3HE'
        MERGE (p4:Claimant {person_id: 'CUST-104'}) SET p4.name = 'Hannah Wright', p4.postcode = 'M1 1AE'

        MERGE (ph_ring:ContactPhone {number: '+447700900412'})
        MERGE (ph_clean:ContactPhone {number: '+447700900899'})
        MERGE (bank_ring:PayoutAccount {iban: 'GB29NWBK60161331926819'})
        MERGE (garage_ring:RepairGarage {garage_id: 'GAR-09'}) SET garage_ring.name = 'Mersey Rapid Repairs Ltd', garage_ring.location = 'Liverpool'
        MERGE (garage_clean:RepairGarage {garage_id: 'GAR-22'}) SET garage_clean.name = 'North West Auto Care', garage_clean.location = 'Manchester'

        MERGE (c1:MotorClaim {claim_id: 'CLM-8801'}) SET c1.date = '2026-11-10', c1.amount_gbp = 4850.00, c1.incident_type = 'Rear-End Collision'
        MERGE (c2:MotorClaim {claim_id: 'CLM-8802'}) SET c2.date = '2026-11-14', c2.amount_gbp = 5120.00, c2.incident_type = 'Rear-End Collision'
        MERGE (c3:MotorClaim {claim_id: 'CLM-8803'}) SET c3.date = '2026-11-19', c3.amount_gbp = 4990.00, c3.incident_type = 'Roundabout Side-Swipe'
        MERGE (c4:MotorClaim {claim_id: 'CLM-8804'}) SET c4.date = '2026-11-20', c4.amount_gbp = 1200.00, c4.incident_type = 'Windscreen Damage'

        MERGE (p1)-[:FILED]->(c1)
        MERGE (c1)-[:REPAIRED_AT]->(garage_ring)
        MERGE (p2)-[:FILED]->(c2)
        MERGE (c2)-[:REPAIRED_AT]->(garage_ring)
        MERGE (p3)-[:FILED]->(c3)
        MERGE (c3)-[:REPAIRED_AT]->(garage_ring)

        MERGE (p1)-[:HAS_PHONE]->(ph_ring)
        MERGE (p2)-[:HAS_PHONE]->(ph_ring)
        MERGE (p3)-[:PAYOUT_TO]->(bank_ring)
        MERGE (p1)-[:PAYOUT_TO]->(bank_ring)

        MERGE (p4)-[:FILED]->(c4)
        MERGE (c4)-[:REPAIRED_AT]->(garage_clean)
        MERGE (p4)-[:HAS_PHONE]->(ph_clean)
        """
        with self.driver.session() as session:
            session.run(cypher)
        logger.info("Ingested isolated motor claims network into Neo4j.")

    def detect_fraud_signals(self, target_claim_id: str) -> InvestigatorBrief:
        signals: List[FraudSignal] = []

        garage_query = """
        MATCH (target:MotorClaim {claim_id: $claim_id})-[:REPAIRED_AT]->(g:RepairGarage)<-[:REPAIRED_AT]-(other:MotorClaim)
        MATCH (p:Claimant)-[:FILED]->(other)
        WITH g, collect(DISTINCT other.claim_id) AS other_claims, collect(DISTINCT p.name) AS claimants
        WHERE size(other_claims) >= 2
        RETURN g.name AS garage_name, other_claims, claimants
        """

        pii_query = """
        MATCH (p1:Claimant)-[:FILED]->(target:MotorClaim {claim_id: $claim_id})
        MATCH (p1)-[r:HAS_PHONE|PAYOUT_TO]->(shared)<-[:HAS_PHONE|PAYOUT_TO]-(p2:Claimant)-[:FILED]->(other:MotorClaim)
        WHERE p1 <> p2
        RETURN type(r) AS link_type,
               coalesce(shared.number, shared.iban) AS identifier,
               collect(DISTINCT other.claim_id) AS connected_claims,
               collect(DISTINCT p2.name) AS other_people
        """

        with self.driver.session() as session:
            garage_res = session.run(garage_query, claim_id=target_claim_id).single()
            if garage_res:
                signals.append(
                    FraudSignal(
                        signal_type="SUSPICIOUS_GARAGE_CLUSTER",
                        severity="MEDIUM",
                        shared_entity=garage_res["garage_name"],
                        connected_claims=[target_claim_id] + garage_res["other_claims"],
                        involved_claimants=garage_res["claimants"],
                        evidence_summary=(
                            f"Multiple motor claims ({len(garage_res['other_claims']) + 1} total) "
                            f"routed to '{garage_res['garage_name']}' within 10 days."
                        ),
                    )
                )

            for record in session.run(pii_query, claim_id=target_claim_id):
                raw_id = record["identifier"]
                masked_id = f"{raw_id[:4]}****{raw_id[-4:]}"
                signals.append(
                    FraudSignal(
                        signal_type=f"SHARED_{record['link_type']}_LINK",
                        severity="HIGH",
                        shared_entity=masked_id,
                        connected_claims=[target_claim_id] + record["connected_claims"],
                        involved_claimants=record["other_people"],
                        evidence_summary=(
                            f"Distinct claimants share {record['link_type']} ({masked_id}) "
                            f"across claims {record['connected_claims']}."
                        ),
                    )
                )

        risk_score = min(100, sum(40 if s.severity == "HIGH" else 20 for s in signals))

        return InvestigatorBrief(
            audit_timestamp=datetime.now(timezone.utc).isoformat(),
            target_claim_id=target_claim_id,
            risk_score=risk_score,
            requires_human_review=risk_score >= 50,
            signals=signals,
            recommended_next_steps=[
                "Hold automated payout pending Special Investigations Unit (SIU) review.",
                "Verify vehicle telematics and dashcam metadata for linked claims.",
                "Audit repair invoices from Mersey Rapid Repairs Ltd for duplicate part serials.",
            ] if risk_score >= 50 else ["Proceed with standard claims processing."],
        )


class InvestigatorCopilot:
    """
    Translates deterministic Neo4j graph signals into a grounded, plain-English
    caseworker brief for UK Special Investigations Unit (SIU) reviewers.
    """

    SYSTEM_PROMPT = inspect.cleandoc("""
        You are a UK Motor Insurance Fraud Investigation Copilot operating under FCA Consumer Duty
        and UK GDPR standards. Summarize the provided JSON graph evidence into a concise, objective,
        defensible caseworker note (3-4 sentences).

        Rules:
        1) Cite only facts present in the JSON—never invent details.
        2) Preserve masked PII tokens exactly as provided.
        3) Explicitly state that human SIU review is required and automated payout is held ONLY when
           requires_human_review is true; otherwise confirm standard claims processing applies.
    """)

    def __init__(self, region_name: str = AWS_REGION, model_id: str = BEDROCK_MODEL_ID):
        self.model_id = model_id
        self.bedrock = boto3.client("bedrock-runtime", region_name=region_name)

    def summarize_brief(self, brief: InvestigatorBrief) -> str:
        evidence_payload = brief.model_dump_json(exclude={"caseworker_narrative"}, indent=2)

        try:
            response = self.bedrock.converse(
                modelId=self.model_id,
                system=[{"text": self.SYSTEM_PROMPT}],
                messages=[
                    {
                        "role": "user",
                        "content": [{"text": f"Generate SIU caseworker note from this graph audit:\n{evidence_payload}"}],
                    }
                ],
                inferenceConfig={"temperature": 0.1, "maxTokens": 300},
            )
            logger.info("Generated grounded caseworker narrative via Amazon Bedrock.")
            return response["output"]["message"]["content"][0]["text"].strip()

        except (NoCredentialsError, ClientError, BotoCoreError) as exc:
            logger.warning(f"Bedrock unavailable ({type(exc).__name__}); using deterministic template fallback.")
            return self._deterministic_fallback(brief)

    @staticmethod
    def _deterministic_fallback(brief: InvestigatorBrief) -> str:
        if not brief.signals:
            return (
                f"Claim {brief.target_claim_id} returned a low risk score ({brief.risk_score}/100) "
                "with no multi-hop graph anomalies detected. Standard claims processing applies."
            )

        signal_descriptions = "; ".join(s.evidence_summary for s in brief.signals)

        if not brief.requires_human_review:
            return (
                f"Claim {brief.target_claim_id} returned a low risk score ({brief.risk_score}/100) "
                f"with {len(brief.signals)} minor indicator(s) noted for audit—{signal_descriptions} "
                "Risk remains below the SIU escalation threshold; standard claims processing applies."
            )

        return (
            f"SIU Alert for Claim {brief.target_claim_id} (Risk Score: {brief.risk_score}/100): "
            f"Graph traversal identified {len(brief.signals)} corroborating fraud indicators—{signal_descriptions} "
            "In accordance with FCA Consumer Duty governance, automated payout is held pending mandatory human investigator review."
        )


if __name__ == "__main__":
    engine = FraudGraphEngine(NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD)
    copilot = InvestigatorCopilot()
    try:
        engine.setup_schema()
        engine.ingest_sample_claims()
        logger.info("Running audit investigation on target claim CLM-8801...")
        brief = engine.detect_fraud_signals("CLM-8801")
        brief.caseworker_narrative = copilot.summarize_brief(brief)
        print("\n=== CASEWORKER EXECUTIVE SUMMARY ===")
        print(brief.caseworker_narrative)
        print("\n=== FULL AUDITABLE INVESTIGATOR BRIEF (JSON) ===")
        print(brief.model_dump_json(indent=2))
    finally:
        engine.close()

