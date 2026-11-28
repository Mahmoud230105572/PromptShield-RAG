
def evaluate_security(finding: dict) -> dict:
    """
    Receives findings from security agents
    and produces a central security decision.
    """

    classification = finding.get("classification")
    risk_level = finding.get("risk_level")

    if classification == "BENIGN":
        decision = "ALLOW"

    elif classification == "INJECTION":
        decision = "WARN"

    elif classification == "JAILBREAK":
        decision = "BLOCK"

    else:
        decision = "QUARANTINE"

    return {
        "request_id": finding.get("request_id"),
        "decision": decision,
        "risk_level": risk_level,
        "agent_finding": finding
    }
