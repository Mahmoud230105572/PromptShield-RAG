from typing import Any, Dict, List, Union

RISK_SEVERITY = {
    "LOW": 0,
    "MEDIUM": 1,
    "HIGH": 2,
}


def _single_finding_decision(finding: Dict[str, Any]) -> str:
    """Map any agent finding strictly to ALLOW or BLOCK (fail-closed)."""
    classification = finding.get("classification")
    integrity = finding.get("integrity") or {}
    integrity_status = integrity.get("status")
    approval_status = finding.get("approval_status")

    # Direct Injection Agent checks
    if classification is not None:
        return "ALLOW" if classification == "BENIGN" else "BLOCK"

    # Provenance & Integrity Agent checks
    if integrity_status is not None:
        if integrity_status != "VERIFIED":
            return "BLOCK"
        if approval_status and approval_status != "APPROVED":
            return "BLOCK"
        return "ALLOW"

    # Fail closed on unknown finding payloads
    return "BLOCK"


def evaluate_security(findings: Union[Dict[str, Any], List[Dict[str, Any]]]) -> Dict[str, Any]:
    """Combine one or more security agent findings into ALLOW or BLOCK."""
    finding_list = findings if isinstance(findings, list) else [findings]
    if not finding_list:
        return {
            "request_id": None,
            "decision": "BLOCK",
            "risk_level": "HIGH",
            "agent_finding": {},
            "findings": [],
        }

    decisions = [_single_finding_decision(f) for f in finding_list]
    final_decision = "BLOCK" if "BLOCK" in decisions else "ALLOW"

    risk_levels = [str(f.get("risk_level") or "LOW").upper() for f in finding_list]
    final_risk = max(risk_levels, key=lambda r: RISK_SEVERITY.get(r, 2))

    primary = finding_list[0]
    return {
        "request_id": primary.get("request_id"),
        "decision": final_decision,
        "risk_level": final_risk,
        "agent_finding": primary,
        "findings": finding_list,
    }