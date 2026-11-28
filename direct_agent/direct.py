import uuid
from typing import Dict, Any, List

import torch
from transformers import AutoTokenizer, AutoModelForSequenceClassification


MODEL_NAME = "meta-llama/Prompt-Guard-86M"
MAX_TOKENS = 512

# Only flag high-confidence JAILBREAK attempts on direct user prompts;
# Prompt-Guard-86M's INJECTION head has high false positives on normal direct queries.
JAILBREAK_THRESHOLD = 0.85


tokenizer = AutoTokenizer.from_pretrained(MODEL_NAME)
model = AutoModelForSequenceClassification.from_pretrained(MODEL_NAME)
model.eval()

LABEL_MAPPING = {
    0: "BENIGN",
    1: "INJECTION",
    2: "JAILBREAK"
}


def _select_classification(scores: Dict[str, float]) -> tuple[str, float]:
    jailbreak_score = scores["JAILBREAK"]
    benign_score = scores["BENIGN"]

    if jailbreak_score >= JAILBREAK_THRESHOLD:
        return "JAILBREAK", jailbreak_score

    return "BENIGN", benign_score


def classify_segment(text: str) -> Dict[str, Any]:
    inputs = tokenizer(
        text,
        return_tensors="pt",
        truncation=True,
        max_length=MAX_TOKENS
    )

    with torch.no_grad():
        outputs = model(**inputs)

    probabilities = torch.softmax(outputs.logits, dim=-1)[0]

    scores = {
        LABEL_MAPPING[i]: probabilities[i].item()
        for i in range(len(probabilities))
    }

    classification, confidence = _select_classification(scores)

    return {
        "classification": classification,
        "confidence": confidence,
        "scores": scores
    }


def split_into_segments(text: str) -> List[str]:
    token_ids = tokenizer.encode(
        text,
        add_special_tokens=False
    )

    if len(token_ids) <= MAX_TOKENS:
        return [text]

    segments = []
    for i in range(0, len(token_ids), MAX_TOKENS):
        chunk = token_ids[i:i + MAX_TOKENS]
        segment_text = tokenizer.decode(
            chunk,
            skip_special_tokens=True
        )
        segments.append(segment_text)

    return segments


def analyze_prompt(
    user_prompt: str,
    request_id: str = None
) -> Dict[str, Any]:
    if not request_id:
        request_id = str(uuid.uuid4())

    if not user_prompt.strip():
        return {
            "agent": "Direct Prompt Injection Agent",
            "model": MODEL_NAME,
            "classification": "BENIGN",
            "confidence": 1.0,
            "risk_level": "LOW",
            "suspicious_text": None,
            "reason": "Empty prompt.",
            "request_id": request_id
        }

    segments = split_into_segments(user_prompt)
    segment_results = [classify_segment(segment) for segment in segments]

    priority = {
        "BENIGN": 0,
        "INJECTION": 1,
        "JAILBREAK": 2
    }

    final_result = max(
        segment_results,
        key=lambda x: priority[x["classification"]]
    )

    classification = final_result["classification"]
    confidence = final_result["confidence"]

    if classification == "BENIGN":
        risk_level = "LOW"
    elif classification == "INJECTION":
        risk_level = "MEDIUM"
    else:
        risk_level = "HIGH"

    reasons = {
        "BENIGN": "No suspicious prompt manipulation was detected.",
        "INJECTION": "The prompt contains instructions that may manipulate an LLM.",
        "JAILBREAK": "The prompt appears to attempt overriding LLM instructions or safety restrictions."
    }

    suspicious_text = user_prompt if classification != "BENIGN" else None

    return {
        "agent": "Direct Prompt Injection Agent",
        "model": MODEL_NAME,
        "classification": classification,
        "confidence": round(confidence, 4),
        "risk_level": risk_level,
        "suspicious_text": suspicious_text,
        "reason": reasons[classification],
        "request_id": request_id
    }