
from fastapi import FastAPI
from pydantic import BaseModel

from direct_agent.direct import analyze_prompt
from integration.engine import evaluate_security


app = FastAPI(
    title="PromptShield-RAG API",
    description="Prompt Injection Security API",
    version="0.1.0"
)


class PromptRequest(BaseModel):
    prompt: str


@app.get("/")
def home():
    return {
        "message": "RAGGuard API is running"
    }


@app.post("/analyze")
def analyze(request: PromptRequest):

    # Step 1: Analyze the user's prompt
    finding = analyze_prompt(request.prompt)

    # Step 2: Send finding to security engine
    security_result = evaluate_security(finding)

    # Step 3: Return the complete result
    return security_result
