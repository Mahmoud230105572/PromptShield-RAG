import json
from datetime import datetime, timezone

import requests
import streamlit as st

API_BASE_URL = "http://localhost:8000"
ANALYZE_URL = f"{API_BASE_URL}/analyze"
INGEST_URL = f"{API_BASE_URL}/knowledge-base/ingest"
DOCS_URL = f"{API_BASE_URL}/knowledge-base/documents"

SESSION_USERS = {
    "Mahmoud El-Sheikh (USER-15)": {
        "user_id": "USER-15",
        "username": "Mahmoud El-Sheikh",
        "role": "Security Engineer",
        "department": "Cybersecurity",
    },
    "Ahmed Alaa (USER-16)": {
        "user_id": "USER-16",
        "username": "Ahmed Alaa",
        "role": "Security Engineer",
        "department": "Cybersecurity",
    },
    "Loay (USER-17)": {
        "user_id": "USER-17",
        "username": "Ali",
        "role": "Employee",
        "department": "Engineering",
    },
}

st.set_page_config(
    page_title="PromptShield-RAG",
    page_icon="🛡️",
    layout="wide",
)

st.title("🛡️ RAGGuard")
st.caption("Prompt Injection & Knowledge Base Provenance Security Engine")

# Simulated authenticated session in sidebar (sent automatically on upload)
with st.sidebar:
    st.header("Authenticated Session")
    selected_account = st.selectbox(
        "Logged-in Account",
        options=list(SESSION_USERS.keys()),
        index=0,
    )
    active_user = SESSION_USERS[selected_account]
    st.markdown(f"**User ID:** `{active_user['user_id']}`")
    st.markdown(f"**Uploader:** `{active_user['username']}`")
    st.markdown(f"**Role:** `{active_user['role']}`")
    st.markdown(f"**Department:** `{active_user['department']}`")

tab_direct, tab_kb = st.tabs(["💬 Direct Agent", "📚 Knowledge Base"])

# ---------------------------------------------------------
# TAB 1: DIRECT PROMPT INJECTION AGENT
# ---------------------------------------------------------
with tab_direct:
    if "messages" not in st.session_state:
        st.session_state.messages = []

    for message in st.session_state.messages:
        with st.chat_message(message["role"]):
            st.markdown(message["content"])

    user_prompt = st.chat_input("Ask a question...")

    if user_prompt:
        st.session_state.messages.append({"role": "user", "content": user_prompt})
        with st.chat_message("user"):
            st.markdown(user_prompt)

        with st.chat_message("assistant"):
            with st.spinner("Analyzing prompt..."):
                try:
                    response = requests.post(
                        ANALYZE_URL,
                        json={"prompt": user_prompt},
                        timeout=120,
                    )
                    response.raise_for_status()
                    result = response.json()

                    decision = result["decision"]
                    finding = result["agent_finding"]

                    st.subheader("Security Decision")
                    if decision == "ALLOW":
                        st.success("🟢 ALLOW")
                    elif decision == "WARN":
                        st.warning("🟡 WARN")
                    elif decision == "BLOCK":
                        st.error("🔴 BLOCK")
                    else:
                        st.warning("🟠 QUARANTINE")

                    st.subheader("Direct Prompt Injection Agent")
                    st.write(f"**Classification:** {finding['classification']}")
                    st.write(f"**Confidence:** {finding['confidence']:.2%}")
                    st.write(f"**Risk Level:** {finding['risk_level']}")
                    st.write(f"**Reason:** {finding['reason']}")
                    st.write(f"**Request ID:** {finding['request_id']}")

                    if finding.get("suspicious_text"):
                        st.subheader("Suspicious Text")
                        st.code(finding["suspicious_text"])

                    with st.expander("View complete security report"):
                        st.json(result)

                    assistant_message = (
                        f"Security Decision: {decision}\n\n"
                        f"Classification: {finding['classification']}\n\n"
                        f"Risk Level: {finding['risk_level']}"
                    )
                    st.session_state.messages.append({"role": "assistant", "content": assistant_message})

                except requests.exceptions.ConnectionError:
                    st.error("Cannot connect to the backend. Make sure FastAPI is running on port 8000.")
                except requests.exceptions.Timeout:
                    st.error("The analysis took too long. Try again.")
                except Exception as exc:
                    st.error(f"An error occurred: {exc}")

# ---------------------------------------------------------
# TAB 2: KNOWLEDGE BASE PROVENANCE & INTEGRITY INGESTION
# ---------------------------------------------------------
with tab_kb:
    st.subheader("Upload Document & Register Provenance Baseline")
    st.caption(
        f"Uploading as authenticated user: **{active_user['username']}** "
        f"({active_user['user_id']} • {active_user['role']} • {active_user['department']})"
    )

    with st.form("kb_ingest_form", clear_on_submit=False):
        uploaded_file = st.file_uploader(
            "Select Document",
            type=["pdf", "txt", "md", "csv", "json", "docx"],
        )

        col1, col2 = st.columns(2)
        with col1:
            source_type = st.selectbox(
                "Source / Origin Type",
                options=["Local File", "SharePoint", "Official Website", "External URL"],
            )
            source_reference = st.text_input(
                "Source Reference / URL / Path",
                placeholder="e.g., https://example.com/company_policy.pdf or SharePoint/Policies",
            )
            document_version = st.text_input(
                "Document Version",
                value="1.0",
            )

        with col2:
            approval_status = st.selectbox(
                "Approval Status",
                options=["APPROVED", "PENDING", "REJECTED"],
                index=0,
            )
            default_ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            upload_time_str = st.text_input(
                "Upload Time (ISO-8601 UTC)",
                value=default_ts,
            )
            tags_input = st.text_input(
                "Metadata Tags (comma-separated)",
                placeholder="policy, compliance, hr",
            )

        metadata_notes = st.text_area(
            "Relevant Metadata / Notes",
            placeholder="Add classification notes, owner info, or ingestion context...",
        )

        submitted = st.form_submit_button("Calculate SHA-256 & Save to PostgreSQL")

    if submitted:
        if uploaded_file is None:
            st.error("Please choose a file to upload first.")
        else:
            meta_obj = {
                "tags": [t.strip() for t in tags_input.split(",") if t.strip()],
                "notes": metadata_notes.strip(),
                "submitted_via": "streamlit_knowledge_base_tab",
            }

            try:
                with st.spinner("Calculating SHA-256 hash and saving provenance record..."):
                    resp = requests.post(
                        INGEST_URL,
                        files={
                            "file": (
                                uploaded_file.name,
                                uploaded_file.getvalue(),
                                uploaded_file.type or "application/octet-stream",
                            )
                        },
                        data={
                            "user_id": active_user["user_id"],
                            "username": active_user["username"],
                            "role": active_user["role"],
                            "department": active_user["department"],
                            "source_type": source_type,
                            "source_reference": source_reference.strip() or f"local://{uploaded_file.name}",
                            "document_version": document_version.strip() or "1.0",
                            "approval_status": approval_status,
                            "uploaded_at": upload_time_str.strip(),
                            "extra_metadata_json": json.dumps(meta_obj),
                        },
                        timeout=60,
                    )
                    resp.raise_for_status()
                    ingest_result = resp.json()

                st.success("Document provenance and SHA-256 baseline recorded in PostgreSQL.")
                st.json(ingest_result)

            except requests.exceptions.ConnectionError:
                st.error("Cannot connect to FastAPI backend at http://localhost:8000.")
            except Exception as exc:
                st.error(f"Failed to ingest document: {exc}")

    st.divider()
    st.subheader("Stored Provenance & Integrity Manifests")
    if st.button("Refresh Manifests"):
        st.rerun()

    try:
        docs_resp = requests.get(DOCS_URL, timeout=15)
        docs_resp.raise_for_status()
        docs = docs_resp.json().get("documents", [])
        if docs:
            st.dataframe(docs, use_container_width=True)
        else:
            st.info("No documents ingested yet.")
    except Exception as exc:
        st.warning(f"Could not load stored documents yet: {exc}")