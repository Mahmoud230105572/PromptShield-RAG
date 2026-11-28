
import streamlit as st
import requests


API_URL = "http://localhost:8000/analyze"


st.set_page_config(
    page_title="Direct agent",
    page_icon="🛡️",
    layout="wide"
)


st.title("🛡️ Direct agent")
st.caption("Prompt Injection & RAG Security Engine")


# Chat history
if "messages" not in st.session_state:
    st.session_state.messages = []


# Display previous messages
for message in st.session_state.messages:

    with st.chat_message(message["role"]):
        st.markdown(message["content"])


# Chat input
user_prompt = st.chat_input("Ask a question...")


if user_prompt:

    # Display user message
    st.session_state.messages.append({
        "role": "user",
        "content": user_prompt
    })

    with st.chat_message("user"):
        st.markdown(user_prompt)

    # Send prompt to backend
    with st.chat_message("assistant"):

        with st.spinner("Analyzing prompt..."):

            try:

                response = requests.post(
                    API_URL,
                    json={"prompt": user_prompt},
                    timeout=120
                )

                response.raise_for_status()

                result = response.json()

                decision = result["decision"]
                finding = result["agent_finding"]

                # Display security decision
                st.subheader("Security Decision")

                if decision == "ALLOW":
                    st.success("🟢 ALLOW")

                elif decision == "WARN":
                    st.warning("🟡 WARN")

                elif decision == "BLOCK":
                    st.error("🔴 BLOCK")

                else:
                    st.warning("🟠 QUARANTINE")

                # Display agent findings
                st.subheader("Direct Prompt Injection Agent")

                st.write(
                    f"**Classification:** "
                    f"{finding['classification']}"
                )

                st.write(
                    f"**Confidence:** "
                    f"{finding['confidence']:.2%}"
                )

                st.write(
                    f"**Risk Level:** "
                    f"{finding['risk_level']}"
                )

                st.write(
                    f"**Reason:** "
                    f"{finding['reason']}"
                )

                st.write(
                    f"**Request ID:** "
                    f"{finding['request_id']}"
                )

                if finding["suspicious_text"]:

                    st.subheader("Suspicious Text")

                    st.code(
                        finding["suspicious_text"]
                    )

                # Display complete JSON result
                with st.expander("View complete security report"):

                    st.json(result)

                # Placeholder for RAG
                if decision == "ALLOW":

                    st.info(
                        "Prompt passed security analysis. "
                        "RAG response generation will be "
                        "connected in the next development stage."
                    )

                else:

                    st.warning(
                        "The prompt was flagged by "
                        "PromptShield-RAG."
                    )

                assistant_message = (
                    f"Security Decision: {decision}\n\n"
                    f"Classification: "
                    f"{finding['classification']}\n\n"
                    f"Risk Level: {finding['risk_level']}"
                )

                st.session_state.messages.append({
                    "role": "assistant",
                    "content": assistant_message
                })

            except requests.exceptions.ConnectionError:

                st.error(
                    "Cannot connect to the backend. "
                    "Make sure FastAPI is running."
                )

            except requests.exceptions.Timeout:

                st.error(
                    "The analysis took too long. "
                    "Try again."
                )

            except Exception as e:

                st.error(f"An error occurred: {e}")
