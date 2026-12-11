
import streamlit as st
from detector import analyze_url

st.set_page_config(
    page_title="PHISHGUARD",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

st.markdown("""
<style>
.stApp {
    background: #0b1120;
    color: #e2e8f0;
}
[data-testid="stSidebar"] {
    background: #111827;
}
h1, h2, h3 {
    color: #38bdf8 !important;
}
div[data-testid="stMetric"] {
    background: #172338;
    border: 1px solid #263b56;
    padding: 18px;
    border-radius: 12px;
}
.stButton button {
    background: #087e8b;
    color: white;
    border-radius: 9px;
    border: none;
    font-weight: bold;
}
.stTextInput input {
    background: #172338;
    color: white;
}
</style>
""", unsafe_allow_html=True)

st.sidebar.title("🛡️ PHISHGUARD")
st.sidebar.caption("Security Intelligence Platform")

page = st.sidebar.radio(
    "NAVIGATION",
    ["Dashboard", "URL Scanner", "About"]
)

st.sidebar.markdown("---")
st.sidebar.caption("PHISHGUARD V2 | Defensive Security")

if page == "Dashboard":
    st.title("🛡️ Security Dashboard")
    st.caption("Intelligent Phishing Detection Platform")

    col1, col2 = st.columns(2)

    with col1:
        st.metric("Platform", "ACTIVE")

    with col2:
        st.metric("Detection Engine", "READY")

    st.info(
        "Welcome to PHISHGUARD. "
        "Use URL Scanner to analyze a website."
    )

elif page == "URL Scanner":
    st.title("🔍 URL Scanner")
    st.caption("Analyze URLs using defensive security indicators.")

    url = st.text_input(
        "Enter a URL to analyze",
        placeholder="https://example.com"
    )

    if st.button("Analyze URL", use_container_width=True):
        if not url.strip():
            st.warning("Please enter a URL first.")

        else:
            try:
                result = analyze_url(url)

                st.markdown("---")
                st.subheader("Analysis Results")

                st.metric(
                    "Risk Score",
                    f'{result["score"]}/100'
                )

                risk = result["risk"]

                if risk == "High":
                    st.error("HIGH RISK")
                elif risk == "Medium":
                    st.warning("MEDIUM RISK")
                else:
                    st.success("LOW RISK")

                st.write("**Domain:**", result["host"])

                st.subheader("Security Findings")

                findings = result.get("findings", [])

                if findings:
                    for finding in findings:
                        st.write("⚠️", finding)
                else:
                    st.success("No suspicious indicators detected.")

                st.caption(
                    "An experimental assessment only. "
                    "Low risk does not guarantee website safety."
                )

            except Exception:
                st.error(
                    "Analysis failed. Check the detector module "
                    "and URL format."
                )

elif page == "About":
    st.title("About PHISHGUARD")

    st.write("""
    PHISHGUARD is an experimental cybersecurity project
    designed to identify suspicious URL indicators.

    **Technology Stack**
    - Python
    - Streamlit
    - Defensive URL Analysis
    - Git and GitHub
    """)

    st.info("Developed as a cybersecurity educational project.")
