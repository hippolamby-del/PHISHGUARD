
import streamlit as st
import sqlite3
import json
from datetime import datetime
from detector import analyze_url

DB_PATH = "phishguard.db"

st.set_page_config(
    page_title="PHISHGUARD",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)

# Database setup
def init_db():
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                host TEXT,
                score INTEGER,
                risk TEXT,
                findings TEXT,
                scanned_at TEXT
            )
        """)

def save_scan(url, result):
    with sqlite3.connect(DB_PATH) as conn:
        conn.execute("""
            INSERT INTO scans
            (url, host, score, risk, findings, scanned_at)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (
            url,
            result["host"],
            result["score"],
            result["risk"],
            json.dumps(result["findings"]),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        ))

def get_scans():
    with sqlite3.connect(DB_PATH) as conn:
        conn.row_factory = sqlite3.Row
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()
        return [dict(row) for row in rows]

init_db()

# Custom design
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
</style>
""", unsafe_allow_html=True)

# Sidebar
st.sidebar.title("🛡️ PHISHGUARD")
st.sidebar.caption("Security Intelligence Platform")

page = st.sidebar.radio(
    "NAVIGATION",
    [
        "Dashboard",
        "URL Scanner",
        "Scan History",
        "About"
    ]
)

st.sidebar.markdown("---")
st.sidebar.caption("PHISHGUARD V2 | Defensive Security")

# Load history
scans = get_scans()

# Dashboard
if page == "Dashboard":

    st.title("🛡️ Security Dashboard")
    st.caption("Phishing Detection & URL Risk Intelligence")

    total = len(scans)
    low = sum(s["risk"] == "Low" for s in scans)
    medium = sum(s["risk"] == "Medium" for s in scans)
    high = sum(s["risk"] == "High" for s in scans)

    st.markdown("### Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Scans", total)
    c2.metric("Low Risk", low)
    c3.metric("Medium Risk", medium)
    c4.metric("High Risk", high)

    st.markdown("---")
    st.subheader("Risk Distribution")

    if total > 0:
        st.bar_chart({
            "Low": [low],
            "Medium": [medium],
            "High": [high]
        })
    else:
        st.info("No scans recorded yet. Start by analyzing a URL.")

    st.markdown("---")
    st.subheader("Recent Scans")

    if scans:
        recent = [
            {
                "Date": s["scanned_at"],
                "Domain": s["host"],
                "Score": f'{s["score"]}/100',
                "Risk": s["risk"]
            }
            for s in scans[:5]
        ]
        st.dataframe(recent, use_container_width=True)
    else:
        st.info("Your scan history will appear here.")

# URL Scanner
elif page == "URL Scanner":

    st.title("🔍 URL Scanner")
    st.caption("Analyze suspicious URLs using security indicators.")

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

                save_scan(url, result)

                st.markdown("---")
                st.subheader("Analysis Results")

                c1, c2 = st.columns(2)

                c1.metric(
                    "Risk Score",
                    f'{result["score"]}/100'
                )

                c2.metric(
                    "Risk Classification",
                    result["risk"]
                )

                if result["risk"] == "High":
                    st.error("HIGH RISK")
                elif result["risk"] == "Medium":
                    st.warning("MEDIUM RISK")
                else:
                    st.success("LOW RISK")

                st.write("**Domain:**", result["host"])

                st.subheader("Security Findings")

                for finding in result["findings"]:
                    st.write("⚠️", finding)

                st.success("Scan saved to history.")

                st.caption(
                    "Experimental heuristic analysis. "
                    "A low score does not guarantee website safety."
                )

            except Exception:
                st.error("Analysis failed. Please check the URL.")

# Scan History
elif page == "Scan History":

    st.title("📋 Scan History")
    st.caption("Previously analyzed URLs")

    if scans:
        history = [
            {
                "ID": s["id"],
                "URL": s["url"],
                "Domain": s["host"],
                "Score": s["score"],
                "Risk": s["risk"],
                "Date": s["scanned_at"]
            }
            for s in scans
        ]

        st.dataframe(history, use_container_width=True)

        st.download_button(
            "Download Scan History (CSV)",
            data=__import__("csv").DictWriter,
            disabled=True
        )
    else:
        st.info("No scan history available yet.")

# About
elif page == "About":

    st.title("About PHISHGUARD")

    st.write("""
    PHISHGUARD is an educational cybersecurity project
    designed to identify suspicious URL indicators.

    **Technology Stack**
    - Python
    - Streamlit
    - SQLite
    - Rule-Based URL Analysis
    - Git and GitHub
    """)

    st.info(
        "PHISHGUARD is an experimental defensive security tool. "
        "It does not guarantee detection of all phishing websites."
    )
