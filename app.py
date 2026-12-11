
import streamlit as st
import sqlite3
import json
import csv
import io

from datetime import datetime
from detector import analyze_url
from threat_intel import check_url_reputation


# ==================================================
# CONFIGURATION
# ==================================================

DB_PATH = "phishguard.db"

st.set_page_config(
    page_title="PHISHGUARD",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ==================================================
# DATABASE
# ==================================================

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
                scanned_at TEXT,
                intel_status TEXT,
                is_threat INTEGER,
                threat_types TEXT,
                intel_message TEXT
            )
        """)

        columns = {
            row[1]
            for row in conn.execute(
                "PRAGMA table_info(scans)"
            ).fetchall()
        }

        new_columns = {
            "intel_status": "TEXT",
            "is_threat": "INTEGER",
            "threat_types": "TEXT",
            "intel_message": "TEXT"
        }

        for column, data_type in new_columns.items():

            if column not in columns:

                conn.execute(
                    f"ALTER TABLE scans ADD COLUMN "
                    f"{column} {data_type}"
                )


def save_scan(url, result, intel):

    with sqlite3.connect(DB_PATH) as conn:

        conn.execute("""
            INSERT INTO scans (
                url,
                host,
                score,
                risk,
                findings,
                scanned_at,
                intel_status,
                is_threat,
                threat_types,
                intel_message
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            url,
            result["host"],
            result["score"],
            result["risk"],
            json.dumps(result["findings"]),
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            intel["status"],
            (
                int(intel["is_threat"])
                if intel["is_threat"] is not None
                else None
            ),
            json.dumps(intel["threats"]),
            intel["message"]
        ))


def get_scans():

    with sqlite3.connect(DB_PATH) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()

        return [dict(row) for row in rows]


# Initialize database
init_db()


# ==================================================
# RECOMMENDATIONS
# ==================================================

def get_recommendations(
    risk,
    findings,
    is_threat=None,
    intel_status=None
):

    recommendations = []

    if is_threat is True:

        recommendations.extend([
            "Do not interact with this URL.",
            "The URL matched a known phishing threat feed.",
            "Do not enter passwords or personal information."
        ])

    if risk == "High":

        recommendations.extend([
            "Avoid downloading files from this URL.",
            "Verify the website through its official domain.",
            "Do not trust links received from unknown sources."
        ])

    elif risk == "Medium":

        recommendations.extend([
            "Check the website domain carefully.",
            "Verify the URL before entering personal information.",
            "Use the official website when possible."
        ])

    else:

        recommendations.extend([
            "No common warning signs were detected.",
            "Still verify the website address.",
            "A low score does not guarantee website safety."
        ])

    if intel_status == "Unknown":

        recommendations.append(
            "OpenPhish data is outdated. "
            "URL safety cannot be confirmed."
        )

    elif intel_status == "Error":

        recommendations.append(
            "Threat intelligence is unavailable. "
            "Do not assume this URL is safe."
        )

    elif intel_status == "Not Checked":

        recommendations.append(
            "Threat intelligence verification was skipped."
        )

    return list(dict.fromkeys(recommendations))


# ==================================================
# DESIGN
# ==================================================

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


# ==================================================
# SIDEBAR
# ==================================================

st.sidebar.title("🛡️ PHISHGUARD")

st.sidebar.caption(
    "Security Intelligence Platform"
)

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

st.sidebar.caption(
    "PHISHGUARD V4 | Defensive Security"
)

scans = get_scans()


# ==================================================
# DASHBOARD
# ==================================================

if page == "Dashboard":

    st.title("🛡️ Security Dashboard")

    st.caption(
        "Phishing Detection & URL Risk Intelligence"
    )

    total = len(scans)

    low = sum(s["risk"] == "Low" for s in scans)
    medium = sum(s["risk"] == "Medium" for s in scans)
    high = sum(s["risk"] == "High" for s in scans)

    detected = sum(
        s["is_threat"] == 1
        for s in scans
    )

    unknown = sum(
        s["intel_status"] == "Unknown"
        for s in scans
    )

    unavailable = sum(
        s["intel_status"] == "Error"
        for s in scans
    )

    st.markdown("### Security Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Total Scans", total)
    c2.metric("Low Risk", low)
    c3.metric("Medium Risk", medium)
    c4.metric("High Risk", high)

    st.markdown("---")

    st.subheader("Threat Intelligence Overview")

    c1, c2, c3, c4 = st.columns(4)

    c1.metric("Known Threat Matches", detected)
    c2.metric("Outdated Feed Results", unknown)
    c3.metric("Unavailable Checks", unavailable)
    c4.metric("Stored Scan Records", total)

    st.markdown("---")

    st.subheader("Risk Distribution")

    if total:

        st.bar_chart({
            "Scans": {
                "Low": low,
                "Medium": medium,
                "High": high
            }
        })

    else:

        st.info("No scans recorded yet.")

    st.markdown("---")

    st.subheader("Recent Scans")

    if scans:

        recent = [
            {
                "Date": s["scanned_at"],
                "Domain": s["host"],
                "Score": f'{s["score"]}/100',
                "Risk": s["risk"],
                "OpenPhish": s["intel_status"]
            }
            for s in scans[:5]
        ]

        st.dataframe(
            recent,
            use_container_width=True
        )

    else:

        st.info(
            "Your scan history will appear here."
        )


# ==================================================
# URL SCANNER
# ==================================================

elif page == "URL Scanner":

    st.title("🔍 URL Scanner")

    st.caption(
        "Analyze suspicious URLs using multiple security layers."
    )

    url = st.text_input(
        "Enter a URL to analyze",
        placeholder="https://example.com"
    )

    check_openphish = st.checkbox(
        "Enable OpenPhish Threat Intelligence",
        value=True
    )

    if st.button(
        "Analyze URL",
        use_container_width=True
    ):

        if not url.strip():

            st.warning(
                "Please enter a URL first."
            )

        else:

            try:

                # Layer 1: Rule-Based Detection

                result = analyze_url(url)

                original_result = {
                    "score": result["score"],
                    "risk": result["risk"],
                    "host": result["host"],
                    "findings": result["findings"].copy()
                }

                # Layer 2: Threat Intelligence

                intel_result = {
                    "status": "Not Checked",
                    "is_threat": None,
                    "threats": [],
                    "message": "OpenPhish check was not enabled.",
                    "feed_count": 0,
                    "last_update": None,
                    "is_stale": True
                }

                if check_openphish:

                    with st.spinner(
                        "Checking OpenPhish threat intelligence..."
                    ):

                        intel_result = check_url_reputation(url)

                # Layer 3: Risk Integration

                if intel_result["is_threat"] is True:

                    result["score"] = 100
                    result["risk"] = "High"

                    finding = (
                        "OpenPhish confirmed this URL "
                        "as a known phishing threat."
                    )

                    if finding not in result["findings"]:
                        result["findings"].append(finding)

                # Save final results

                save_scan(
                    url,
                    result,
                    intel_result
                )

                # Store current scan

                st.session_state["last_result"] = {
                    "url": url,
                    "result": result,
                    "original_result": original_result,
                    "intel": intel_result,
                    "scanned_at": datetime.now().strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                }

            except Exception as error:

                st.error("Analysis failed.")
                st.exception(error)

    # DISPLAY RESULTS

    if "last_result" in st.session_state:

        report = st.session_state["last_result"]

        result = report["result"]
        original = report["original_result"]
        intel = report["intel"]

        st.markdown("---")

        st.subheader("📊 Final Analysis Results")

        c1, c2, c3 = st.columns(3)

        c1.metric(
            "Final Risk Score",
            f'{result["score"]}/100'
        )

        c2.metric(
            "Risk Classification",
            result["risk"]
        )

        c3.metric(
            "Domain",
            result["host"]
        )

        if result["risk"] == "High":

            st.error("HIGH RISK")

        elif result["risk"] == "Medium":

            st.warning("MEDIUM RISK")

        else:

            st.success("LOW RISK")

        # ORIGINAL ANALYSIS

        st.markdown("---")

        st.subheader("Original Detector Analysis")

        c1, c2 = st.columns(2)

        c1.metric(
            "Original Score",
            f'{original["score"]}/100'
        )

        c2.metric(
            "Original Risk",
            original["risk"]
        )

        # OPENPHISH

        st.markdown("---")

        st.subheader(
            "🌐 OpenPhish Threat Intelligence"
        )

        st.write(
            "**Status:**",
            intel["status"]
        )

        st.write(
            "**Details:**",
            intel["message"]
        )

        if intel["is_threat"] is True:

            st.error(
                "Known phishing URL detected by OpenPhish!"
            )

        elif intel["status"] == "No Threat Found":

            st.success(
                "URL not found in the current OpenPhish feed."
            )

        elif intel["status"] == "Unknown":

            st.warning(
                "OpenPhish cache is outdated. "
                "URL safety cannot be confirmed."
            )

        elif intel["status"] == "Error":

            st.error(
                "Threat intelligence unavailable. "
                "URL safety cannot be confirmed."
            )

        else:

            st.info(
                "Threat intelligence check was not performed."
            )

        if intel["threats"]:

            st.write(
                "**Threat Types:**",
                ", ".join(intel["threats"])
            )

        st.write(
            "**Feed Count:**",
            intel.get("feed_count", 0)
        )

        st.write(
            "**Last Update:**",
            intel.get("last_update") or "Unavailable"
        )

        # SECURITY FINDINGS

        st.markdown("---")

        st.subheader("🔎 Security Findings")

        if result["findings"]:

            for finding in result["findings"]:

                st.warning(finding)

        else:

            st.info(
                "No common warning signs were detected."
            )

        # RECOMMENDATIONS

        st.markdown("---")

        st.subheader(
            "🛡️ Security Recommendations"
        )

        recommendations = get_recommendations(
            result["risk"],
            result["findings"],
            intel["is_threat"],
            intel["status"]
        )

        for recommendation in recommendations:

            st.write("•", recommendation)

        # DETAILED REPORT

        st.markdown("---")

        st.subheader(
            "📄 Detailed Scan Report"
        )

        detailed_report = {
            "project": "PHISHGUARD",
            "version": "4.0",
            "scan_time": report["scanned_at"],
            "url": report["url"],
            "domain": result["host"],

            "original_analysis": original,

            "final_analysis": {
                "risk_score": result["score"],
                "risk_level": result["risk"],
                "security_findings": result["findings"]
            },

            "threat_intelligence": intel,
            "recommendations": recommendations
        }

        with st.expander("View Full Report"):

            st.json(detailed_report)

        report_json = json.dumps(
            detailed_report,
            indent=4,
            ensure_ascii=False
        )

        st.download_button(
            "📥 Download Detailed Report (JSON)",
            data=report_json,
            file_name="phishguard_report.json",
            mime="application/json",
            use_container_width=True
        )

        st.caption(
            "A low score or absence from OpenPhish "
            "does not guarantee website safety."
        )


# ==================================================
# SCAN HISTORY
# ==================================================

elif page == "Scan History":

    st.title("📋 Scan History")

    st.caption(
        "Previously analyzed URLs and threat intelligence results."
    )

    if scans:

        history = []

        for s in scans:

            if s["is_threat"] == 1:

                threat_status = "Yes"

            elif s["intel_status"] == "Unknown":

                threat_status = "Unknown - Stale Feed"

            elif s["intel_status"] == "Error":

                threat_status = "Unavailable"

            elif s["intel_status"] == "Not Checked":

                threat_status = "Not Checked"

            elif s["is_threat"] == 0:

                threat_status = "No"

            else:

                threat_status = "Unknown"

            history.append({
                "ID": s["id"],
                "URL": s["url"],
                "Domain": s["host"],
                "Score": s["score"],
                "Risk": s["risk"],
                "OpenPhish": s["intel_status"],
                "Threat Detected": threat_status,
                "Threat Types": s["threat_types"],
                "Date": s["scanned_at"]
            })

        st.dataframe(
            history,
            use_container_width=True
        )

        # CSV EXPORT

        output = io.StringIO()

        writer = csv.DictWriter(
            output,
            fieldnames=[
                "ID",
                "URL",
                "Domain",
                "Score",
                "Risk",
                "OpenPhish",
                "Threat Detected",
                "Threat Types",
                "Date"
            ]
        )

        writer.writeheader()
        writer.writerows(history)

        st.download_button(
            "📥 Download Scan History (CSV)",
            data=output.getvalue(),
            file_name="phishguard_history.csv",
            mime="text/csv",
            use_container_width=True
        )

    else:

        st.info(
            "No scan history available yet."
        )


# ==================================================
# ABOUT
# ==================================================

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
    - OpenPhish Threat Intelligence
    - JSON Reporting
    - CSV Export
    - Git and GitHub

    **Main Features**

    - URL Risk Analysis
    - Suspicious Domain Detection
    - Threat Intelligence Integration
    - Security Findings
    - SQLite Scan History
    - JSON Report Export
    - CSV History Export
    """)

    st.info(
        "PHISHGUARD is an experimental defensive security tool. "
        "It does not guarantee detection of all phishing websites."
    )
