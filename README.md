Note: This repository contains the core prototype. The full working version is maintained locally and available for live demonstration


🛡️ PHISHGUARD

Intelligent Phishing Detection & URL Risk Analysis

PHISHGUARD is an open-source cybersecurity application designed to analyze URLs and identify potential phishing indicators using rule-based security analysis.

The system evaluates suspicious URL characteristics, assigns a risk score, and presents clear security findings to help users understand potential threats.

🎯 Project Objectives

* Identify common phishing indicators in URLs.
* Analyze suspicious domain characteristics.
* Calculate a URL risk score.
* Provide understandable security findings.
* Promote cybersecurity awareness.

🚀 Features

* URL Risk Scoring: Calculates a score from 0 to 100.
* HTTPS Analysis: Checks whether a URL uses HTTPS.
* IP Address Detection: Identifies URLs that use IP addresses instead of domain names.
* Punycode Detection: Identifies encoded international domain names.
* URL Shortener Detection: Recognizes selected URL shortening services.
* Suspicious Keyword Analysis: Checks for potentially suspicious words.
* Brand Impersonation Indicators: Identifies selected brand names in non-official domains.
* Security Findings: Explains the indicators detected during analysis.

⚙️ Risk Classification

Risk Score	Risk Level
0–24	Low
25–49	Medium
50–100	High

These thresholds represent heuristic classifications, not verified probabilities of malicious activity.

🛠️ Technologies

* Python
* Streamlit
* SQLite (if enabled)
* URL Parsing
* IP Address Validation
* Regular Expressions
* Rule-Based Security Analysis

📂 Project Structure

PHISHGUARD/
├── app.py
├── detector.py
├── requirements.txt
├── README.md
└── LICENSE

💻 Installation

1. Clone the Repository

git clone https://github.com/hippolamby-del/PHISHGUARD.git

2. Navigate to the Project Directory

cd PHISHGUARD

3. Install Dependencies

python -m pip install -r requirements.txt

4. Run the Application

python -m streamlit run app.py

🔍 How It Works

1. The user enters a URL.
2. PHISHGUARD parses the URL.
3. The detection engine checks selected security indicators.
4. The system calculates a risk score.
5. The application displays the risk classification and findings.

⚠️ Disclaimer

PHISHGUARD is an educational cybersecurity project.

It uses heuristic-based analysis and does not guarantee the detection of all phishing attempts.

A low risk score does not guarantee that a website is safe. Users should verify websites through trusted security sources.

📌 Project Status

Under Active Development

New detection capabilities and application improvements are planned.

📄 License

This project is licensed under the MIT License.

👨‍💻 Author

PHISHGUARD Development Project

GitHub: https://github.com/hippolamby-del/PHISHGUARD