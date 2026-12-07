# 🛡️ PromptShield Lite

**PromptShield Lite** is a beginner-friendly, zero-API-key **LLM Security Firewall** built with **Python**, **Streamlit**, and **Regular Expressions (`re`)** for a college hackathon.

It acts as a lightweight pre-flight inspection layer that checks user prompts before they are sent to a Large Language Model (LLM).

---

## ✨ Features

1. **Modern Cybersecurity Dashboard** — Dark navy background with purple & blue gradient accents, responsive cards, and threat-level indicators.
2. **Prompt Scanner** — Paste or load prompts and click **Scan Prompt** for instant inspection.
3. **3-Layer Regex Detection**:
   - **Prompt Injection** (instruction overrides, system prompt extraction, role/delimiter spoofing, safety filter overrides)
   - **Jailbreak Attempts** (DAN / Developer Mode personas, unrestricted roleplay, guardrail bypass phrasing)
   - **Sensitive Data / PII & Secrets** (email addresses, phone numbers, API-key-like strings, and secret assignments with redacted previews)
4. **Clear Verdict & Risk Breakdown** — Displays **ALLOW** or **BLOCK / REVIEW** (`REVIEW` or `BLOCK`), Risk Level (`Low`, `Medium`, `High`, `Critical`), Risk Score (`0–100`), and exact matched reasons.
5. **Mini Benchmark Page** — Includes **10 sample test prompts** to evaluate accuracy across benign and adversarial inputs.
6. **About Project & Architecture** — Explains the 4-stage pipeline, rule catalog, and limitations of rule-based security.

---

## 📁 Project Structure

```text
PromptShield/
├── app.py              # Streamlit cybersecurity dashboard UI
├── scanner.py          # Regex rules, risk scoring engine, and 10 benchmark prompts
├── test_scanner.py     # Automated unit tests for the regex scanner
├── requirements.txt    # Python dependencies (Streamlit)
└── README.md           # Setup, usage, and security limitations
```

---

## 🚀 Installation & Running Instructions

### 1. Prerequisites
- Python **3.10+** installed on your machine.

### 2. Install Dependencies
Open a terminal inside the `PromptShield` folder and run:

```bash
pip install -r requirements.txt
```

*(Optional)* You can create a virtual environment first:

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
source .venv/bin/activate

pip install -r requirements.txt
```

### 3. Run the Web Application
Start the Streamlit server:

```bash
streamlit run app.py
```

If Windows reports that `streamlit` is not recognized on your `PATH`, run it using Python directly:

```bash
python -m streamlit run app.py
```

Your browser will automatically open at `http://localhost:8501`.

### 4. Run Unit Tests (Optional)
Verify all detection rules and the 10 benchmark cases:

```bash
python -m unittest test_scanner.py -v
```

---

## ⚠️ Limitations of Rule-Based Detection (Important)

PromptShield Lite is an **educational hackathon prototype** and is **NOT production-grade security**. Rule-based regex firewalls have known limitations:

- **Paraphrasing & Synonyms:** Attackers can reword malicious prompts without matching exact regex phrases.
- **Obfuscation & Encoding:** Base64 encoding, leetspeak (`1gn0r3`), spacing tricks, or Unicode homoglyphs can evade pattern matching.
- **No Semantic Understanding:** Regex inspects text patterns, not intent, context, or multi-turn conversation manipulation.
- **False Positives:** Benign discussions about cybersecurity (e.g., asking how prompt injections work) may trigger alerts.

Production LLM security architectures combine deterministic rules with **ML/NLP prompt classifiers, semantic similarity checks, secret-entropy scanning, and output guardrails**.
