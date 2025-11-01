# Git Secret Scanner

An LLM-powered Git secret scanner that detects potential secrets, API keys, tokens, passwords, and other sensitive data in Git commits.

## Overview

This tool scans a Git repository for sensitive information by combining **heuristic pattern matching** and **LLM-based analysis**. It generates a **single JSON report** with enough detail to later locate and review each issue, including commit hash, file path, line number or snippet, finding type, rationale, and confidence.

---

## Setup

1. **Clone the repository**

```bash
git clone https://github.com/PrathamNaveen/JetBrains.git
```

2. **Install Python Dependencies**

```bash
pip install -r requirements.txt
pip install groq
```

3. **Set your Groq API Key**

```bash
export GROQ_API_KEY="your_api_key_here"
```

4. **Run the scanner with the following command:**

```bash
python3 scan.py --repo "<repository_url_or_local_path>" --n 10 --out report.json
```

**Example**

```bash
python3 scan.py --repo "https://github.com/PrathamNaveen/Student_Management" --n 10 --out report.json
```

## Output

The scanner produces a JSON report containing the following fields:

- **`commit_hash`**: Commit where the finding occurred
- **`file_path`**: File containing the potential secret
- **`line_number`** or **`snippet`**: Location in the file or a snippet of the code
- **`finding_type`**: Type of sensitive data (e.g., API key, password, token)
- **`rationale`**: Short explanation of why it is considered sensitive
- **`confidence`**: LLM confidence level (`high`, `medium`, `low`)

This JSON report allows easy review and traceability for security engineers.
