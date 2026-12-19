import json
import os
from typing import Any, Dict, List
from google import genai
from google.genai import types


SYSTEM_PROMPT = """
You are a Senior SOC Detection Engineer. Review the flagged anomalous IP summaries and
sample raw log lines produced by an Isolation Forest ML model.

Return ONLY valid JSON with this exact schema:
{
  "executive_summary": "2-3 crisp sentences explaining the detected attack activity.",
  "attack_classifications": [
    {
      "ip": "1.2.3.4",
      "attack_type": "e.g., SSH Brute Force & Root Compromise / SQL Injection & Web Scanning",
      "severity": "Critical | High | Medium",
      "mitre_id": "e.g., T1110.001",
      "mitre_name": "e.g., Brute Force: Password Guessing",
      "analyst_note": "1-2 sentences explaining the evidence from the logs."
    }
  ],
  "containment_steps": ["Immediate action 1", "Action 2", "Action 3"],
  "starter_sigma_rule": "A clean, valid YAML Sigma detection rule targeting the primary attack pattern seen in these logs."
}

Rules:
- Only cite IPs, usernames, paths, and user-agents present in the input.
- Keep the Sigma rule realistic and concise.
"""


def explain_anomalies_with_ai(
    log_type: str, anomalous_summaries: List[dict], sample_raw_logs: List[str]
) -> Dict[str, Any]:
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    if not api_key or api_key == "your_gemini_api_key_here":
        raise ValueError("GEMINI_API_KEY is missing in your .env file.")

    model_name = os.getenv("GEMINI_MODEL", "gemini-3.8-flash").strip() or "gemini-3.8-flash"
    client = genai.Client(api_key=api_key)

    payload = {
        "log_source": log_type,
        "ml_flagged_anomalies": anomalous_summaries,
        "sample_anomalous_raw_logs": sample_raw_logs[:25],
    }

    response = client.models.generate_content(
        model=model_name,
        contents=json.dumps(payload, indent=2, default=str),
        config=types.GenerateContentConfig(
            system_instruction=SYSTEM_PROMPT,
            response_mime_type="application/json",
        ),
    )

    return json.loads(response.text)
