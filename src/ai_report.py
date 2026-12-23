import os
import requests

def generate_ai_report(analysis):
    api_key = os.getenv("GROQ_API_KEY")
    if not api_key:
        return ("GenAI is not configured. Add GROQ_API_KEY to your .env file. "
                "The deterministic findings below remain available.")
    # Send compact metadata and findings only; never upload packet payloads.
    compact = {
        "summary": analysis["summary"],
        "findings": analysis["findings"][:30],
        "top_ports": analysis["top_ports"][:10],
        "dns_queries": analysis["dns_queries"][:20],
        "http_hosts": analysis["http_hosts"][:10]
    }
    prompt = """You are a defensive network security analyst. Analyze this Wireshark-derived
metadata. Do not claim compromise from a heuristic alone. Separate observed facts from
hypotheses. For each concern provide severity, evidence, plausible benign explanations,
validation steps, and prioritized defensive actions. Do not provide offensive instructions.
Return concise Markdown with sections: Executive summary, Findings, Triage plan,
False-positive checks, Limitations. Data follows:\n""" + str(compact)
    response = requests.post(
        "https://api.groq.com/openai/v1/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type":"application/json"},
        json={"model":os.getenv("GROQ_MODEL","llama-3.3-70b-versatile"),
              "messages":[{"role":"user","content":prompt}],
              "temperature":0.2},
        timeout=60
    )
    response.raise_for_status()
    return response.json()["choices"][0]["message"]["content"]
