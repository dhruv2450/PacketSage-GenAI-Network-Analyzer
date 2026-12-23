# PacketSage — GenAI Wireshark / PCAP Log Analyst

A defensive, end-to-end network traffic analysis project. Upload a `.pcap` or `.pcapng`
capture exported from Wireshark, extract structured flow metadata, run explainable
security heuristics, and optionally generate an AI-assisted incident triage report.

## Why this architecture

Do **not** send raw packet payloads to an LLM. Packet captures can contain credentials,
cookies, internal hostnames, personal data, and proprietary traffic. PacketSage parses
locally and sends only a compact metadata summary plus findings to Groq when the user
explicitly clicks the AI report button. Enable IP anonymization for additional protection.

## Features

- PCAP/PCAPNG upload and local parsing using Scapy
- Protocol distribution, top talkers, port usage, flow table
- DNS query and cleartext HTTP host visibility
- Heuristic detections: possible port scan, high SYN volume, long DNS labels,
  periodic DNS activity, cleartext HTTP
- Optional Groq-powered report: executive summary, evidence, benign explanations,
  triage steps, false-positive checks, limitations
- CSV and JSON exports
- IP anonymization toggle

## Architecture

```text
Wireshark capture (.pcap/.pcapng)
              |
              v
        Streamlit UI
              |
              v
       Scapy PCAP parser
              |
       +------+------+
       |             |
   Flow metadata   DNS/HTTP metadata
       |             |
       +------+------+
              |
      Explainable rules
              |
      Findings + metrics
              |
     Optional Groq LLM
     (metadata only)
              |
       Analyst report
```

## Run locally (macOS / Windows / Linux)

Python 3.10–3.12 recommended.

```bash
python -m venv .venv
# macOS/Linux
source .venv/bin/activate
# Windows PowerShell: .venv\\Scripts\\Activate.ps1

pip install -r requirements.txt
cp .env.example .env
streamlit run app.py
```

Open the local Streamlit URL shown in the terminal.

### Enable GenAI

1. Create a Groq API key in your Groq account.
2. Put it in `.env` as `GROQ_API_KEY=...`.
3. Keep `GROQ_MODEL=llama-3.3-70b-versatile` or use a model currently available in your account.
4. Restart Streamlit and click **Generate AI incident report**.

Without an API key, all local parsing, dashboards, rules and exports still work.

## Generate a capture in Wireshark

1. Capture traffic only on a network/interface you own or are authorized to monitor.
2. Stop capture after a short test window.
3. Use **File → Save As** and save as `.pcapng` (or export as `.pcap`).
4. Upload the saved capture into PacketSage.

You can also use an authorized sample PCAP from a network-security training lab.

## Detection logic and caveats

| Detection | Current heuristic | Why it can false-positive |
|---|---|---|
| Possible port scan | Source contacts 15+ distinct TCP destination ports | Vulnerability scanners and admin tools do this |
| High SYN volume | 100+ SYN packets observed for one destination | Busy services and short captures |
| Long DNS label | DNS label at least 45 characters | CDNs, tracking and legitimate encoded labels |
| Periodic DNS | 8+ repeated queries with interval CV < 0.15 | Monitoring agents and normal polling |
| Cleartext HTTP | HTTP request headers visible on TCP/80 or 8080 | Legacy internal apps and test traffic |

These are triage signals, not proof of compromise. Thresholds are starter defaults and
should be tuned to the environment. The current TLS SNI extraction is intentionally not
claimed as complete. IPv6 and IPv4 packet addressing are supported; deeper protocol
dissection can be added.

## Suggested demo story

Use a small lab capture that includes ordinary browsing plus a controlled port scan
against a lab VM you own. Show:
1. Overview metrics and protocol distribution.
2. The scan heuristic and the exact threshold evidence.
3. Flow export to CSV.
4. AI report separating observed evidence from hypotheses.
5. The limitations / false-positive section.

Do not run scans against public IPs or systems without explicit authorization.

## Project structure

```text
packetsage/
├── app.py
├── requirements.txt
├── .env.example
├── README.md
├── src/
│   ├── __init__.py
│   ├── analyzer.py
│   └── ai_report.py
└── tests/
    └── test_ai_report.py
```

## Run tests

```bash
pytest -q
```

## Resume-ready description (only after you have run and validated it)

**PacketSage | GenAI-Powered Network Traffic & PCAP Analyzer**
- Built a Streamlit-based network traffic analysis platform that parses Wireshark PCAP/PCAPNG captures using Scapy and extracts protocol, flow, DNS, HTTP, and traffic-volume metadata.
- Implemented explainable heuristics for potential port scans, high SYN activity, anomalous DNS patterns, and cleartext HTTP, with evidence-backed severity labels.
- Integrated Groq LLM to generate incident summaries and prioritized triage recommendations from metadata while avoiding raw packet-payload transmission.
- Added interactive traffic dashboards and CSV/JSON/Markdown exports with configurable IP anonymization.

**Do not claim production-grade IDS, real-time monitoring, or confirmed attack detection.**
