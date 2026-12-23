import os, json, tempfile
from pathlib import Path
import streamlit as st
import pandas as pd
import plotly.express as px
from dotenv import load_dotenv
from src.analyzer import analyze_pcap
from src.ai_report import generate_ai_report

load_dotenv()
st.set_page_config(page_title="PacketSage | GenAI PCAP Analyst", page_icon="🛡️", layout="wide")
st.title("🛡️ PacketSage")
st.caption("Wireshark PCAP/PCAPNG analysis with explainable detections and optional GenAI triage")

with st.sidebar:
    st.header("Analysis settings")
    anonymize = st.toggle("Anonymize IP addresses", value=os.getenv("ANONYMIZE_IPS","true").lower()=="true")
    st.caption("IP addresses are hashed before display and before any AI request when enabled.")
    st.divider()
    st.markdown("**Privacy**")
    st.write("Packet payloads are parsed locally and are never sent to the GenAI provider. Only compact metadata and detected findings are sent when you click Generate AI report.")

uploaded = st.file_uploader("Upload a Wireshark capture", type=["pcap","pcapng","cap"])
if uploaded:
    if uploaded.size > 200 * 1024 * 1024:
        st.error("File exceeds the 200 MB safety limit.")
        st.stop()
    suffix = Path(uploaded.name).suffix or ".pcap"
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp.write(uploaded.getbuffer())
        temp_path = tmp.name
    try:
        with st.spinner("Parsing packets and evaluating detection rules..."):
            result = analyze_pcap(temp_path, anonymize=anonymize)
    except Exception as e:
        st.error(f"Could not parse this capture: {e}")
        st.info("Try exporting a valid PCAP/PCAPNG file from Wireshark.")
        os.unlink(temp_path)
        st.stop()
    finally:
        if os.path.exists(temp_path):
            os.unlink(temp_path)

    s = result["summary"]
    cols = st.columns(5)
    for col, label, value in zip(cols, ["Packets","Flows","Captured data","Duration","Detections"],
                                 [f'{s["packets"]:,}',f'{s["unique_flows"]:,}',
                                  f'{s["total_bytes"]/1024/1024:.2f} MB',
                                  f'{s["duration_seconds"]:.1f}s',len(result["findings"])]):
        col.metric(label, value)

    tab1, tab2, tab3, tab4, tab5 = st.tabs(["Overview","Security findings","Flows","DNS & HTTP","AI analyst"])
    with tab1:
        c1,c2 = st.columns(2)
        with c1:
            st.subheader("Protocol distribution")
            st.plotly_chart(px.pie(pd.DataFrame([{"Protocol":k,"Packets":v} for k,v in s["protocols"].items()]),
                                   names="Protocol", values="Packets", hole=.45), use_container_width=True)
        with c2:
            st.subheader("Top talkers by bytes")
            st.plotly_chart(px.bar(pd.DataFrame(result["top_talkers"]), x="bytes", y="host",
                                   orientation="h"), use_container_width=True)
        st.subheader("Most-used ports")
        st.dataframe(pd.DataFrame(result["top_ports"]), use_container_width=True, hide_index=True)
    with tab2:
        findings = result["findings"]
        if not findings:
            st.success("No configured heuristic triggered. This is not proof that the traffic is safe.")
        for f in findings:
            with st.expander(f'[{f["severity"].upper()}] {f["type"]} — {f["detail"]}', expanded=f["severity"]=="high"):
                st.write("**Evidence:**", f["evidence"])
                st.caption("Heuristic alert: validate against endpoint, firewall, DNS and asset context.")
        if findings:
            st.download_button("Download findings JSON", json.dumps(findings, indent=2),
                               file_name="packetsage_findings.json", mime="application/json")
    with tab3:
        df = pd.DataFrame(result["flows"])
        st.dataframe(df, use_container_width=True, hide_index=True)
        st.download_button("Export flows CSV", df.to_csv(index=False),
                           file_name="packetsage_flows.csv", mime="text/csv")
    with tab4:
        st.subheader("DNS queries")
        st.dataframe(pd.DataFrame(result["dns_queries"]), use_container_width=True, hide_index=True)
        st.subheader("Observed cleartext HTTP hosts")
        st.dataframe(pd.DataFrame(result["http_hosts"]), use_container_width=True, hide_index=True)
    with tab5:
        st.warning("AI output is an analyst aid, not an incident verdict. Verify every claim against packet evidence.")
        if st.button("Generate AI incident report", type="primary"):
            with st.spinner("Generating report from metadata and heuristic findings..."):
                try:
                    st.session_state["ai_report"] = generate_ai_report(result)
                except Exception as e:
                    st.error(f"AI request failed: {e}")
        if st.session_state.get("ai_report"):
            st.markdown(st.session_state["ai_report"])
            st.download_button("Download Markdown report", st.session_state["ai_report"],
                               file_name="packetsage_ai_report.md", mime="text/markdown")
else:
    st.info("Upload a PCAP/PCAPNG capture to begin. You can create a capture in Wireshark using File → Save As.")
    st.markdown("""
    **What this project detects**
    - Possible TCP port scanning
    - High TCP SYN volume
    - Unusually long DNS labels
    - Periodic DNS query patterns
    - Cleartext HTTP requests

    **Pipeline:** PCAP → Scapy parser → flow & protocol metadata → explainable rules → optional GenAI triage report.
    """)
