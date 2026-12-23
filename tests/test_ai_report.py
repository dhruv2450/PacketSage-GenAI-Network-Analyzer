from src.ai_report import generate_ai_report

def test_ai_report_without_key(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    result = generate_ai_report({"summary":{}, "findings":[], "top_ports":[],
                                 "dns_queries":[], "http_hosts":[]})
    assert "not configured" in result
