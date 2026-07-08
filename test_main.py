from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}

def test_manifest():
    response = client.get("/.well-known/isli-manifest")
    assert response.status_code == 200
    data = response.json()
    assert data["id"] == "cndp-compliance-checklist"
    assert "tools" in data

def test_get_checklist():
    response = client.post("/get-checklist")
    assert response.status_code == 200
    data = response.json()
    assert "sections" in data
    assert len(data["sections"]) > 0

def test_evaluate_compliance_low_risk():
    payload = {
        "processing_details": {
            "processes_sensitive_data": False,
            "transfers_data_abroad": False,
            "processes_state_security": False,
            "has_implemented_security_policy": True,
            "informed_data_subjects": True,
            "has_dpo": True
        }
    }
    response = client.post("/evaluate", json=payload)
    assert response.status_code == 200
    res_data = response.json()["evaluation"]
    assert res_data["risk_level"] == "Medium"  # Prior Declaration required
    assert "Prior Declaration (Article 12)" in res_data["required_formalities"]
    assert res_data["status"] == "Fully Compliant"

def test_evaluate_compliance_high_risk():
    payload = {
        "processing_details": {
            "processes_sensitive_data": True,
            "transfers_data_abroad": True,
            "processes_state_security": False,
            "has_implemented_security_policy": False,
            "informed_data_subjects": False,
            "has_dpo": False
        }
    }
    response = client.post("/evaluate", json=payload)
    assert response.status_code == 200
    res_data = response.json()["evaluation"]
    assert res_data["risk_level"] == "High"
    assert len(res_data["required_formalities"]) == 2
    assert res_data["status"] == "Action Needed"
    assert any("Article 23" in rec for rec in res_data["recommendations"])

def test_search_rules():
    response = client.post("/search-rules", json={"query": "consent"})
    assert response.status_code == 200
    data = response.json()
    assert "results" in data
    assert len(data["results"]) > 0
    assert data["results"][0]["id"] == "Article 4"
