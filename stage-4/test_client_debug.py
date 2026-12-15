from fastapi.testclient import TestClient
from main import app

client = TestClient(app)

client.post("/_test/reset", json={
    "teams": [{"team_id": "t1", "token": "team-token-t1"}],
    "deployments": [{"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0,1,2,3,4,5,6]}],
    "feed_token": "feed-token",
    "scanner_token": "scanner-token",
    "ops_token": "ops-token"
})
client.post("/advisories", json={"advisory_id": "A1", "ecosystem": "wren", "package": "libz", "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50, "likelihood": 10, "day": 0}, headers={"Authorization": "Bearer feed-token", "Idempotency-Key": "k1"})
res = client.post("/advisories/A1/amendments", json={"day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, headers={"Authorization": "Bearer feed-token", "Idempotency-Key": "k2"})
print("Status:", res.status_code)
print("Body:", res.text)
