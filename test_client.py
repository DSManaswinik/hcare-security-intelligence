from fastapi.testclient import TestClient
from main import app

client = TestClient(app)
resp = client.post('/api/security/simulate/account-takeover')
print('Status code:', resp.status_code)
print('Response JSON:', resp.json())

