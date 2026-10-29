"""Non-destructive local release checks: run from the project repository root."""
from pathlib import Path
import json, sys
from fastapi.testclient import TestClient
from app.main import app, SOURCE, TOTAL
root=Path(__file__).resolve().parent
client=TestClient(app)
assert TOTAL==69511
assert (root/'render.yaml').is_file()
assert "autoDeployTrigger: 'off'" in (root/'render.yaml').read_text()
health=client.get('/api/health').json()
assert health['ok'] and health['historical_alerts']==69511
assert health['public_read_only_demo'] and health['fresh_qwen_inference'] is False
assert client.post('/api/investigate',json={'alert_id':'D2-206-101-106'}).status_code==403
screen=client.get('/api/screening').json()
assert screen['requires_human_screening']==10
assert screen['critical_population_evidence_audit']['total_critical_alerts']==1742
assert screen['critical_population_evidence_audit']['matching_without_saved_case']==184
alerts=SOURCE['alerts']; cols={name:i for i,name in enumerate(SOURCE['alert_columns'])}
for priority in ('CRITICAL','HIGH','MEDIUM','LOW'):
    alert_id=next(row[cols['alert_id']] for row in alerts if row[cols['priority']]==priority)
    detail=client.get('/api/evidence/'+alert_id)
    assert detail.status_code==200,(priority,detail.text)
    data=detail.json()
    assert data['record_count']>=1 and data['attack_assessment']
    assert data['incident_confirmed'] is False and data['new_evidence_simulated'] is False
    print(f'{priority} evidence + MITRE: PASS')
html=(root/'frontend/SentinelScope_Localhost.html').read_text(encoding='utf-8')
assert 'Possible MITRE ATT&CK techniques' in html
for banned in ('id="view-methodology"','id="view-mitre"','id="view-replay"','All Investigation Stages','Time Bin','preventive-recommendation'):
    assert banned not in html,banned
print('Source-backed package release checks passed; no live Render deployment implied.')
