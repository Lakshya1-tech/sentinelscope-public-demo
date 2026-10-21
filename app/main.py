"""SentinelScope local research SOC application.

Run via: python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
Historical replay uses saved D3 results, NOT current endpoint events.
The exported SQLite is copied on first launch, never edited in place.
"""
from __future__ import annotations

import json
import os
import secrets
import hashlib
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse
from pydantic import BaseModel, Field

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / 'data'
RUNTIME = ROOT / 'runtime'
RUNTIME.mkdir(exist_ok=True)
WORKING_DATABASE = RUNTIME / 'sentinelscope_live.sqlite'
if not WORKING_DATABASE.is_file():
    raise RuntimeError('Public demo snapshot database missing; do not start without it')

SOURCE = json.loads((DATA / 'dashboard_data.json').read_text(encoding='utf-8'))
SOURCE['on_demand_evidence'] = json.loads((DATA / 'on_demand_evidence.json').read_text(encoding='utf-8'))
assert SOURCE['schema'] == 'SENTINELSCOPE_FULL_V2'
assert len(SOURCE['alerts']) == 69511 and len(SOURCE['investigations']) == 106
assert SOURCE['live_soc_feed'] is False
COLUMNS = {n: i for i, n in enumerate(SOURCE['alert_columns'])}
REPLAY_ROWS = sorted(
    SOURCE['alerts'],
    key=lambda row: (int(row[COLUMNS['time_bin']]), row[COLUMNS['alert_id']])
)
TOTAL = len(REPLAY_ROWS)
assert len({row[COLUMNS['alert_id']] for row in REPLAY_ROWS}) == TOTAL

BRIDGE_DATABASE = DATA / 'sentinelscope_source_provider_bridge.sqlite'
if not BRIDGE_DATABASE.is_file():
    raise RuntimeError('Provider bridge not installed; apply the upgrade package first')
with sqlite3.connect(f'file:{BRIDGE_DATABASE.as_posix()}?mode=ro', uri=True) as _bridge:
    assert _bridge.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert _bridge.execute('SELECT COUNT(*) FROM provider_records').fetchone()[0] == 92153

# Optional, protected and TEMPORARY reviewer demo. Never store a secret in GitHub.
# A missing or short key disables all hosted writes; the public archive stays read-only.
DEMO_REVIEW_KEY = os.environ.get('SENTINELSCOPE_DEMO_REVIEW_KEY', '')
DEMO_REVIEWS_ENABLED = len(DEMO_REVIEW_KEY) >= 20
DEMO_REVIEW_LIMIT = 50
# These review events exist ONLY in this Python process; Render restarts clear them.
demo_review_lock = threading.Lock()
demo_review_events: list[dict] = []
demo_review_statuses: dict[str, str] = {}

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None,
              title='SentinelScope Historical SOC Research API', version='1.0',
              description='Historical replay and preliminary investigations. No live telemetry or incident confirmation.')


@app.middleware('http')
async def public_read_only_guard(request: Request, call_next):
    # Replay controls only change ephemeral in-memory counters, never SQLite.
    permitted_posts = {'/api/replay/start', '/api/replay/pause', '/api/replay/reset'}
    if DEMO_REVIEWS_ENABLED:
        permitted_posts |= {'/api/reviews/demo', '/api/reviews/demo/reset'}
    if request.method not in {'GET', 'HEAD', 'OPTIONS'} and request.url.path not in permitted_posts:
        return JSONResponse({'detail': 'Public demo is read-only. Use local SentinelScope for saved investigations and feedback.'}, status_code=403)
    response = await call_next(request)
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    if request.url.path.startswith('/api/'):
        response.headers['Cache-Control'] = 'no-store'
    return response

@app.get('/api/mode')
def public_mode():
    return {'public_read_only_demo': True, 'persistent_new_investigations': False,
            'persistent_new_reviews': False, 'saved_qwen_results': True,
            'historical_replay': True, 'live_telemetry': False,
            'temporary_demo_reviews_enabled': DEMO_REVIEWS_ENABLED,
            'temporary_demo_review_limit': DEMO_REVIEW_LIMIT}


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(f'file:{WORKING_DATABASE.as_posix()}?mode=ro', uri=True, timeout=12)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    conn.execute('PRAGMA busy_timeout = 12000')
    return conn


with connect() as conn:
    assert conn.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'
    assert conn.execute('SELECT COUNT(*) FROM alert_queue').fetchone()[0] == 69511
    # Retain exactly the saved original cases plus new local evidence-backed cases.
    _original_ids = {c['alert_id'] for c in SOURCE['investigations']}
    _stored_ids = {r[0] for r in conn.execute('SELECT alert_id FROM investigations')}
    _local_ids = {r[0] for r in conn.execute(
        "SELECT alert_id FROM investigations WHERE source_group='LOCAL_DERIVED_PROVIDERS'"
    )}
    assert _original_ids.isdisjoint(_local_ids), 'Original and local investigations overlap'
    assert _stored_ids == (_original_ids | _local_ids), (
        f'Investigation audit failed: stored={len(_stored_ids)}, '
        f'original={len(_original_ids)}, local={len(_local_ids)}'
    )
    assert conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='investigation_requests'").fetchone(), 'Request table missing'


# A single local process is intended. Replay counters are ephemeral and reset when server restarts.
lock = threading.Lock()
replay = {'running': False, 'count': 0, 'start_monotonic': None, 'rate': 10}


def current_count() -> int:
    with lock:
        count = replay['count']
        if replay['running']:
            count = min(TOTAL, count + int((time.monotonic() - replay['start_monotonic']) * replay['rate']))
        if count >= TOTAL:
            replay['running'] = False
            replay['count'] = TOTAL
            replay['start_monotonic'] = None
        return count


def ensure_same_origin(request: Request) -> None:
    # Match the request Host rather than the internal HTTP scheme: Render's HTTPS
    # reverse proxy may terminate TLS before forwarding HTTP to uvicorn.
    origin = request.headers.get('origin')
    if origin:
        parsed = urlsplit(origin)
        expected_host = request.headers.get('host', '').lower()
        if parsed.scheme not in {'http', 'https'} or not parsed.netloc or parsed.netloc.lower() != expected_host:
            raise HTTPException(403, 'Cross-origin writes are disabled')


@app.get('/')
def index():
    return FileResponse(ROOT / 'frontend' / 'SentinelScope_Localhost.html', media_type='text/html')


@app.get('/api/health')
def health():
    with connect() as conn:
        check = conn.execute('PRAGMA integrity_check').fetchone()[0]
        count = conn.execute('SELECT COUNT(*) FROM analyst_feedback_events').fetchone()[0]
    return {'ok': check == 'ok', 'database_integrity': check, 'feedback_events': count,
            'historical_alerts': TOTAL, 'live_telemetry': False, 'fresh_qwen_inference': False,
            'public_read_only_demo': True,
            'temporary_demo_reviews_enabled': DEMO_REVIEWS_ENABLED,
            'temporary_demo_review_events': len(demo_review_events)}


@app.get('/api/data')
def data():
    # Immutable Kaggle snapshot plus persisted NEW locally created derived-evidence cases.
    # No modification to the original 106 D4 reports or original priority scores.
    with connect() as conn:
        new_cases = [json.loads(row['report_json']) for row in conn.execute(
            "SELECT report_json FROM investigations WHERE source_group='LOCAL_DERIVED_PROVIDERS' ORDER BY rowid")]
    if not new_cases:
        return SOURCE
    current = dict(SOURCE)
    current['investigations'] = SOURCE['investigations'] + new_cases
    created = {x['alert_id']: x for x in new_cases}
    ididx = COLUMNS['alert_id']; stageidx = COLUMNS['investigation_stage']
    evidx = COLUMNS['evidence_count']; hypidx = COLUMNS['hypothesis_count']
    current['alerts'] = []
    for original in SOURCE['alerts']:
        if original[ididx] not in created:
            current['alerts'].append(original)
        else:
            row = list(original)
            row[stageidx] = 'D4_PRELIMINARY_REVIEW_PENDING'
            row[evidx] = created[row[ididx]]['evidence_count']
            row[hypidx] = 0
            current['alerts'].append(row)
    current['summary'] = dict(SOURCE['summary'])
    current['summary']['preliminary_investigations'] = len(current['investigations'])
    current['summary']['alerts_awaiting_d4'] = TOTAL - len(current['investigations'])
    current['summary']['evidence_references'] = 525 + sum(x['evidence_count'] for x in new_cases)
    current['locally_generated_derived_evidence_cases'] = len(new_cases)
    return current


@app.get('/api/stats')
def stats():
    with connect() as conn:
        requests = conn.execute('SELECT COUNT(*) FROM investigation_requests').fetchone()[0]
        feedback = conn.execute('SELECT COUNT(*) FROM analyst_feedback_events').fetchone()[0]
        reviews = {row['review_status']: row['n'] for row in conn.execute(
            'SELECT review_status, COUNT(*) AS n FROM analyst_review_tasks GROUP BY review_status')}
    return {'summary': SOURCE['summary'], 'review_counts': reviews,
            'feedback_events': feedback, 'evidence_requests': requests,
            'historical_replay_not_live_telemetry': True}


@app.get('/api/alerts')
def get_alerts(priority: Literal['CRITICAL','HIGH','MEDIUM','LOW'] | None = None,
               query: str = Query('', max_length=120), page: int = Query(1,ge=1),
               page_size: int = Query(25,ge=1,le=100)):
    filters=[]; args=[]
    if priority: filters.append('priority = ?'); args.append(priority)
    if query:
        filters.append('(alert_id LIKE ? OR user_id LIKE ? OR computer_id LIKE ?)')
        term=f'%{query}%'; args.extend([term, term, term])
    where = (' WHERE '+' AND '.join(filters)) if filters else ''
    with connect() as conn:
        total = conn.execute('SELECT COUNT(*) FROM alert_queue'+where, args).fetchone()[0]
        rows = [dict(row) for row in conn.execute(
            'SELECT * FROM alert_queue'+where+' ORDER BY source_csv_order LIMIT ? OFFSET ?',
            [*args,page_size,(page-1)*page_size])]
    return {'total':total,'page':page,'page_size':page_size,'alerts':rows}


@app.get('/api/investigations/{alert_id}')
def get_investigation(alert_id: str):
    with connect() as conn:
        row = conn.execute('SELECT * FROM investigations WHERE alert_id = ?', (alert_id,)).fetchone()
        if row is None:
            alert = conn.execute('SELECT alert_id FROM alert_queue WHERE alert_id=?',(alert_id,)).fetchone()
            if alert is None: raise HTTPException(404, 'Unknown D3 alert')
            raise HTTPException(404, 'No D4 investigation yet; source evidence providers are not included in this ZIP')
        refs = [dict(v) for v in conn.execute('SELECT evidence_id, provider, source_file, content_hash FROM evidence_references WHERE alert_id=?', (alert_id,))]
        review = conn.execute('SELECT review_status FROM analyst_review_tasks WHERE alert_id=?',(alert_id,)).fetchone()
    return {'case':json.loads(row['report_json']), 'evidence_references':refs,
            'review_status':demo_review_statuses.get(alert_id, review['review_status'] if review else 'PENDING_REVIEW'),
            'raw_source_events_verified':False, 'incident_confirmed':False}


@app.get('/api/reviews/state')
def review_state():
    with connect() as conn:
        tasks = conn.execute('SELECT alert_id, review_status FROM analyst_review_tasks').fetchall()
        events = [dict(row) for row in conn.execute(
            'SELECT feedback_id, alert_id, reviewer, action, rationale, created_at_utc FROM analyst_feedback_events ORDER BY created_at_utc')]
    saved_statuses = {row['alert_id']:row['review_status'] for row in tasks}
    with demo_review_lock:
        current_statuses = {**saved_statuses, **demo_review_statuses}
        current_events = events + [dict(event) for event in demo_review_events]
        demo_count = len(demo_review_events)
    return {'source': 'PUBLIC_SNAPSHOT_PLUS_EPHEMERAL_DEMO' if DEMO_REVIEWS_ENABLED else 'PUBLIC_READ_ONLY_SNAPSHOT',
            'offline_read_only': True, 'temporary_demo_reviews_enabled': DEMO_REVIEWS_ENABLED,
            'temporary_demo_events': demo_count, 'saved_snapshot_events': len(events),
            'task_statuses': current_statuses, 'events': current_events}


class ReviewInput(BaseModel):
    alert_id: str = Field(min_length=3,max_length=120)
    reviewer: str = Field(min_length=2,max_length=60)
    action: Literal['REQUEST_MORE_EVIDENCE','ESCALATE_FOR_REVIEW','COMMENT_ONLY']
    rationale: str = Field(min_length=12,max_length=3000)


@app.post('/api/reviews')
def write_review(payload: ReviewInput, request: Request):
    ensure_same_origin(request)
    reviewer = payload.reviewer.strip(); rationale = payload.rationale.strip()
    if len(reviewer)<2 or len(rationale)<12:
        raise HTTPException(422, 'Reviewer alias and a meaningful rationale are required')
    event_id = 'LOCAL-AF-'+uuid.uuid4().hex
    now = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        row = conn.execute('SELECT review_status FROM analyst_review_tasks WHERE alert_id=?',(payload.alert_id,)).fetchone()
        if row is None:
            raise HTTPException(404,'Only saved D4 investigations accept formal analyst review')
        status = {'REQUEST_MORE_EVIDENCE':'NEEDS_MORE_EVIDENCE',
                  'ESCALATE_FOR_REVIEW':'ESCALATED_FOR_REVIEW',
                  'COMMENT_ONLY':row['review_status']}[payload.action]
        conn.execute('INSERT INTO analyst_feedback_events (feedback_id,alert_id,reviewer,action,rationale,created_at_utc) VALUES(?,?,?,?,?,?)',
                     (event_id,payload.alert_id,reviewer,payload.action,rationale,now))
        conn.execute('UPDATE analyst_review_tasks SET review_status=?, reviewer=?, updated_at_utc=? WHERE alert_id=?',
                     (status,reviewer,now,payload.alert_id))
        conn.commit()
    return {'saved':True,'feedback_id':event_id, 'alert_id':payload.alert_id,
            'review_status':status, 'incident_status':'UNDETERMINED'}


def require_demo_presenter(request: Request):
    # Header-only secret: not in URL, JavaScript code, source repository or logs.
    ensure_same_origin(request)
    if not DEMO_REVIEWS_ENABLED:
        raise HTTPException(403, 'Protected demo reviews are disabled on this server')
    candidate = request.headers.get('x-sentinelscope-demo-key', '')
    if not candidate or len(candidate) > 256 or not secrets.compare_digest(
            candidate.encode('utf-8'), DEMO_REVIEW_KEY.encode('utf-8')):
        raise HTTPException(403, 'Invalid presenter key. Public access is read-only')


@app.post('/api/reviews/demo')
def submit_temporary_demo_review(payload: ReviewInput, request: Request):
    require_demo_presenter(request)
    reviewer = payload.reviewer.strip()
    rationale = payload.rationale.strip()
    if len(reviewer) < 2 or len(rationale) < 12:
        raise HTTPException(422, 'Reviewer alias and meaningful rationale are required')
    with connect() as conn:
        saved = conn.execute('SELECT review_status FROM analyst_review_tasks WHERE alert_id=?',
                             (payload.alert_id,)).fetchone()
        if saved is None:
            raise HTTPException(404, 'Only 109 saved D4 investigations accept a demo review')
    with demo_review_lock:
        if len(demo_review_events) >= DEMO_REVIEW_LIMIT:
            raise HTTPException(409, 'Demo review limit reached. Presenter can reset temporary reviews')
        previous = demo_review_statuses.get(payload.alert_id, saved['review_status'])
        status = {'REQUEST_MORE_EVIDENCE': 'NEEDS_MORE_EVIDENCE',
                  'ESCALATE_FOR_REVIEW': 'ESCALATED_FOR_REVIEW',
                  'COMMENT_ONLY': previous}[payload.action]
        event = {'feedback_id': 'DEMO-AF-' + uuid.uuid4().hex,
                 'alert_id': payload.alert_id, 'reviewer': reviewer,
                 'action': payload.action, 'rationale': rationale,
                 'created_at_utc': datetime.now(timezone.utc).isoformat(),
                 'temporary_demo': True}
        demo_review_events.append(event)
        demo_review_statuses[payload.alert_id] = status
    return {'saved_to_database': False, 'temporary_demo_review': True,
            'feedback_id': event['feedback_id'], 'alert_id': payload.alert_id,
            'review_status': status, 'incident_status': 'UNDETERMINED'}


@app.post('/api/reviews/demo/reset')
def reset_temporary_demo_reviews(request: Request):
    require_demo_presenter(request)
    with demo_review_lock:
        removed = len(demo_review_events)
        demo_review_events.clear()
        demo_review_statuses.clear()
    return {'temporary_demo_reviews_removed': removed,
            'sqlite_snapshot_unchanged': True, 'saved_to_database': False}


class InvestigationRequestInput(BaseModel):
    alert_id: str = Field(min_length=3,max_length=120)
    reviewer: str = Field(min_length=2,max_length=60)
    note: str = Field(min_length=12,max_length=1500)


@app.get('/api/investigation-requests')
def get_investigation_requests(alert_id: str | None = None):
    with connect() as conn:
        if alert_id:
            rows=conn.execute('SELECT * FROM investigation_requests WHERE alert_id=? ORDER BY created_at_utc DESC',(alert_id,))
        else:
            rows=conn.execute('SELECT * FROM investigation_requests ORDER BY created_at_utc DESC LIMIT 250')
        return {'requests':[dict(r) for r in rows]}


@app.post('/api/investigation-requests')
def request_evidence(payload: InvestigationRequestInput, request: Request):
    ensure_same_origin(request)
    reviewer = payload.reviewer.strip(); note = payload.note.strip()
    if len(reviewer)<2 or len(note)<12:raise HTTPException(422, 'Please give reviewer alias and reason')
    event_id='LOCAL-REQ-'+uuid.uuid4().hex
    now = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        alert = conn.execute('SELECT investigation_stage,priority FROM alert_queue WHERE alert_id=?',(payload.alert_id,)).fetchone()
        if alert is None:raise HTTPException(404,'Unknown D3 alert')
        if alert['investigation_stage'] == 'D4_PRELIMINARY_REVIEW_PENDING':
            raise HTTPException(409,'Already investigated; use the formal analyst review form')
        conn.execute('INSERT INTO investigation_requests (request_id, alert_id, reviewer, note, status, created_at_utc) VALUES (?,?,?,?,?,?)',
                     (event_id,payload.alert_id,reviewer,note,'SOURCE_EVIDENCE_REQUIRED',now))
        conn.commit()
    return {'saved':True,'request_id':event_id, 'alert_id':payload.alert_id,'priority':alert['priority'],
            'status':'SOURCE_EVIDENCE_REQUIRED', 'd4_case_created':False,'incident_status':'UNDETERMINED'}


class ReplayStart(BaseModel):
    rate: int = Field(default=10,ge=1,le=100)


@app.get('/api/replay/status')
def replay_status():
    count = current_count()
    return {'running':replay['running'],'released':count,'total':TOTAL,'rate':replay['rate'],
            'mode':'HISTORICAL_REPLAY', 'live_soc_feed':False, 'completed':count==TOTAL}


@app.post('/api/replay/start')
def replay_start(payload: ReplayStart, request: Request):
    ensure_same_origin(request)
    elapsed_count=current_count()
    with lock:
        replay['count'] = elapsed_count
        replay['rate'] = payload.rate
        if replay['count'] < TOTAL:
            replay['running'] = True
            replay['start_monotonic'] = time.monotonic()
    return replay_status()


@app.post('/api/replay/pause')
def replay_pause(request: Request):
    ensure_same_origin(request)
    count=current_count()
    with lock:
        replay['running'] = False
        replay['count'] = count
        replay['start_monotonic'] = None
    return replay_status()


@app.post('/api/replay/reset')
def replay_reset(request: Request):
    ensure_same_origin(request)
    with lock:
        replay.update({'running':False,'count':0,'start_monotonic':None})
    return replay_status()


@app.get('/api/replay/events')
def replay_events(cursor: int = Query(0,ge=0), limit: int=Query(500,ge=1,le=2000)):
    count = current_count()
    lo=min(cursor,count)
    hi=min(lo+limit,count)
    rows = REPLAY_ROWS[lo:hi]
    return {'cursor':lo, 'next_cursor':hi, 'released':count,
            'events':[{'alert_id':r[COLUMNS['alert_id']], 'priority':r[COLUMNS['priority']],
                       'time_bin':r[COLUMNS['time_bin']], 'score':r[COLUMNS['priority_score']]}
                      for r in rows], 'historical_replay':True}



# --- D5 provider bridge: saved, derived historical records only. NO fresh Qwen. ---

def _provider_key(*parts: str) -> str:
    return json.dumps([str(part) for part in parts], ensure_ascii=False, separators=(',', ':'))


def _provider_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(f'file:{BRIDGE_DATABASE.as_posix()}?mode=ro', uri=True, timeout=12)
    conn.row_factory = sqlite3.Row
    return conn


def _evidence_for_alert(alert: sqlite3.Row) -> tuple[list[dict], list[str]]:
    user, computer, time_bin = alert['user_id'], alert['computer_id'], alert['time_bin']
    requested = [
        ('GRAPH', _provider_key(user, computer, time_bin), 'User–computer–time graph edge'),
        ('UEBA_USER', _provider_key(user, time_bin), 'User and time-bin aggregate (broader than graph)'),
        ('UEBA_COMPUTER', _provider_key(computer, time_bin), 'Computer and time-bin context'),
        ('GNN', _provider_key('USER', user), 'Entity-level GNN USER score; not time-specific'),
        ('GNN', _provider_key('COMPUTER', computer), 'Entity-level GNN COMPUTER score; not time-specific'),
    ]
    found=[]; missing=[]
    with _provider_conn() as provider_db:
        for provider, key, scope in requested:
            record=provider_db.execute(
                'SELECT source_file, attributes_json, content_sha256 FROM provider_records '
                'WHERE provider=? AND source_key=?', (provider, key)).fetchone()
            if record is None:
                missing.append(provider + ' / ' + scope)
                continue
            raw=record['attributes_json']
            if hashlib.sha256(raw.encode('utf-8')).hexdigest() != record['content_sha256']:
                raise HTTPException(500, 'Provider evidence checksum mismatch')
            attributes=json.loads(raw)
            if any(any(part in k.lower() for part in ('redteam','ground_truth','label','target'))
                   for k in attributes):
                raise HTTPException(500,'Ground-truth field found in provider payload')
            kind = (scope.split(' GNN ')[-1] if provider=='GNN' else None)
            provider_name = provider if kind is None else provider + '_' + kind.split(' ')[0]
            token = (provider + ':' + key + ':' + record['content_sha256']).encode('utf-8')
            evidence_id='D5-SRC-'+hashlib.sha256(token).hexdigest()[:20]
            found.append({
                'provider': provider_name,
                'evidence_id': evidence_id,
                'source_file':record['source_file'],
                'source_key': json.loads(key),
                'source_scope':scope,
                'observed_values':attributes,
                'content_hash':record['content_sha256'],
                'source_verification':'EXPORTED_DERIVED_RECORD_SHA256_VALIDATED',
            })
    return found,missing


@app.get('/api/preview/{alert_id}')
def read_only_investigation_preview(alert_id: str):
    with connect() as conn:
        alert = conn.execute('SELECT * FROM alert_queue WHERE alert_id=?', (alert_id,)).fetchone()
        if alert is None:
            raise HTTPException(404, 'Unknown historical D3 alert')
        if conn.execute('SELECT 1 FROM investigations WHERE alert_id=?', (alert_id,)).fetchone():
            raise HTTPException(409, 'This alert already has a saved investigation; open that case')
    evidence, missing = _evidence_for_alert(alert)
    providers = {r['provider'] for r in evidence}
    if not {'GRAPH','UEBA_USER','GNN_USER'}.issubset(providers):
        raise HTTPException(409, 'Insufficient exact-matched derived evidence for preview')
    graph = next(r['observed_values'] for r in evidence if r['provider'] == 'GRAPH')
    ueba = next(r['observed_values'] for r in evidence if r['provider'] == 'UEBA_USER')
    summary = (
        f"Read-only unsaved preview for historical alert {alert['alert_id']}, "
        f"priority {alert['priority']} (rank score {alert['priority_score']:.4f}, not an attack probability). "
        f"Its graph user-computer-time edge has {graph.get('auth_count','unavailable')} authentication events "
        f"({graph.get('failed_auth_count','unavailable')} failed). Separately, the wider user-time UEBA "
        f"record has {ueba.get('auth_count','unavailable')} authentications "
        f"({ueba.get('failed_auth_count','unavailable')} failed). "
        "These aggregate counts have different scopes and must NOT be added. "
        "Any GNN values are precomputed entity-level indicators, not time-specific attack proof. "
        "Raw source logs have not been independently verified. No new Qwen inference was run. "
        "No report or analyst decision is saved by this public preview."
    )
    case = {
        'alert_id': alert['alert_id'], 'source_group': 'PUBLIC_READ_ONLY_PREVIEW',
        'priority': alert['priority'], 'priority_score': alert['priority_score'],
        'user': alert['user_id'], 'computer': alert['computer_id'],
        'time_bin': alert['time_bin'], 'case_status': 'UNSAVED_EVIDENCE_PREVIEW',
        'evidence_count': len(evidence), 'evidence_ids': [e['evidence_id'] for e in evidence],
        'derived_evidence': evidence, 'missing_provider_contexts': missing,
        'sufficiency_assessment': 'DERIVED_CONTEXT_ONLY; RAW_LOGS_NOT_VERIFIED',
        'mitre_hypotheses': [], 'mitre_assessments': [],
        'llm_status': 'NOT_RUN_IN_PUBLIC_PREVIEW',
        'selected_analyst_action': 'VERIFY_RAW_SOURCE_LOGS',
        'analyst_action_origin': 'DETERMINISTIC_SAFETY_RULE_NOT_LLM',
        'trusted_summary': summary, 'llm_draft_status': 'NO_LLM_OUTPUT_CREATED',
        'incident_status': 'UNDETERMINED', 'human_review_required': True,
        'raw_event_verification': False,
    }
    return {'case': case, 'saved_to_database': False, 'fresh_qwen_inference': False,
            'incident_confirmed': False, 'public_read_only_demo': True}


class InvestigateInput(BaseModel):
    alert_id: str = Field(min_length=4,max_length=120)


@app.post('/api/investigate')
def investigate(payload: InvestigateInput, request: Request):
    ensure_same_origin(request)
    now = datetime.now(timezone.utc).isoformat()
    with connect() as conn:
        conn.execute('BEGIN IMMEDIATE')
        alert = conn.execute('SELECT * FROM alert_queue WHERE alert_id=?', (payload.alert_id,)).fetchone()
        if alert is None:
            raise HTTPException(404,'Alert ID not in the historical D3 queue')
        existing=conn.execute('SELECT source_group FROM investigations WHERE alert_id=?', (payload.alert_id,)).fetchone()
        if existing:
            return {'created':False,'already_exists':True,'alert_id':payload.alert_id,
                    'source_group':existing['source_group'], 'incident_status':'UNDETERMINED'}
        evidence,missing = _evidence_for_alert(alert)
        providers={r['provider'] for r in evidence}
        if not {'GRAPH','UEBA_USER','GNN_USER'}.issubset(providers):
            raise HTTPException(409, 'Insufficient exact-matched derived provider evidence; no case created')
        graph = next(r['observed_values'] for r in evidence if r['provider']=='GRAPH')
        user_ueba = next(r['observed_values'] for r in evidence if r['provider']=='UEBA_USER')
        # Source scopes are deliberately kept distinct; counts MUST NOT be summed.
        summary = (
            f"Historical alert {alert['alert_id']} is prioritized {alert['priority']} "
            f"(D3 rank score {alert['priority_score']:.4f}, not an attack probability). "
            f"A source-matched graph edge for this user, computer and time bin "
            f"records {graph.get('auth_count', 'unavailable')} authentication events "
            f"({graph.get('failed_auth_count','unavailable')} failed). "
            f"Separately, the broader user-and-time-bin UEBA aggregate records "
            f"{user_ueba.get('auth_count','unavailable')} authentication events "
            f"({user_ueba.get('failed_auth_count','unavailable')} failed). "
            f"These are different aggregation scopes and must not be added together. "
            f"The GNN scores are saved entity-level anomaly indicators, not time-specific attack conclusions. "
            f"This local investigation has no fresh Qwen inference and no independently verified raw events. "
            f"Human review and raw-log verification are required."
        )
        report={
            'alert_id':alert['alert_id'], 'source_group':'LOCAL_DERIVED_PROVIDERS',
            'priority':alert['priority'], 'priority_score':alert['priority_score'],
            'user':alert['user_id'], 'computer':alert['computer_id'],
            'time_bin':alert['time_bin'],
            'case_status':'PRELIMINARY_INVESTIGATION_AWAITING_REVIEW',
            'evidence_count':len(evidence), 'evidence_ids':[r['evidence_id'] for r in evidence],
            'derived_evidence':evidence, 'missing_provider_contexts':missing,
            'sufficiency_assessment': 'DERIVED_CONTEXT_ONLY; RAW_LOGS_NOT_VERIFIED',
            'mitre_hypotheses':[], 'mitre_assessments':[],
            'llm_status':'NOT_RUN_IN_LOCALHOST',
            'selected_analyst_action':'VERIFY_RAW_SOURCE_LOGS',
            'analyst_action_origin':'DETERMINISTIC_SAFETY_RULE_NOT_LLM',
            'trusted_summary':summary, 'llm_draft_status':'NO_LLM_OUTPUT_CREATED',
            'incident_status':'UNDETERMINED', 'human_review_required':True,
            'raw_event_verification':False, 'created_at_utc':now,
        }
        conn.execute('INSERT INTO investigations '
                     '(alert_id,source_group,priority,case_status,evidence_count,hypothesis_count,incident_status,human_review_required,report_json) '
                     'VALUES (?,?,?,?,?,?,?,?,?)',
                     (alert['alert_id'],report['source_group'],report['priority'],report['case_status'],
                      len(evidence),0,'UNDETERMINED',1,json.dumps(report,separators=(',',':'))))
        for record in evidence:
            conn.execute('INSERT INTO evidence_references (alert_id,evidence_id,provider,source_file,content_hash) '
                         'VALUES (?,?,?,?,?)', (alert['alert_id'], record['evidence_id'], record['provider'],
                             record['source_file'],record['content_hash']))
        conn.execute('UPDATE alert_queue SET investigation_stage=?, evidence_count=?, hypothesis_count=? '
                     'WHERE alert_id=?',('D4_PRELIMINARY_REVIEW_PENDING',len(evidence),0,alert['alert_id']))
        conn.execute('INSERT INTO analyst_review_tasks '
                     '(alert_id,review_status,reviewer,created_at_utc,updated_at_utc) '
                     'VALUES (?,?,?,?,?)', (alert['alert_id'],'PENDING_REVIEW',None,now,None))
        conn.commit()
    return {'created':True,'alert_id':payload.alert_id,'priority':alert['priority'],
            'evidence_references':len(evidence),'missing_provider_contexts':missing,
            'llm_inference_run':False,'incident_status':'UNDETERMINED',
            'source_group':'LOCAL_DERIVED_PROVIDERS'}
