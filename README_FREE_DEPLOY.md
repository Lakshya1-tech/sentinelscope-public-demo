# SentinelScope — Free Hosted Read-Only SOC Research Demo

This is a SEPARATE public demonstration copy built from your verified SentinelScope localhost backup. Do not overwrite your original local project.

## Zero-charge hosting target: Render FREE Web Service

1. Create a separate GitHub repository and upload exactly the files/folders from this ZIP. Use a separate copy, not your private localhost directory. Ensure the working database and derived evidence are appropriate to publish. DO NOT upload local `.venv`, old backups, credentials or confidential raw logs.
2. On https://dashboard.render.com/ choose New > Web Service, connect this repository, select **Free** instance. DO NOT choose any paid plan or attach persistent disks, and DO NOT add a payment method. If Free is unavailable, stop; do not proceed with a charged plan.
3. Runtime: Python. Build: `pip install -r requirements.txt`. Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. See `render.yaml` for the same settings.
4. After deploy, open the Render URL. Check `/api/health` shows 69,511 alerts, 2 saved review events and `public_read_only_demo:true`; browse 109 saved investigations and 3 saved Qwen panels.
5. Test a LOW pending alert preview; it fetches actual historical source-derived evidence without saving a new D4 investigation. Check `/api/preview/<alert_id>` returns `saved_to_database:false`.
6. Verify any POST to `/api/investigate` and `/api/reviews` returns HTTP 403; these records remain preserved on your original localhost website only.

### Limitations of the completely free tier

* Render's Free Web Service sleeps after roughly 15 minutes of inactivity, and may take about a minute to wake. Open it 2–3 minutes before the viva.
* Free local storage is EPHEMERAL across restarts/redeploys. For safety this public copy has a read-only SQLite snapshot, not publicly persisted reviewer submissions.
* Replay runs against historical D3 alerts and its progress counter is shared among visitors to the same running server. It resets if the server sleeps/restarts. It is not real-time network monitoring.
* Qwen does NOT run live in this website. Genuine saved, validated Kaggle Qwen actions are displayed for the three representative HIGH, MEDIUM and LOW alerts, plus earlier saved D4 outcomes.
* Render Free usage is quota-limited and service can be suspended when limits are reached. NO GUARANTEE of always-on availability. Without a payment method, Render's docs say quotas suspend rather than bill. Check Render's current service/pricing selections during setup.
* If a hosting provider asks for payment, credit card, PRO plan or upgrade, STOP. Zero rupees is a hard requirement.

### Included in this ZIP

- `app/` FastAPI read-only public backend, plus safe GET evidence previews
- `frontend/` same SentinelScope UI, labelled free-hosted and read-only
- `data/` historical D3 JSON, on-demand evidence, provider index, validated Qwen evidence
- `runtime/` **109 investigation and 2 reviewer-event** snapshot (read-only)
- `render.yaml` Free web plan only

No `.venv`, passwords, local private directory paths or old backups. `runtime/*.sqlite` is intentionally INCLUDED in this public deployment snapshot: verify contents before publishing to a public GitHub repo.

### Original localhost remains unchanged

The original `START_WINDOWS.bat` with writable investigations/feedback should be retained privately as your reliable fallback. This public copy intentionally does not permit anonymous writes.
