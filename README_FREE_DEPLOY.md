# SentinelScope — Free Hosted SOC Research Demo + Protected Temporary Analyst Reviews

This is a SEPARATE public demonstration copy built from your verified SentinelScope localhost backup. Do not overwrite your original local project. Historical research artifacts and the bundled SQLite are read-only; authorized presenters may now add temporary feedback in memory.

## Zero-charge hosting target: Render FREE Web Service

1. Create a separate GitHub repository and upload exactly the files/folders from this ZIP. Use a separate copy, not your private localhost directory. Ensure the working database and derived evidence are appropriate to publish. DO NOT upload local `.venv`, old backups, credentials or confidential raw logs.
2. On https://dashboard.render.com/ choose New > Web Service, connect this repository, select **Free** instance. DO NOT choose any paid plan or attach persistent disks, and DO NOT add a payment method. If Free is unavailable, stop; do not proceed with a charged plan.
3. Runtime: Python. Build: `pip install -r requirements.txt`. Start: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. See `render.yaml` for the same settings.
4. After deploy, open the Render URL. Check `/api/health` shows 69,511 alerts, 2 saved review events and `public_read_only_demo:true`; browse 109 saved investigations and 3 saved Qwen panels.
5. Test a LOW pending alert preview; it fetches actual historical source-derived evidence without saving a new D4 investigation. Check `/api/preview/<alert_id>` returns `saved_to_database:false`.
6. Verify any POST to `/api/investigate` and `/api/reviews` returns HTTP 403; existing records remain preserved on the original localhost website. The distinct `/api/reviews/demo` endpoint accepts only a valid private presenter key, stores temporary feedback in process memory and DOES NOT change SQLite. See `DEMO_PRESENTATION_STEPS.md`.

### Limitations of the completely free tier

* Render's Free Web Service sleeps after roughly 15 minutes of inactivity, and may take about a minute to wake. Open it 2–3 minutes before the viva.
* Free local storage is EPHEMERAL across restarts/redeploys. For safety this public copy has a read-only SQLite snapshot. Protected temporary demo reviewer submissions live in memory ONLY; they disappear after sleep/restart/redeploy. Existing two snapshot review records never change.
* Replay runs against historical D3 alerts and its progress counter is shared among visitors to the same running server. It resets if the server sleeps/restarts. It is not real-time network monitoring.
* Qwen does NOT run live in this website. Genuine saved, validated Kaggle Qwen actions are displayed for the three representative HIGH, MEDIUM and LOW alerts, plus earlier saved D4 outcomes.
* Render Free usage is quota-limited and service can be suspended when limits are reached. NO GUARANTEE of always-on availability. Without a payment method, Render's docs say quotas suspend rather than bill. Check Render's current service/pricing selections during setup.
* If a hosting provider asks for payment, credit card, PRO plan or upgrade, STOP. Zero rupees is a hard requirement.

### Included in this ZIP

- `app/` FastAPI read-only research backend, safe GET evidence previews and password-protected temporary analyst-review demo endpoints
- `frontend/` same SentinelScope UI, with a protected interactive human-review form
- `data/` historical D3 JSON, on-demand evidence, provider index, validated Qwen evidence
- `runtime/` **109 investigation and 2 reviewer-event** snapshot (read-only)
- `render.yaml` Free web plan only

No `.venv`, passwords, local private directory paths or old backups. `runtime/*.sqlite` is intentionally INCLUDED in this public deployment snapshot: verify contents before publishing to a public GitHub repo.

### Original localhost remains unchanged

The original `START_WINDOWS.bat` with writable investigations/feedback should be retained privately as your reliable fallback. This public copy intentionally does not permit anonymous writes.

### Protected Analyst Review Demo update

* Configure a **unique, strong key at least 20 characters long** as the Render environment variable `SENTINELSCOPE_DEMO_REVIEW_KEY`. Never place the key in GitHub, screenshots, project notes, or a `.env` file committed to Git. With no valid key, the public site remains fully read-only.
* Visitors without the key can read saved and temporary events, **not submit** changes. All temporary review submissions are publicly visible; use fictitious reviewer aliases and nonconfidential rationales.
* Demo flow: Investigations → saved alert (try `D2-325-22-2294`) → source evidence and Qwen analysis → Human analyst review → submit reviewer alias, action, rationale and private key. The analyst-review status and list update immediately.
* Presenter can reset temporary reviews using the private key in the Analyst Reviews tab. The existing 2 SQLite snapshot events are preserved. The server caps temporary events at 50 per process to avoid unlimited accumulation.
* No fresh GPU inference, incident auto-confirmation or persistent public writes are added. Keep your laptop's original working backup.
