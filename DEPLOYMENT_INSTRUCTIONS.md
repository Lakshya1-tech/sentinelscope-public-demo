# Deploy the latest SentinelScope version to the EXISTING Render website

This release builds on the already deployed Step 13 version. It updates the evidence and review presentation without modifying the original databases or model results. Do not modify/retrain the Kaggle notebook to deploy a frontend change.

## 1. Keep a rollback copy

Keep your current successful Step 13 deployment or GitHub commit as the rollback reference. In your existing GitHub repo, create a commit or branch capturing the prior live version before replacing files. **Never replace a private repository with a new public one without reviewing the included processed data.**

## 2. Update the EXISTING GitHub repository

- The project contains `data/sentinelscope_source_provider_bridge.sqlite` (~56 MB). GitHub's browser uploader limits each file to 25 MiB. Use GitHub Desktop or normal `git` over HTTPS/SSH instead.
- In GitHub Desktop, open the local clone of the repository already connected to your Render service, then choose Repository -> Show in Explorer.
- Extract this ZIP, open its `sentinelscope-public-demo-main/` folder, and copy **the contents of that folder** into the root of your existing repo (or the configured Render Root Directory). Do not copy the top-level folder itself as an extra nested directory.
- Replace `app/`, `frontend/`, `data/`, `runtime/`, `render.yaml`, and `requirements.txt` with this release's versions, and add `README.md`, `DEPLOYMENT_INSTRUCTIONS.md`, and `VERIFY_RELEASE.py`. Keep your existing `.git` directory.
- Review the GitHub Desktop diff carefully: the source and data must match this release; no credentials or local raw LANL logs should be uploaded. Commit and push.

## 3. Deploy the newest commit on the EXISTING Render service

- Open https://dashboard.render.com and select the existing service which already serves `https://sentinelscope-public-demo.onrender.com/`. Do **not** create a second Render service.
- Check the connected GitHub repository and branch in Settings. Ensure the new commit has arrived.
- If Auto-Deploy is **Off**, go to Deploys -> Manual Deploy -> **Deploy latest commit**. If Auto-Deploy is enabled, check whether Render has already started building that new commit; avoid starting a duplicate deploy.
- Ensure Build Command: `pip install -r requirements.txt` and Start Command: `uvicorn app.main:app --host 0.0.0.0 --port $PORT`. Remain on the Free plan if that is the selected service plan.
- Do not publish `SENTINELSCOPE_DEMO_REVIEW_KEY`. Set/update it only in the service's Environment settings if temporary presenter review is needed.

## 4. Verify the ACTUAL live website

After Render reports a successful deploy, open `https://sentinelscope-public-demo.onrender.com/api/health`: confirm `ok: true`, `historical_alerts: 69511`, `public_read_only_demo: true`, and `live_telemetry: false`.

On the main page, check: (1) Overview and Alert Queue load; (2) Critical, High, Medium and Low alerts can each be opened; (3) each detail panel shows source-backed evidence and possible MITRE ATT&CK; (4) no individual alert recommendations or outdated archived human-review instructions; (5) Investigations and Analyst Reviews each display 10 demo-screening cases; (6) red badges show 10 in the sidebar and at the top right; (7) no separate ATT&CK/Methodology/Replay pages or visible stage/time-bin labels.

If the live site differs from the local test, check Render's log and deployment commit SHA before taking further action. Avoid claiming any new attack confirmation, real-time incident assessment, or validated full-population screening.

## Rollback if necessary

On the existing Render service's Deploys page, select a previous successful deployment and use **Rollback**. If its build is no longer available, revert to the saved GitHub commit and redeploy.

## Scientific limitation to disclose during demonstration

The 10 saved cases selected for manual-screening do **not** exhaust all 1,742 Critical alerts: 184 unsaved Critical alerts match the same provisional evidence-gap rule and have no saved investigation. The screening rule is not a proven way to declare other alerts safe. Every threat scenario remains explicitly hypothetical and uses verified processed-schema attributes, not invented raw events.
