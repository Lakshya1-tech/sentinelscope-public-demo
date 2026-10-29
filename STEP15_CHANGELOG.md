# Step 15 — Consolidated dashboard corrections

This version builds on the successful Step 13 Render deployment. It is a **new source package**, not an update to the live website until you commit and manually deploy it.

## User-facing corrections

1. **One evidence-first alert view:** all priority categories use the same clickable detail window. Evidence and candidate MITRE ATT&CK techniques appear automatically. No second historical ATT&CK list remains.
2. **Consistent review status:** the current targeted-screening decision replaces potentially contradictory archived narrative in the detail view. The original saved summaries and historic reviewer comments remain in the unmodified research records.
3. **No individual-alert recommendations:** historic action guidance and automatic preventive-control text are not rendered in alert details. The 10-screening-case review form still accepts human decisions.
4. **Less jargon:** no Qwen, LLM or live inference wording appears in the dashboard interface. Saved data fields and internal IDs remain intact for reproducibility.
5. **Cleaner evidence:** raw JSON blocks and large source identifiers are not shown by default; reviewers can expand the evidence source references to check provenance. Non-integer values are rounded for reading only.
6. **Cleaner navigation:** no redundant Investigations priority/hypothesis filters; no unnecessary ATT&CK-count column on the Investigations table. Main separate MITRE, Methodology and Replay pages remain removed.
7. **Clearer reviews:** "Reviewers requested more evidence" counts actual prior reviewer decisions, while the evidence-gap reason is separately visible. The current 10-case screening queue is unchanged.
8. **Header notification:** the red review indicator now sits at the right end of the top bar, with the sidebar indicator retained.
9. **Existing Review table layout preserved** as requested after verifying that horizontal scrolling works.

## Checks performed

- FastAPI release checks passed across CRITICAL, HIGH, MEDIUM and LOW.
- Offline Chromium UI simulation passed for each priority, 10-case Investigations and Analyst Reviews, and produced no JavaScript page errors.
- Protected review submission tested with a local-only secret: unauthorized submissions rejected, authorized temporary review accepted without modifying SQLite.
- Exported research data files and both SQLite files are byte-for-byte identical to Step 13.
- Updated `render.yaml` uses the quoted `'off'` setting, consistent with the manual-deployment workflow.

## Important limits

The 10 cases are a **provisional demonstration screening queue of saved Critical investigations**, not a validated judgment about every Critical alert. Other unsaved alerts can match the evidence-gap condition. None are declared safe or malicious by this change. Existing hypothetical threat interpretations remain expressly hypothetical and use only original exported numerical observations. Original event logs were not independently reviewed.

## Manual rollout

1. Back up your current working GitHub repository before changing files.
2. Extract this package outside the repository, then copy the **contents** of `sentinelscope-public-demo-main/` over the existing repository's files, keeping `.git` intact. Do not put the entire `sentinelscope-public-demo-main` folder inside the repo.
3. Confirm GitHub Desktop shows updated code and documentation; data snapshots should not change. Commit and push to `main`.
4. With Render Auto-Deploy still OFF, select **Manual Deploy → Deploy latest commit** for your existing service.
5. Refresh the website and test one alert of each priority and a selected reviewer case. Your prior successful Render deployment is the rollback point.
