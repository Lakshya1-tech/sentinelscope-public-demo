# SentinelScope — historical SOC research demonstrator

This repository contains the browser dashboard and source-backed API for a **historical research prototype**, not a live SOC. The saved dataset contains 69,511 ranked alerts, 109 historical preliminary investigations, and a source-provider index with 92,153 derived evidence records.

## Current dashboard (deployment handoff)

- Overview, Alert Queue, Investigations and Analyst Reviews.
- Clickable alerts in each display; consistent detail view for saved and unsaved cases.
- Actual exported derived evidence from the project's LANL-processing pipeline, together with candidate MITRE ATT&CK interpretations. **ATT&CK mappings are hypothetical technique associations, not verified attacks.**
- Individual alert-detail **recommendations removed** following the latest team request.
- No separate ATT&CK page, replay page, methodology page, investigation-stage selector or visible time-bin label. Original internal keys remain intact for evidence matching.
- Eight saved Critical alerts carry explicitly labelled hypothetical threat walkthroughs supported by *actual exported numerical aggregates*. No raw event was fabricated.
- The current analyst-screening queue contains **10 selected saved Critical investigations**, *not* every Critical alert. This is a provisional demo heuristic, not a determination that all other alerts are safe.
- 1,742 total Critical alerts: 1,088 have all five processed evidence contexts, while 654 have four. The missing context in those 654 is computer-hour UEBA. The same provisional gap/deviation rule matches 184 additional unsaved critical alerts outside the saved-case review queue.

## Deployment

See `DEPLOYMENT_INSTRUCTIONS.md` before changing your existing Render-linked GitHub repository. This package is intended for the **existing service**, not to create a second service or publicize a presenter key. It contains large (under 100 MB per file) binary SQLite snapshots; upload via Git/GitHub Desktop, not GitHub's browser file uploader.

Run: `pip install -r requirements.txt`, then `python VERIFY_RELEASE.py`. For local preview: `uvicorn app.main:app --host 127.0.0.1 --port 8000`.

## Research integrity and privacy

Source data, ranked scores, original reports and SQLite databases are **unchanged from Step 12**. No re-training or new inference occurs per website request. Data-bridge checksum verification ensures packaged artifacts are intact, not independently verified against the raw LANL event corpus. Confirm processed data are suitable for repository visibility before pushing.

Presenter feedback is optional and ephemeral. Only if you set `SENTINELSCOPE_DEMO_REVIEW_KEY` to a strong secret of at least 20 characters in the Render environment can authorized users submit temporary reviews. Never commit it; feedback may be visible on the public research demo and is cleared after server restart.
