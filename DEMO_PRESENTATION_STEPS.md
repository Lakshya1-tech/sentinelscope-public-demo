# Protected Analyst Review Demo — Update and Presentation Guide

## What changes, exactly?
- This is an **incremental patch** to an already working free Render deployment. The 69,511 historical alerts, 109 saved D4 investigations, 2 original human feedback events, historical replay, read-only evidence preview and saved Qwen recommendations are retained.
- New: A presenter-only form submits **temporary** (in-memory) feedback, updates review status and shows the event in Analyst Reviews immediately. Anyone can view the public result but only someone who knows the secret can submit or reset. The SQLite research database never changes.
- New: A presenter-only reset on the Analyst Reviews tab clears just the temporary events.
- This does **not** add fresh Qwen inference, live telemetry or permanent cloud storage.

## Update steps (Windows / GitHub Desktop)
1. Confirm your working live site remains unchanged and GitHub Desktop displays repository `sentinelscope-public-demo` on `main`.
2. From this patch ZIP, copy `app/main.py` and `frontend/SentinelScope_Localhost.html` into the corresponding existing folders in the local `sentinelscope-public-demo` GitHub repository. Choose **Replace files**. (Do not replace the original `SentinelScope_Localhost` private backup folder or delete any data, `.sqlite` or other files.)
3. Copy updated `README_FREE_DEPLOY.md` to the repo root and `DEMO_PRESENTATION_STEPS.md` to the repo root (optional for deployment, recommended for documentation).
4. In GitHub Desktop verify only **code/documentation changes**, with no database/data deletion. Commit e.g. `Add protected temporary analyst review demo`, then **Push origin**.
5. In Render dashboard, select the existing Web Service `sentinelscope-public-demo` → **Environment**. Add an environment variable exactly named `SENTINELSCOPE_DEMO_REVIEW_KEY`. Set its value to a **new, private, unique presenter password at least 20 characters long**. Do not reuse a personal password or put it in GitHub or send it through ChatGPT. Keep the key for the presentation; its value should never appear in screenshots.
6. Render may deploy after saving the environment. When needed, in the existing Render service use **Manual Deploy → Deploy latest commit** to deploy the new GitHub code. Confirm $0 Free still selected; never buy a paid tier.
7. Visit `https://sentinelscope-public-demo.onrender.com/api/mode` and confirm `temporary_demo_reviews_enabled:true`, `persistent_new_reviews:false`. If false, confirm the variable name/length and restart or redeploy.
8. Open the website and navigate to Investigations; open `D2-325-22-2294`. Scroll below its evidence/Qwen results to **Submit human review · protected temporary demo**.
9. Demo input example: reviewer alias `PRESENTER_ANALYST`; action `REQUEST_MORE_EVIDENCE`; rationale `I need independent authentication-log verification before any incident determination.`; enter **your private presenter key**. Submit.
10. Check the result status `NEEDS_MORE_EVIDENCE`, then open **Analyst Reviews** to see the new entry labelled **TEMPORARY DEMO**. The original 2 saved feedback events remain.
11. To rehearse again, in Analyst Reviews enter your private presenter key in the reset form and click **Reset temporary demo reviews**. This does not modify the verified snapshot.
12. For safety, do a final smoke test of Overview counts (69,511 alerts, 109 cases), saved Qwen panel, historical replay, and source evidence preview.

## Security & limitations
- Never publish the presenter password, or disclose it in screenshots, recordings, shared documentation or GitHub.
- Use fabricated reviewer names and nonconfidential rationale: submitted feedback is readable by anyone with the public link.
- Password protection is checked on the server, not merely in the HTML. The password is sent in a dedicated request header over Render's HTTPS. It isn't saved in the browser or written to the research database.
- The key must have at least 20 characters. If no valid key is configured, demo writes are disabled.
- Public POST endpoints for saving real reviews, investigations and requests remain blocked (403). The protected endpoint accepts feedback for existing saved D4 cases only.
- This is a **temporary demonstration**, not permanently persisted reviewer feedback. Data resets after Render's instance sleeps/restarts/redeploys. Practice shortly before presenting and do not rely on preserving the demo submissions.
- All observations and Qwen recommendations remain historical/precomputed. No automatic confirmation of security incidents.
