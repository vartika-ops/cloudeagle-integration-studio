# CloudEagle AI Integration Studio (prototype)

Docs URL -> sanitized docs -> structured spec (OpenAI on a private server, or rule-based offline) -> spec/URL validation -> deterministic verifier -> template codegen -> static security checks -> **mock** sandbox with failure injection -> data reconciliation -> human-approved **simulated** deployment.

AI produces a *spec*, never executable code. Only verified, read-only GET endpoints reach the template, and only unmodified template output is ever executed.

## Eight-screen journey
1 Dashboard · 2 Configure · 3 AI Discovery · 4 Code Workspace · 5 Authentication · 6 Sandbox & QA · 7 Data Preview · 8 Deployment

## Honesty and safety guarantees
- **Public demo is the default** (`DEMO_MODE` unset = on). It needs **no credentials**, uses only the bundled sample docs, ignores any OpenAI key, makes no live or customer API requests, and refuses to execute any code that is not exact, statically verified template output.
- **Entering a token is not a dry run.** The live dry run passes only after a real read-only call succeeds (private mode) against the exact current connector.
- **Mock results are not shadow monitoring.** Shadow monitoring is shown as "NOT RUN" (not implemented) and never counts as passed.
- **Deployment and rollback are simulated.** The UI says so; nothing is deployed anywhere.
- **No stale approvals.** QA and live results are bound to a SHA-256 fingerprint of the connector; regenerating or analysing again clears results and approval.
- **Validation before execution:** docs URL and API base URL must be `https`, a public DNS name, default port, no credentials, no IP literals, no `localhost`/`.internal`/`.local`; DNS results must be public (blocks 10.x, 192.168.x, 127.x, 169.254.169.254, etc.); redirects are re-validated per hop (docs) or disabled (connector); API host must appear in the docs; endpoint paths must match a strict pattern; generated code imports are allow-listed.
- **Server keys never go in the UI.** `OPENAI_API_KEY` / `OPENAI_MODEL` come only from environment variables or Streamlit secrets and are used only in private mode.
- **Synthetic data is labelled** on the Dashboard, Data Preview, KPI targets and mock QA screens.

Known limit: DNS-rebinding between the check and the request cannot be fully excluded in-process; for production use an egress proxy/allow-list.

## Run locally
```
pip install -r requirements-dev.txt
streamlit run app.py          # public demo mode (default)
pytest -v                     # 56 tests
DEMO_MODE=0 streamlit run app.py   # PRIVATE live mode only (never expose publicly)
```

## Deploy on Streamlit Community Cloud (public demo)
1. Push this folder to a GitHub repo (do **not** commit `.streamlit/secrets.toml` or tokens; `.gitignore` covers it).
2. Go to share.streamlit.io, sign in with GitHub, click **Create app**, choose the repo and branch.
3. Set **Main file path** to `app.py` (or `studio/app.py` if the project is in a subfolder). `requirements.txt` is picked up automatically; choose Python 3.11 or 3.12 under Advanced settings.
4. Leave secrets empty, or paste only `DEMO_MODE = "1"` (see `.streamlit/secrets.toml.example`). No API keys or customer tokens are needed.
5. Click **Deploy**. Confirm the sidebar shows **PUBLIC DEMO MODE**.
6. For live mode, use a private app (restricted viewers) or your own server, add `DEMO_MODE = "0"` and optionally `OPENAI_API_KEY` in **Settings -> Secrets**. Do not do this on a public app.

Note: the bundled docs excerpt is a sample; confirm endpoints against developer.calendly.com. `index_html.html` (the original clickable mock-up) is not part of this Streamlit package.
