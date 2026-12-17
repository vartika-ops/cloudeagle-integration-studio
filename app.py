import os, pandas as pd, streamlit as st
import core

st.set_page_config(page_title="CloudEagle AI Integration Studio", layout="wide")
ss = st.session_state
DEMO = core.demo_mode()
SYN = "SYNTHETIC SAMPLE DATA"

def server_secret(name):
    """Server-side secrets come only from env / Streamlit secrets, never from a frontend input."""
    v = os.getenv(name)
    if v: return v
    try: return st.secrets.get(name)
    except Exception: return None

def reset_downstream():
    """New analysis/connector => drop every result that belonged to the old one."""
    for k in ("qa", "live", "deployed", "approve"): ss.pop(k, None)

PAGES = ["1. Dashboard", "2. Configure", "3. AI Discovery", "4. Code Workspace", "5. Authentication", "6. Sandbox & QA", "7. Data Preview", "8. Deployment"]
page = st.sidebar.radio("CloudEagle AI Integration Studio", PAGES)
st.sidebar.caption("Read-only · docs treated as untrusted · human approval required")
st.sidebar.warning("PUBLIC DEMO MODE: no credentials, no live calls, mock data only." if DEMO else "PRIVATE LIVE MODE: live read-only calls enabled. Do not expose publicly.")
st.title(page[3:])

if page == PAGES[0]:
    st.warning(f"{SYN}: every number and row on this screen is illustrative, not measured from real systems.")
    c = st.columns(4); c[0].metric("Active integrations (sample)", 12); c[1].metric("Pending review (sample)", 2); c[2].metric("Failed 24h (sample)", 0); c[3].metric("Avg build time (sample)", "14 min")
    st.dataframe(pd.DataFrame([["Slack", "Active (sample)", "v1.4"], ["Zoom", "Active (sample)", "v1.2"], ["Okta", "Active (sample)", "v2.0"],
        ["Calendly", "Draft (AI generated)" if "code" in ss else "Not built", "v0.1"]], columns=["Application", "Status", "Version"]), hide_index=True)
    st.info("Open **2. Configure** to build a new integration with AI.")

elif page == PAGES[1]:
    name = st.text_input("Application name", "Calendly")
    url = st.text_input("API documentation URL", "https://developer.calendly.com/api-docs", disabled=DEMO)
    live = st.checkbox("Fetch live documentation (otherwise use bundled sample excerpt)", disabled=DEMO)
    if DEMO: st.caption("Public demo: the bundled sample docs are always used; arbitrary URLs are never fetched.")
    use_ai = bool(server_secret("OPENAI_API_KEY")) and not DEMO
    st.caption("AI extraction: server-side key configured (never entered here)." if use_ai else "AI extraction: rule-based offline extractor (no API key needed).")
    halluc = st.checkbox("Simulate an AI hallucination (adds a fake endpoint to test the verifier)")
    if st.button("Analyse documentation", type="primary"):
        try:
            if live and not DEMO:
                core.check_public_https_url(url)
                raw = core.fetch_docs(url)
                if len(raw) < 200: st.warning("Page returned little text (JS-rendered docs?). Falling back to sample."); raw = core.SAMPLE_DOCS
            else: raw = core.SAMPLE_DOCS
        except core.UrlRejected as e: st.error(f"URL rejected: {e}"); st.stop()
        except Exception as e: st.error(f"Could not fetch docs: {e}. Using sample."); raw = core.SAMPLE_DOCS
        docs, flags = core.sanitize(raw)
        try: spec = core.extract_spec(docs, server_secret("OPENAI_API_KEY") if use_ai else None, server_secret("OPENAI_MODEL") or "gpt-4o-mini")
        except Exception as e: st.error(f"Spec extraction failed ({type(e).__name__}). Nothing was generated."); st.stop()
        errs = core.validate_spec(spec, docs, resolve=not DEMO)
        if errs: st.error("Spec rejected before any code generation: " + "; ".join(errs)); st.stop()
        if halluc: spec["endpoints"].append({"method": "GET", "path": "/users/export_all", "purpose": "hallucinated (simulated)"})
        reset_downstream(); ss.pop("code", None)
        ss.update(docs=docs, flags=flags, spec=spec, ver=core.verify(spec, docs), name=name)
        st.success("Analysis complete. Open 3. AI Discovery.")

elif page == PAGES[2]:
    if "ver" not in ss: st.warning("Run an analysis in 2. Configure first.")
    else:
        if ss.flags: st.error(f"Instruction-like text found in docs and removed: {ss.flags}")
        v = pd.DataFrame(ss.ver); n = (v.status == "Verified").sum()
        (st.success if n == len(v) else st.warning)(f"{len(v)} endpoints found · {n} verified · {len(v)-n} blocked")
        st.dataframe(v[["method", "path", "purpose", "status", "reason"]], hide_index=True)
        st.caption(f"Base URL: {ss.spec.get('base_url')} (validated: https, public host, present in docs) · Auth: {ss.spec.get('auth')}")

elif page == PAGES[3]:
    if "ver" not in ss: st.warning("Run an analysis first.")
    else:
        if st.button("Generate connector", type="primary"):
            try: ss.code = core.generate_code(ss.ver, ss.spec["base_url"]); reset_downstream()
            except ValueError as e: st.error(str(e))
        if "code" in ss:
            checks = core.static_checks(ss.code)
            st.caption(f"Connector fingerprint: {core.fingerprint(ss.code)} (test results and approval are bound to this)")
            st.code(ss.code, language="python")
            for k, ok in checks.items(): (st.success if ok else st.error)(f"{k}: {'passed' if ok else 'FAILED'}")
            st.download_button("Download connector.py", ss.code, "connector.py")

elif page == PAGES[4]:
    if "code" not in ss: st.warning("Generate code first.")
    elif DEMO:
        st.info("Public demo: no credentials are requested or accepted. Only the built-in mock sandbox is available.")
        if st.button("Run mock sandbox connection test"):
            for sc in ("normal", "invalid_token"):
                r = core.run_scenario(ss.code, sc); st.write(f"MOCK `{sc}` -> {r['outcome']}")
            st.caption("Mock results only: no real API was contacted.")
    else:
        tok = st.text_input("Personal access token (this session only, never logged or stored)", type="password")
        if st.button("Run mock sandbox connection test"):
            r = core.run_scenario(ss.code, "normal"); st.success(f"MOCK result: {r['outcome']} (built-in fake session, your token is not used)")
        if st.button("Limited live dry run (read-only GET /users/me)"):
            try:
                ss.live = core.live_dry_run(ss.code, tok)
                (st.success if ss.live["ok"] else st.error)(ss.live["detail"] + " (response contents not displayed)")
            except Exception as e: st.error(f"{type(e).__name__}: {e}")

elif page == PAGES[5]:
    if "code" not in ss: st.warning("Generate code first.")
    else:
        st.caption("All results below are MOCK sandbox runs on synthetic data.")
        sc = st.selectbox("Failure scenario", list(core.SCENARIOS))
        r = core.run_scenario(ss.code, sc)
        (st.success if r["outcome"] == core.SCENARIOS[sc] else st.error)(f"Outcome: {r['outcome']} (expected {core.SCENARIOS[sc]})")
        st.code("\n".join(r["logs"]) or "no logs"); st.caption(f"Backoff waits: {r['waits']}")
        st.subheader("Regression matrix (mock)")
        ss.qa = core.run_matrix(ss.code)
        st.dataframe(pd.DataFrame(ss.qa["rows"]), hide_index=True)

elif page == PAGES[6]:
    if "code" not in ss: st.warning("Generate code first.")
    else:
        st.warning(f"{SYN}: produced by the mock sandbox, not from any customer account.")
        r = core.run_scenario(ss.code, "normal"); rec = core.reconcile(r["users"])
        (st.success if rec["match"] else st.warning)(f"Retrieved {rec['retrieved']} of {rec['expected']} (synthetic) · valid {rec['valid']} · duplicates {rec['duplicates']}")
        st.dataframe(pd.DataFrame([{**u["user"]} for u in r["users"]]), hide_index=True)
        st.caption(f"Synthetic usage records: {len(r['usage'])}")

elif page == PAGES[7]:
    st.error("SIMULATION ONLY: this prototype has no deployment backend. Nothing is deployed, rolled back or monitored in production.")
    code = ss.get("code")
    gates = core.deployment_gates(code, ss.get("qa"), ss.get("live")) if code else []
    if not code: st.warning("Generate code first.")
    for g in gates:
        (st.success if g["status"] == core.PASS else st.info if g["status"] in (core.SKIP, core.NOTRUN) and not g["required"] else st.error)(f"{g['name']}: {g['status']}" + (f" - {g['detail']}" if g["detail"] else ""))
    approve = st.checkbox("I have reviewed the code and test results (human approval)", key="approve", disabled=not code)
    if st.button("Simulate deployment", disabled=not (code and core.can_deploy(gates, approve)), type="primary"): ss.deployed = True
    if ss.get("deployed"): st.success("SIMULATED: v0.1 marked as deployed. No production system was changed.")
    if st.button("Simulate rollback", disabled=not ss.get("deployed")): ss.deployed = False; st.warning("SIMULATED: rolled back to v0.0. No production system was changed.")
    st.subheader("KPI targets (goals, not measured results)")
    st.dataframe(pd.DataFrame({"KPI": ["Time to successful integration", "First-pass test success rate", "Integration failure rate"], "Target": ["< 1 day", "> 90%", "< 2%"]}), hide_index=True)
