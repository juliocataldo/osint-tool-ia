"""Clients and routines: run a client's seeds through Robin, opt-in per client.

Every client starts disabled. Enabling needs an authorization reference, and
`routine.run_routine` checks both again, so this page is not the only gate.
"""
import streamlit as st

import watchlist
from config import RobinConfig
from llm_utils import default_model, get_model_choices, get_model_display_names
from prompts import PRESETS
from routine import RoutineRefused, run_routine
from safe_markdown import safe_link, safe_md

st.set_page_config(page_title="Robin: Clients and Routines", page_icon="🗂️")
st.title("🗂️ Clients and Routines")
st.caption("Opt-in. A client does nothing until you enable it, and enabling needs the "
           "authorization reference that covers the OSINT scope.")
st.info("Seeds can identify people (executives, e-mail addresses). Keep them to what the "
        "client's written authorization covers. Findings are saved as normal "
        "investigations; the audit log records counts only.")

cfg = RobinConfig.from_env()

try:
    clients = watchlist.load_clients(cfg=cfg)
except watchlist.WatchlistError as exc:
    st.error(str(exc))
    st.stop()

NEW = "➕ New client"
labels = {cid: "{}  {}".format("🟢" if c.get("enabled") else "⚪", c.get("name", cid))
          for cid, c in clients.items()}
choice = st.selectbox("Client", [NEW] + list(clients), format_func=lambda c: labels.get(c, c))
current = clients.get(choice) if choice != NEW else None

preset_keys = list(PRESETS)

# ---------- definition ----------
with st.form("client_form"):
    name = st.text_input("Client name", value=(current or {}).get("name", ""), max_chars=80)
    seeds_text = st.text_area(
        "Seeds (one per line)",
        value="\n".join((current or {}).get("seeds", [])),
        help="Domains, brand or product names. Up to {}.".format(watchlist.MAX_SEEDS),
        height=120,
    )
    presets = st.multiselect(
        "Presets",
        preset_keys,
        default=(current or {}).get("presets", ["threat_intel"]),
        format_func=lambda k: PRESETS[k][0],
        max_selections=watchlist.MAX_PRESETS,
    )
    auth_ref = st.text_input(
        "Authorization reference",
        value=(current or {}).get("authorization_ref", ""),
        max_chars=watchlist.MAX_AUTH_REF_CHARS,
        help="Contract, ticket or e-mail id that authorizes this OSINT scope. "
             "Required to enable the client.",
    )
    submitted = st.form_submit_button("💾 Save client")

if submitted:
    try:
        client_id = (current or {}).get("id") or watchlist.slugify(name)
        if current is None and client_id in clients:
            raise watchlist.WatchlistError("A client with this name already exists.")
        watchlist.save_client(client_id, name, seeds_text.splitlines(), presets,
                              auth_ref, cfg=cfg)
        st.success("Saved. New clients start disabled.")
        st.rerun()
    except watchlist.WatchlistError as exc:
        st.error(str(exc))

if current is None:
    st.stop()

# ---------- switches ----------
st.divider()
cid = current["id"]
col1, col2 = st.columns(2)

enabled = col1.toggle("Enabled", value=bool(current.get("enabled")), key="en_" + cid,
                      help="Off by default. Needs an authorization reference.")
if enabled != bool(current.get("enabled")):
    try:
        watchlist.set_enabled(cid, enabled, cfg=cfg)
    except watchlist.WatchlistError as exc:
        st.error(str(exc))
        st.session_state.pop("en_" + cid, None)
    else:
        st.rerun()

monitoring = col2.toggle("Monitoring (optional)", value=bool(current.get("monitoring")),
                         key="mon_" + cid,
                         help="Remembers hashed source links and reports only what is new "
                              "on later runs. The first run is the baseline.")
if monitoring != bool(current.get("monitoring")):
    watchlist.set_monitoring(cid, monitoring, cfg=cfg)
    st.rerun()

last = current.get("last_run")
if last:
    st.caption("Last run: {finished_at} · verdict **{verdict}** · {jobs} investigations".format(**last))

# ---------- run ----------
model_options = get_model_choices(cfg)
if not model_options:
    st.warning("No LLM model available. Configure a provider in `.env` and restart.")
    st.stop()

names = get_model_display_names(model_options, cfg)
model = st.selectbox("Model", model_options, index=model_options.index(default_model(model_options)),
                     format_func=lambda m: names.get(m, m))

jobs_n = len(current["seeds"]) * len(current["presets"])
st.caption("A run makes {} investigations (seeds × presets) with up to 100 results each. "
           "It can take several minutes and uses your LLM key.".format(jobs_n))

if st.button("▶️ Run now", disabled=not current.get("enabled"), type="primary"):
    progress = st.empty()

    def _progress(i, n, seed, preset):
        progress.info("Investigation {}/{}: {} · {}".format(i, n, safe_md(seed), preset))

    try:
        outcome = run_routine(cfg, cid, model, on_progress=_progress)
    except (RoutineRefused, watchlist.WatchlistError) as exc:
        progress.empty()
        st.error(str(exc))
        st.stop()
    progress.empty()

    verdict = outcome["verdict"]
    if verdict == "findings":
        st.success("Findings were produced. Open Past Investigations on the main page.")
    elif verdict == "no_findings":
        st.info("Nothing found with healthy coverage. That reduces concern; it does not prove "
                "absence (closed forums and private stealer logs are out of reach).")
    else:
        st.warning("Inconclusive: coverage was low or a step failed. Do not report this as clean; "
                   "repeat it later.")

    st.dataframe(
        [{"seed": safe_md(j["seed"]), "preset": j["preset"], "status": j["status"],
          "results": j["results"], "sources": j["sources"],
          "engines": "{}/{}".format(j["engines_answered"], j["engines_queried"]),
          "new": j["new_sources"]} for j in outcome["jobs"]],
        use_container_width=True,
    )
    for job in outcome["jobs"]:
        for warning in job["warnings"]:
            st.warning("{} · {}: {}".format(safe_md(job["seed"]), job["preset"], warning))

    if outcome["monitoring"]:
        if outcome["baseline"]:
            st.caption("Baseline recorded: later runs will list only new sources.")
        elif outcome["new_links"]:
            st.subheader("New sources since the last run")
            for item in outcome["new_links"]:
                st.markdown("- " + safe_link(item["title"], item["link"]))
        else:
            st.caption("No new sources since the last run.")

# ---------- delete ----------
with st.expander("Danger zone"):
    if st.checkbox("I want to delete this client", key="del_" + cid) and \
            st.button("🗑️ Delete client"):
        watchlist.delete_client(cid, cfg=cfg)
        st.rerun()
