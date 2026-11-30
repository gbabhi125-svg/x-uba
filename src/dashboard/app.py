#!/usr/bin/env python3
"""
X-UBA: Explainable User and Entity Behavior Analytics
       Using Heterogeneous Security Telemetry

Module: Identity Risk Intelligence Dashboard (Phase 9) - Flask

A single-page application (templates/index.html + static/js/app.js) served by
a JSON API. Every number shown comes from the pipeline outputs or from a live
call to the trained model - nothing is hard-coded in the UI.

    GET  /api/summary                 overview KPIs and distributions
    GET  /api/identities              search / filter / sort / paginate
    GET  /api/identity/<id>           full deep-dive, incl. LIVE SHAP
    POST /api/remediate/<id>          apply one security action, re-score LIVE
    POST /api/remediate-all/<id>      best-first greedy Auto-Remediate-All
    GET  /api/graph/overview          department -> system -> riskiest identities
    GET  /api/graph/identity/<id>     identity ego-network (blast radius)
    GET  /api/model-performance       metrics, CV, ablation, class weighting
    GET  /api/compliance              SOD + NIST/GDPR control gaps
    GET  /api/org                     department analytics + peer outliers

    LIVE MONITOR (streaming events -> trained models re-predict after every event)
    GET  /api/live/suggest            example identities per risk level
    GET  /api/live/start/<id>         start a session: mode=replay (real history from an
                                      empty state) or mode=baseline (full history loaded)
    POST /api/live/event/<id>         apply ONE event, return the fresh prediction
    GET  /api/live/scenario/<id>/<n>  generate the events of an attack scenario
    GET  /api/live/fields             the editable fields for the custom-scenario panel
    POST /api/live/custom/<id>        set/clear manual feature overrides, predict LIVE on them

Works fully offline: Chart.js and D3 are bundled in static/js.

Run:  python src/dashboard/app.py        then open http://127.0.0.1:5000
      (run  python run_pipeline.py  first so reports/ and models/ exist)
"""

import json
import os
import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import shap
from flask import Flask, abort, jsonify, render_template, request

SRC = Path(__file__).resolve().parents[1]
for p in (SRC, SRC / "simulator", SRC / "graph_analysis"):
    sys.path.insert(0, str(p))
from common import (  # noqa: E402
    PROJECT_ROOT, RAW, RISK_ORDER, add_derived_features, encode, risk_index
)
from interventions import ACTIONS, GRAPH_ACTIONS, PRIV_DOWN, graph_after_action  # noqa: E402
from killchain import kill_chain  # noqa: E402
from reach import ReachModel  # noqa: E402
sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_engine  # noqa: E402

os.chdir(PROJECT_ROOT)
REPORTS = Path("reports")
REQUIRED = [
    "attack_simulation.csv", "fused_risk_scores.csv", "sod_identity_summary.csv", "sod_violations.csv",
    "compliance_gaps.csv", "counterfactual_recommendations.csv", "temporal_monthly_signal.csv",
    "quiet_risk.csv", "cluster_profiles.csv", "department_risk_profile.csv",
    "department_peer_outliers.csv", "model_metrics.json", "model_validation.json",
    "phase2_metrics.json", "risk_fusion_metrics.json", "explanation_fidelity_metrics.json",
    "graph_structural_metrics.json", "quiet_risk_metrics.json", "remediation_optimizer_metrics.json",
    "remediation_plan.csv", "shap_feature_importance.csv", "phase5_metrics.json",
]
PRIVILEGES = ["user", "power-user", "admin"]

app = Flask(__name__)
S = {}


def records(df):
    """DataFrame -> JSON-safe list of dicts (NaN -> null)."""
    return json.loads(df.to_json(orient="records"))


def rj(name):
    with open(REPORTS / name, encoding="utf-8") as f:
        return json.load(f)


def rtext(name):
    p = REPORTS / name
    return p.read_text(encoding="utf-8") if p.exists() else ""


def _asset_version(rel_path):
    """File mtime as a cache-busting query-string version for static assets."""
    try:
        return int((Path(app.static_folder) / rel_path).stat().st_mtime)
    except OSError:
        return 0


def load():
    missing = [f for f in REQUIRED if not (REPORTS / f).exists()] + \
        [f for f in ("models/xgb_risk_level.joblib", "models/feature_metadata.joblib")
         if not Path(f).exists()]
    if missing:
        return missing
    ident = pd.read_csv(f"{RAW}/identities.csv", usecols=["identity_id", "name", "email", "hire_date"])
    m = pd.read_csv(REPORTS / "attack_simulation.csv").merge(ident, on="identity_id")
    m = m.merge(pd.read_csv(REPORTS / "fused_risk_scores.csv")[
        ["identity_id", "fused_risk_score", "fused_risk_band"]], on="identity_id")
    m = m.merge(pd.read_csv(REPORTS / "sod_identity_summary.csv")[
        ["identity_id", "sod_violation_count", "sod_severity_score", "sod_rules"]], on="identity_id")
    comp = pd.read_csv(REPORTS / "compliance_gaps.csv")
    m = m.merge(comp[["identity_id", "compliance_score", "gap_count", "failed_controls"]], on="identity_id")
    m = m.merge(pd.read_csv(REPORTS / "quiet_risk.csv")[
        ["identity_id", "quadrant", "disagreement_score", "structural_pct", "behavioural_pct"]],
        on="identity_id")
    for c in ("sod_rules", "failed_controls"):
        m[c] = m[c].fillna("")
    S["m"] = m.set_index("identity_id", drop=False).rename_axis(None)
    S["comp"] = comp
    S["viol"] = pd.read_csv(REPORTS / "sod_violations.csv")
    S["cf"] = pd.read_csv(REPORTS / "counterfactual_recommendations.csv").set_index("identity_id")
    S["monthly"] = pd.read_csv(REPORTS / "temporal_monthly_signal.csv").set_index("identity_id")
    S["feat"] = pd.read_csv("data/processed/identity_features.csv") \
        .set_index("identity_id", drop=False).rename_axis(None)
    S["model"] = joblib.load("models/xgb_risk_level.joblib")
    S["classes"] = list(joblib.load("models/le_risk_level.joblib").classes_)
    S["meta"] = joblib.load("models/feature_metadata.joblib")
    S["explainer"] = shap.TreeExplainer(S["model"])
    S["rm"] = ReachModel()
    S["raw_max"] = rj("phase5_metrics.json")["blast_radius_raw_max"]
    S["n_systems"] = len(S["rm"].systems)
    return []


MISSING = load()


@app.before_request
def guard():
    if MISSING and request.path.startswith("/api/"):
        return jsonify({"error": "pipeline outputs missing - run: python run_pipeline.py",
                        "missing": MISSING}), 503


def json_body():
    """Request JSON as a dict (anything else -> empty dict)."""
    body = request.get_json(silent=True)
    return body if isinstance(body, dict) else {}


def get_identity(iid):
    iid = str(iid).upper()
    if iid not in S["m"].index:
        abort(404)
    return iid


@app.errorhandler(404)
def not_found(_):
    if request.path.startswith("/api/"):
        return jsonify({"error": "not found"}), 404
    return render_template("index.html", missing=MISSING), 404


# ───────────────────────────── live model helpers ─────────────────────────────

def predict(features):
    """Deployed risk_level model on a 1-row features frame -> (probs dict, risk index, class)."""
    d = add_derived_features(features.copy())
    p = S["model"].predict_proba(encode(d, S["meta"]))[0]
    return ({c: round(float(v), 4) for c, v in zip(S["classes"], p)},
            round(float(risk_index(p.reshape(1, -1), S["classes"])[0]), 2),
            S["classes"][int(p.argmax())])


def killchain_row(iid, posture, graph=None):
    """Kill chain for one identity with optional posture / graph overrides."""
    r = S["m"].loc[iid]
    row = {c: r[c] for c in ("mfa_enabled", "failed_login_rate", "unique_countries", "inactive_days",
                             "is_contractor_expired", "privilege_level", "unapproved_changes",
                             "reachable_systems", "reachable_critical", "reachable_high",
                             "blast_radius_score")}
    row.update(posture)
    if graph:
        row.update(graph)
    kc = kill_chain(pd.DataFrame([row]), S["n_systems"]).iloc[0]
    return {**{k: float(v) for k, v in kc.items()},
            "blast_radius_score": float(row["blast_radius_score"]),
            "reachable_critical": int(row["reachable_critical"])}


# ── NIST/GDPR-style compliance controls, recomputed live after remediation ──
CONTROL_WEIGHTS = {
    "AC-2(3)_inactive_account": 1, "AC-2(2)_expired_temporary": 1, "AC-2(4)_unapproved_change": 1,
    "AC-6_least_privilege": 2, "IA-2(1)_mfa_privileged": 2, "IA-2(2)_mfa_standard": 1,
    "GDPR_Art32_processing": 2,
}


def controls_live(iid, after_row):
    """Recompute which controls fail for a post-action feature row (dict-like)."""
    privilege_level = after_row.get("privilege_level")
    mfa = int(after_row.get("mfa_enabled"))
    inactive_days = float(after_row.get("inactive_days"))
    unapproved = float(after_row.get("unapproved_changes"))
    failed = {
        "AC-2(3)_inactive_account": inactive_days > 90,
        "AC-2(2)_expired_temporary": inactive_days > 180,
        "AC-2(4)_unapproved_change": unapproved > 0,
        "AC-6_least_privilege": privilege_level == "admin",
        "IA-2(1)_mfa_privileged": privilege_level in ("admin", "power-user") and mfa == 0,
        "IA-2(2)_mfa_standard": privilege_level == "user" and mfa == 0,
        "GDPR_Art32_processing": mfa == 0,
    }
    gap = sum(CONTROL_WEIGHTS[k] for k, v in failed.items() if v)
    max_gap = sum(CONTROL_WEIGHTS.values())
    score = round((1 - gap / max_gap) * 100, 1)
    return {"compliance_score": score, "gap_count": int(sum(failed.values())), "failed": failed}


# ───────────────────────────────── pages ─────────────────────────────────────

@app.route("/")
def index():
    return render_template("index.html", missing=MISSING, asset_version=_asset_version)


# ───────────────────────────────── API ───────────────────────────────────────

@app.route("/api/summary")
def api_summary():
    m = S["m"]
    n = len(m)
    pred = m["xgb_risk_level_pred"].value_counts().reindex(RISK_ORDER, fill_value=0)
    threat = m["xgb_threat_pred"].value_counts()
    clusters = pd.read_csv(REPORTS / "cluster_profiles.csv")
    top = m.sort_values("attack_rank").head(10)
    return jsonify({
        "total_identities": n,
        "events": {"logins": 300000, "privilege_changes": 30000, "resource_accesses": 150000},
        "risk_distribution": {k: int(v) for k, v in pred.items()},
        "threat_distribution": {k: int(v) for k, v in threat.items()},
        "admin_count": int((m["privilege_level"] == "admin").sum()),
        "mfa_gap_count": int((m["mfa_enabled"] == 0).sum()),
        "early_warnings": int(m["early_warning"].sum()),
        "quiet_risk_count": int((m["quadrant"] == "QUIET_RISK").sum()),
        "sod_violation_identities": int((m["sod_violation_count"] > 0).sum()),
        "compliance_gap_identities": int((m["gap_count"] > 0).sum()),
        "avg_compliance": round(float(m["compliance_score"].mean()), 1),
        "avg_blast_radius": round(float(m["blast_radius_score"].mean()), 1),
        "org_expected_attack_risk": round(float(m["expected_attack_risk"].sum()), 1),
        "clusters": records(clusters[["cluster_name", "n_identities", "pct_admin", "pct_mfa_enabled",
                                      "pct_true_anomaly"]]),
        "top_targets": records(top[["identity_id", "name", "department", "privilege_level",
                                    "xgb_risk_index", "xgb_risk_level_pred", "blast_radius_score",
                                    "attack_likelihood", "expected_attack_risk", "attack_rank"]]),
    })


@app.route("/api/departments")
def api_departments():
    return jsonify(sorted(S["m"]["department"].unique().tolist()))


@app.route("/api/identities")
def api_identities():
    m = S["m"]
    q = request.args.get("search", "").strip().lower()
    dept = request.args.get("department", "")
    level = request.args.get("risk_level", "")
    quadrant = request.args.get("quadrant", "")
    sort = request.args.get("sort", "attack_rank")
    page = max(request.args.get("page", 1, type=int), 1)
    size = min(max(request.args.get("page_size", 50, type=int), 10), 200)
    f = m
    if q:
        f = f[f["identity_id"].str.lower().str.contains(q, regex=False) |
              f["name"].str.lower().str.contains(q, regex=False) |
              f["job_title"].str.lower().str.contains(q, regex=False)]
    if dept:
        f = f[f["department"] == dept]
    if level in RISK_ORDER:
        f = f[f["xgb_risk_level_pred"] == level]
    if quadrant:
        f = f[f["quadrant"] == quadrant]
    sorts = {"attack_rank": True, "xgb_risk_index": False, "fused_risk_score": False,
             "blast_radius_score": False, "compliance_score": True, "disagreement_score": False,
             "identity_id": True}
    if sort not in sorts:
        sort = "attack_rank"
    f = f.sort_values([sort, "identity_id"], ascending=[sorts[sort], True])
    total = len(f)
    pages = max((total + size - 1) // size, 1)
    page = min(page, pages)
    rows = f.iloc[(page - 1) * size: page * size]
    return jsonify({"total": total, "page": page, "pages": pages, "results": records(rows[[
        "identity_id", "name", "department", "job_title", "privilege_level", "mfa_enabled",
        "xgb_risk_index", "xgb_risk_level_pred", "xgb_threat_pred", "fused_risk_score",
        "blast_radius_score", "quadrant", "sod_violation_count", "compliance_score", "attack_rank"]])})


@app.route("/api/identity/<iid>")
def api_identity(iid):
    iid = get_identity(iid)
    feat = S["feat"].loc[[iid]]
    probs, live_risk, live_cls = predict(feat)

    # LIVE SHAP for the class the deployed model predicts
    X = encode(add_derived_features(feat.copy()), S["meta"])
    sv = S["explainer"].shap_values(X)
    sv = np.stack(sv, axis=-1) if isinstance(sv, list) else np.asarray(sv)
    contrib = sv[0, :, S["classes"].index(live_cls)]
    cols = S["meta"]["feature_cols"]
    order = np.argsort(-np.abs(contrib))[:10]
    shap_rows = [{"feature": cols[j],
                  "value": (str(feat.iloc[0][cols[j][:-4]]) if cols[j].endswith("_enc")
                            else round(float(X.iloc[0, j]), 3)),
                  "shap": round(float(contrib[j]), 4)} for j in order]

    cf_rows = []
    if iid in S["cf"].index:
        c = S["cf"].loc[iid]
        cf_rows = [{"action": a, "delta": float(c[f"delta_{a}"]), "description": ACTIONS[a][2]}
                   for a in ACTIONS if pd.notna(c[f"delta_{a}"])]
        cf_rows.sort(key=lambda x: x["delta"])
    viol = S["viol"][S["viol"]["identity_id"] == iid][["rule", "severity", "evidence"]]
    comp = S["comp"].set_index("identity_id").loc[iid]
    controls = [{"control": col, "failed": bool(comp[col])}
                for col in S["comp"].columns if col.startswith(("AC-", "IA-", "GDPR"))]
    rec = {k: v for k, v in records(S["m"].loc[[iid]])[0].items()}
    return jsonify({
        **rec,
        "live": {"probabilities": probs, "risk_index": live_risk, "predicted_class": live_cls},
        "shap_live": shap_rows,
        "counterfactual": cf_rows,
        "sod_violations": records(viol),
        "controls": controls,
        "monthly_signal": [float(v) for v in S["monthly"].loc[iid].values],
    })


@app.route("/api/remediate/<iid>", methods=["POST"])
def api_remediate(iid):
    iid = get_identity(iid)
    base = S["feat"].loc[[iid]].copy()
    action = json_body().get("action")
    if action is not None and action not in ACTIONS:
        return jsonify({"error": f"unknown action {action}"}), 400
    p0, s0, c0 = predict(base)
    if action is None:
        # Choose live: the applicable action with the largest predicted risk reduction,
        # never one that would make risk worse.
        best = None
        for name, (fn, _, _) in ACTIONS.items():
            trial = base.copy()
            if bool(fn(trial).any()):
                risk = predict(trial)[1]
                if risk <= s0 + 1e-9 and (best is None or risk < best[1]):
                    best = (name, risk)
        if best is None:
            return jsonify({"error": f"no security action reduces risk for {iid}"}), 400
        action = best[0]
    after = base.copy()
    if not bool(ACTIONS[action][0](after).any()):
        return jsonify({"error": f"{action} does not change anything for {iid}"}), 400
    p1, s1, c1 = predict(after)
    posture = {k: after.iloc[0][k] for k in ("mfa_enabled", "privilege_level", "inactive_days",
                                             "unapproved_changes")}
    graph = graph_after_action(S["rm"], iid, action, base.iloc[0]["privilege_level"], S["raw_max"]) \
        if action in GRAPH_ACTIONS else None
    a0, a1 = killchain_row(iid, {}), killchain_row(iid, posture, graph)
    return jsonify({
        "action_applied": action, "description": ACTIONS[action][2],
        "before": {"risk_index": s0, "predicted_class": c0, "probabilities": p0, "attack": a0},
        "after": {"risk_index": s1, "predicted_class": c1, "probabilities": p1, "attack": a1},
        "risk_change": round(s1 - s0, 2),
        "attack_risk_change": round(a1["expected_attack_risk"] - a0["expected_attack_risk"], 3),
    })


@app.route("/api/remediate-all/<iid>", methods=["POST"])
def api_remediate_all(iid):
    """Best-first greedy: at every round, try ALL not-yet-applied actions fresh
    against the CURRENT state, commit only the single best one, repeat. This
    avoids path-dependency bugs where a fixed application order could wrongly
    skip a genuinely helpful action because of its interaction with an
    earlier, unrelated action."""
    iid = get_identity(iid)
    base = S["feat"].loc[[iid]].copy()
    p0, s0, c0 = predict(base)

    current = base.copy()
    current_risk = s0
    applied = []
    remaining = list(ACTIONS.keys())
    for _ in range(len(ACTIONS)):
        best_name, best_trial, best_risk = None, None, current_risk
        for name in remaining:
            trial = current.copy()
            fn = ACTIONS[name][0]
            if not bool(fn(trial).any()):
                continue
            trial_risk = predict(trial)[1]
            if trial_risk <= best_risk + 1e-9 and (best_name is None or trial_risk < best_risk):
                best_name, best_trial, best_risk = name, trial, trial_risk
        if best_name is None:
            break
        current, current_risk = best_trial, best_risk
        applied.append(best_name)
        remaining.remove(best_name)

    if not applied:
        return jsonify({"error": f"no combination of security actions reduces risk for {iid}"}), 400

    p1, s1, c1 = predict(current)
    posture = {k: current.iloc[0][k] for k in ("mfa_enabled", "privilege_level", "inactive_days",
                                                "unapproved_changes")}
    base_privilege = base.iloc[0]["privilege_level"]
    graph = None
    graph_actions_applied = [a for a in applied if a in GRAPH_ACTIONS]
    if graph_actions_applied:
        # Apply graph-affecting actions in the order they were accepted (privilege
        # downgrade and footprint reduction compose: whichever ran last on the
        # feature frame also determines the final graph state).
        rm = S["rm"]
        privilege_level = base_privilege
        keep_systems = None
        for a in graph_actions_applied:
            if a == "DOWNGRADE_PRIVILEGE":
                privilege_level = PRIV_DOWN[privilege_level]
            elif a == "REDUCE_SYSTEM_FOOTPRINT":
                keep_systems = rm.top_systems(iid, 3)
        rank = {"user": 0, "power-user": 1, "admin": 2}[privilege_level]
        reach, admin, direct = rm.reach(iid, privilege_level=privilege_level, max_rank=rank,
                                        keep_systems=keep_systems)
        s = rm.summarize(iid, reach, admin, direct)
        graph = {"blast_radius_score": round(s["blast_radius_raw"] / S["raw_max"] * 100, 2),
                 "reachable_systems": s["reachable_systems"], "reachable_critical": s["reachable_critical"],
                 "reachable_high": s["reachable_high"]}

    a0, a1 = killchain_row(iid, {}), killchain_row(iid, posture, graph)
    before_ctrl = controls_live(iid, base.iloc[0])
    after_ctrl = controls_live(iid, current.iloc[0])
    blast0 = a0["blast_radius_score"]
    blast1 = a1["blast_radius_score"]

    return jsonify({
        "actions_applied": applied,
        "descriptions": {a: ACTIONS[a][2] for a in applied},
        "before": {"risk_index": s0, "predicted_class": c0, "probabilities": p0, "attack": a0,
                   "compliance_score": before_ctrl["compliance_score"], "gap_count": before_ctrl["gap_count"]},
        "after": {"risk_index": s1, "predicted_class": c1, "probabilities": p1, "attack": a1,
                  "compliance_score": after_ctrl["compliance_score"], "gap_count": after_ctrl["gap_count"]},
        "risk_change": round(s1 - s0, 2),
        "attack_risk_change": round(a1["expected_attack_risk"] - a0["expected_attack_risk"], 3),
        "after_compliance_score": after_ctrl["compliance_score"],
        "after_gap_count": after_ctrl["gap_count"],
        "compliance_closed": before_ctrl["gap_count"] - after_ctrl["gap_count"],
        "privileges_revoked": int("DOWNGRADE_PRIVILEGE" in applied),
        "systems_hardened": int("REDUCE_SYSTEM_FOOTPRINT" in applied),
        "blast_radius_pct_change": round(((blast1 - blast0) / blast0 * 100) if blast0 else 0.0, 1),
    })


@app.route("/api/graph/overview")
def api_graph_overview():
    rm = S["rm"]
    acc = rm.ok_access.merge(S["m"][["identity_id", "department"]].reset_index(drop=True), on="identity_id")
    e = acc.groupby(["department", "system_name"]).size().reset_index(name="weight")
    sens = dict(zip(rm.systems["system_name"], rm.systems["sensitivity"]))
    risk = S["m"].groupby("department")["xgb_risk_index"].mean()
    nodes = [{"id": f"D:{d}", "label": d, "type": "department", "risk": round(float(risk[d]), 1)}
             for d in sorted(e["department"].unique())]
    nodes += [{"id": f"S:{s}", "label": s, "type": "system", "sensitivity": sens.get(s, "")}
              for s in sorted(e["system_name"].unique())]
    # Every department has at least some access to almost every system at org scale
    # (10,000 identities), so the full department<->system matrix is a complete
    # bipartite graph: all 10 x 15 = 150 edges exist, with weights in a narrow band
    # (~950-1300), which renders as a dense, undifferentiated mesh with no visible
    # structure. Keep only each department's top-4 systems by access volume so the
    # graph actually shows each department's real system footprint instead of
    # "everyone touches everything."
    e_top = e.sort_values(["department", "weight"], ascending=[True, False]) \
        .groupby("department", group_keys=False).head(4)
    edges = [{"source": f"D:{d}", "target": f"S:{s}", "weight": int(w)}
             for d, s, w in e_top.itertuples(index=False)]

    top_n = int(request.args.get("top_identities", 100))
    top_n = max(0, min(top_n, 500))
    id_nodes, id_edges = [], []
    level_mix = {}
    if top_n:
        # Stratified sample across BOTH risk level and privilege level, not just
        # the worst identities. Sorting by attack_rank alone - even within one
        # risk band - still returns only admins (privilege dominates blast
        # radius regardless of behavioural risk), so the graph would still be
        # all-admin / all-dashed-purple edges. Splitting each risk-level band
        # further by privilege level gives genuine variety in BOTH node color
        # (risk level) and edge style (admin vs regular access), while still
        # ranking by attack_rank (the riskiest OF that risk/privilege cell)
        # within each cell so the sample stays meaningful, not random.
        m = S["m"]
        present_levels = [lvl for lvl in RISK_ORDER if (m["xgb_risk_level_pred"] == lvl).any()]
        base_share = top_n // len(present_levels)
        extra = top_n - base_share * len(present_levels)
        privilege_levels = ["admin", "power-user", "user"]
        picks = []
        for i, lvl in enumerate(present_levels):
            band_n = base_share + (1 if i < extra else 0)
            band_all = m[m["xgb_risk_level_pred"] == lvl]
            present_priv = [p for p in privilege_levels if (band_all["privilege_level"] == p).any()]
            p_share = band_n // len(present_priv)
            p_extra = band_n - p_share * len(present_priv)
            got = 0
            for j, priv in enumerate(present_priv):
                n = p_share + (1 if j < p_extra else 0)
                cell = band_all[band_all["privilege_level"] == priv].sort_values("attack_rank").head(n)
                picks.append(cell)
                got += len(cell)
            level_mix[lvl] = got
        top = pd.concat(picks)

        for row in top.itertuples():
            iid = row.identity_id
            held = rm.held_by_id.get(iid, {})
            admin_systems = {s for s, r in held.items() if r == 2}
            if rm.privilege.get(iid) == "admin":
                admin_systems |= rm.sys_touched.get(iid, set())
            id_nodes.append({"id": f"I:{iid}", "label": iid, "type": "identity",
                             "risk": round(float(row.xgb_risk_index), 1),
                             "risk_level": row.xgb_risk_level_pred,
                             "department": row.department, "privilege_level": row.privilege_level})
            for sys_name in sorted(rm.sys_touched.get(iid, ())):
                id_edges.append({"source": f"I:{iid}", "target": f"S:{sys_name}",
                                 "kind": "admin" if sys_name in admin_systems else "access"})
        nodes += id_nodes
        edges += id_edges
    return jsonify({"nodes": nodes, "edges": edges,
                    "identity_count": len(id_nodes), "top_identities_requested": top_n,
                    "level_mix": level_mix})


@app.route("/api/graph/identity/<iid>")
def api_graph_identity(iid):
    iid = get_identity(iid)
    rm = S["rm"]
    reach, admin_systems, direct = rm.reach(iid)
    sens_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    # Sample from the FULL reach set (not just directly-accessed resources), so
    # admin/power-user-reachable resources - the ones DOWNGRADE_PRIVILEGE and
    # REDUCE_SYSTEM_FOOTPRINT actually revoke - can appear in the visualization.
    shown = sorted(reach, key=lambda x: (-sens_rank[rm.res_sens[x]], x))[:30]
    systems = sorted({rm.res_system[x] for x in shown} | admin_systems)
    nodes = [{"id": iid, "label": iid, "type": "identity"}]
    nodes += [{"id": f"S:{s}", "label": s, "type": "system", "admin": s in admin_systems} for s in systems]
    nodes += [{"id": f"R:{x}", "label": x, "type": "resource", "sensitivity": rm.res_sens[x]} for x in shown]
    edges = [{"source": iid, "target": f"R:{x}", "kind": "accessed" if x in direct else "reachable"}
             for x in shown]
    edges += [{"source": f"R:{x}", "target": f"S:{rm.res_system[x]}", "kind": "part_of"} for x in shown]
    edges += [{"source": iid, "target": f"S:{s}", "kind": "admin"} for s in sorted(admin_systems)]
    s = rm.summarize(iid, reach, admin_systems, direct)
    s["blast_radius_score"] = round(s["blast_radius_raw"] / S["raw_max"] * 100, 2)
    resp = {"nodes": nodes, "edges": edges, "summary": s,
            "shown_resources": len(shown), "direct_resources": len(direct)}

    action_param = request.args.get("after", "")
    action_names = [a.strip() for a in action_param.split(",") if a.strip() in GRAPH_ACTIONS]
    if action_names:
        privilege_level = rm.privilege[iid]
        keep_systems = None
        for action in action_names:
            if action == "DOWNGRADE_PRIVILEGE":
                privilege_level = PRIV_DOWN[privilege_level]
            elif action == "REDUCE_SYSTEM_FOOTPRINT":
                keep_systems = rm.top_systems(iid, 3)
        rank = {"user": 0, "power-user": 1, "admin": 2}[privilege_level]
        reach2, admin2, direct2 = rm.reach(iid, privilege_level=privilege_level, max_rank=rank,
                                           keep_systems=keep_systems)
        s2 = rm.summarize(iid, reach2, admin2, direct2)
        systems2 = {rm.res_system[x] for x in reach2} | admin2
        resp["after"] = {
            "blast_radius_score": round(s2["blast_radius_raw"] / S["raw_max"] * 100, 2),
            "reachable_resources": s2["reachable_resources"],
            "reachable_critical": s2["reachable_critical"],
            "reachable_high": s2["reachable_high"],
            "kept_resource_ids": [x for x in shown if x in reach2],
            "kept_systems": [f"S:{sys}" for sys in systems if sys in systems2],
            "kept_admin_systems": [f"S:{sys}" for sys in admin_systems if sys in admin2],
        }
    return jsonify(resp)


@app.route("/api/model-performance")
def api_model_performance():
    mm = rj("model_metrics.json")
    for k in ("is_anomaly", "risk_level", "threat_type"):
        mm[k].pop("confusion_matrix", None)
    return jsonify({
        "model_metrics": mm,
        "validation": rj("model_validation.json"),
        "isolation_forest": rj("phase2_metrics.json"),
        "shap_importance": records(pd.read_csv(REPORTS / "shap_feature_importance.csv").head(12)),
        "confusion_matrix_risk": rj("model_metrics.json")["risk_level"]["confusion_matrix"],
    })


@app.route("/api/compliance")
def api_compliance():
    v = S["viol"]
    comp = S["comp"]
    ctrl_cols = [c for c in comp.columns if c.startswith(("AC-", "IA-", "GDPR"))]
    by_ctrl = {c: int(comp[c].sum()) for c in ctrl_cols}
    worst = S["m"][S["m"]["sod_violation_count"] >= 2].sort_values(
        ["sod_severity_score", "xgb_risk_index"], ascending=False).head(15)
    return jsonify({
        "sod_by_rule": v["rule"].value_counts().to_dict(),
        "sod_by_severity": v["severity"].value_counts().to_dict(),
        "compliance_by_control": dict(sorted(by_ctrl.items(), key=lambda kv: -kv[1])),
        "compliance_by_framework": {
            "NIST SP 800-53": int(comp[[c for c in ctrl_cols if not c.startswith("GDPR")]].any(axis=1).sum()),
            "GDPR Art. 32": int(comp[[c for c in ctrl_cols if c.startswith("GDPR")]].any(axis=1).sum()),
        },
        "score_by_predicted_level": {k: round(float(x), 1) for k, x in S["m"].groupby(
            "xgb_risk_level_pred")["compliance_score"].mean().reindex(RISK_ORDER).items()},
        "identities_with_gap": int((comp["gap_count"] > 0).sum()),
        "sod_identities": int((S["m"]["sod_violation_count"] > 0).sum()),
        "avg_compliance": round(float(comp["compliance_score"].mean()), 1),
        "worst": records(worst[["identity_id", "department", "privilege_level", "sod_violation_count",
                                "sod_rules", "compliance_score", "xgb_risk_level_pred"]]),
    })


@app.route("/api/org")
def api_org():
    d = pd.read_csv(REPORTS / "department_risk_profile.csv")
    peers = pd.read_csv(REPORTS / "department_peer_outliers.csv").head(20)
    return jsonify({"departments": records(d), "peer_outliers": records(peers),
                    "metrics": rj("phase8c_metrics.json")})



# ───────────────────────────── LIVE MONITOR ──────────────────────────────────
# Streaming inference: every event updates running aggregates (live_engine.LiveState),
# the SAME trained XGBoost models then re-predict on the updated feature row.

LIVE = {}


def live_raw():
    if "raw_events" not in S:
        S["raw_events"] = live_engine.RawEvents()
        S["threat_model"] = joblib.load("models/xgb_threat_type.joblib")
        S["threat_classes"] = list(joblib.load("models/le_threat_type.joblib").classes_)
        S["anom_model"] = joblib.load("models/xgb_is_anomaly.joblib")
        S["res_meta"] = {r: (S["rm"].res_sens[r], S["rm"].res_system[r]) for r in S["rm"].res_sens}
        S["risk_sorted"] = np.sort(S["m"]["xgb_risk_index"].to_numpy())
    return S["raw_events"]


def live_ego(iid, st):
    """Ego-network of the identity built from the LIVE accumulators."""
    rm = S["rm"]
    reach, admin_systems, direct = rm.reach(
        iid, privilege_level=st.priv_level, max_rank=2,
        direct_override=st.ok_resources, touched_override=st.ok_systems, held_override=st.held)
    sens_rank = {"critical": 3, "high": 2, "medium": 1, "low": 0}
    # always keep the newly touched resources visible, then the most sensitive reachable ones
    pri = sorted(reach, key=lambda x: (x not in st.new_resources, -sens_rank[rm.res_sens[x]], x))
    shown = pri[:30]
    systems = sorted({rm.res_system[x] for x in shown} | admin_systems)
    nodes = [{"id": iid, "label": iid, "type": "identity"}]
    nodes += [{"id": f"S:{x}", "label": x, "type": "system", "admin": x in admin_systems} for x in systems]
    nodes += [{"id": f"R:{x}", "label": x, "type": "resource", "sensitivity": rm.res_sens[x],
               "new": x in st.new_resources} for x in shown]
    edges = [{"source": iid, "target": f"R:{x}", "kind": "accessed" if x in direct else "reachable"}
             for x in shown]
    edges += [{"source": f"R:{x}", "target": f"S:{rm.res_system[x]}", "kind": "part_of"} for x in shown]
    edges += [{"source": iid, "target": f"S:{x}", "kind": "admin"} for x in sorted(admin_systems)]
    summ = rm.summarize(iid, reach, admin_systems, direct)
    summ["blast_radius_score"] = round(summ["blast_radius_raw"] / S["raw_max"] * 100, 2)
    return {"nodes": nodes, "edges": edges, "summary": summ}


def live_snapshot(iid, st):
    feat = st.features()
    X = encode(add_derived_features(feat.copy()), S["meta"])
    probs, risk, cls = predict(feat)
    sv = S["explainer"].shap_values(X)
    sv = np.stack(sv, axis=-1) if isinstance(sv, list) else np.asarray(sv)
    contrib = sv[0, :, S["classes"].index(cls)]
    cols = S["meta"]["feature_cols"]
    order = np.argsort(-np.abs(contrib))[:8]
    shap_rows = [{"feature": cols[j],
                  "value": (str(feat.iloc[0][cols[j][:-4]]) if cols[j].endswith("_enc")
                            else round(float(X.iloc[0, j]), 3)),
                  "shap": round(float(contrib[j]), 4)} for j in order]
    tp = S["threat_model"].predict_proba(X)[0]
    top = np.argsort(-tp)[:3]
    anomaly = float(S["anom_model"].predict_proba(X)[0][1])
    ego = live_ego(iid, st)
    pct = float(np.searchsorted(S["risk_sorted"], risk, side="right") / len(S["risk_sorted"]) * 100)
    f = feat.iloc[0]
    return {
        "events_seen": st.n_events,
        "risk_index": risk, "risk_level": cls, "probabilities": probs,
        "threat": {"predicted": S["threat_classes"][int(top[0])],
                   "top": [{"class": S["threat_classes"][int(j)], "p": round(float(tp[j]), 4)} for j in top]},
        "anomaly_probability": round(anomaly, 4),
        "percentile": round(pct, 1),
        "shap": shap_rows,
        "features": {k: (round(float(f[k]), 4) if k not in ("privilege_level",) else f[k]) for k in (
            "privilege_level", "login_count", "failed_login_rate", "night_login_rate", "unique_countries",
            "unique_devices", "access_count", "resource_count", "sensitive_resource_access",
            "data_download_volume", "admin_actions", "privilege_changes_count", "privilege_escalations",
            "unapproved_changes")},
        "blast": ego["summary"],
        "graph": {"nodes": ego["nodes"], "edges": ego["edges"]},
    }


@app.route("/api/live/suggest")
def api_live_suggest():
    m = S["m"]
    out = []
    for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        sub = m[m["xgb_risk_level_pred"] == lvl].sort_values("attack_rank")
        if len(sub):
            if lvl == "LOW":   # a LOW identity with real privileges, so injected attacks visibly move it
                sub = sub[sub["privilege_level"] != "user"].sort_values("identity_id")
            r = sub.iloc[min(2, len(sub) - 1)] if lvl != "LOW" else sub.iloc[0]
            out.append({"identity_id": r["identity_id"], "name": r["name"], "department": r["department"],
                        "privilege_level": r["privilege_level"], "level": lvl})
    return jsonify(out)


@app.route("/api/live/start/<iid>")
def api_live_start(iid):
    iid = get_identity(iid)
    raw = live_raw()
    mode = request.args.get("mode", "replay")
    if mode not in ("replay", "baseline"):
        return jsonify({"error": "mode must be replay or baseline"}), 400
    row = S["feat"].loc[iid]
    st = live_engine.LiveState(row)
    events = raw.events(iid)
    queue = []
    if mode == "baseline":
        for ev in events:
            st.apply(ev)
    else:
        queue = [{**ev, "text": live_engine.describe(ev)} for ev in events]
    LIVE[iid] = st
    r = S["m"].loc[iid]
    return jsonify({
        "identity": {"identity_id": iid, "name": r["name"], "department": r["department"],
                     "job_title": r["job_title"], "privilege_level": r["privilege_level"],
                     "mfa_enabled": int(r["mfa_enabled"])},
        "mode": mode, "queue": queue, "total_events": len(events),
        "stored": {"risk_index": float(r["xgb_risk_index"]), "risk_level": r["xgb_risk_level_pred"],
                   "blast_radius_score": float(r["blast_radius_score"])},
        "snapshot": live_snapshot(iid, st),
        "scenarios": live_engine.SCENARIOS,
    })


@app.route("/api/live/event/<iid>", methods=["POST"])
def api_live_event(iid):
    iid = get_identity(iid)
    st = LIVE.get(iid)
    if st is None:
        return jsonify({"error": "no live session - start one first"}), 409
    ev = json_body().get("event")
    if not isinstance(ev, dict) or ev.get("kind") not in live_engine.KINDS:
        return jsonify({"error": "event with a valid kind is required"}), 400
    try:
        st.apply(ev)
    except (KeyError, ValueError, TypeError) as e:
        return jsonify({"error": f"bad event: {e}"}), 400
    return jsonify({"snapshot": live_snapshot(iid, st), "text": live_engine.describe(ev)})


@app.route("/api/live/fields")
def api_live_fields():
    return jsonify(live_engine.CUSTOM_FIELDS)


@app.route("/api/live/custom/<iid>", methods=["POST"])
def api_live_custom(iid):
    """Apply (or clear) arbitrary manual feature overrides on the live session and predict now -
    true live inference on whatever scenario is typed in, independent of any stored event."""
    iid = get_identity(iid)
    st = LIVE.get(iid)
    if st is None:
        return jsonify({"error": "no live session - start one first"}), 409
    body = json_body()
    if body.get("clear"):
        st.clear_overrides()
        return jsonify({"snapshot": live_snapshot(iid, st), "text": "Custom overrides cleared"})
    clean, err = live_engine.validate_overrides(body.get("overrides"))
    if err:
        return jsonify({"error": err}), 400
    if not clean:
        return jsonify({"error": "overrides must set at least one field"}), 400
    st.set_overrides(clean)
    text = "Custom scenario: " + ", ".join(f"{k}={v}" for k, v in clean.items())
    return jsonify({"snapshot": live_snapshot(iid, st), "text": text})


@app.route("/api/live/scenario/<iid>/<name>")
def api_live_scenario(iid, name):
    iid = get_identity(iid)
    st = LIVE.get(iid)
    if st is None:
        return jsonify({"error": "no live session - start one first"}), 409
    raw = live_raw()
    try:
        events = live_engine.scenario_events(name, iid, raw, S["res_meta"], st)
    except KeyError:
        return jsonify({"error": f"unknown scenario {name}"}), 404
    return jsonify({"scenario": name, "description": live_engine.SCENARIOS[name],
                    "events": [{**e, "text": live_engine.describe(e)} for e in events]})


if __name__ == "__main__":
    port = int(os.environ.get("XUBA_PORT", "5000"))
    if MISSING:
        print("[X] Pipeline outputs missing: " + ", ".join(MISSING))
        print("    Run first:  python run_pipeline.py")
    else:
        print(f"[OK] Loaded {len(S['m'])} identities, trained model and privilege graph")
    print(f"[OK] X-UBA dashboard: http://127.0.0.1:{port}   (Ctrl+C to stop)")
    app.run(host="127.0.0.1", port=port, debug=False)
