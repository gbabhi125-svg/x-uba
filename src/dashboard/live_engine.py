#!/usr/bin/env python3
"""
X-UBA Live Monitor - streaming feature engine.

The deployed models were trained on one feature row per identity, aggregated
from the raw login / resource-access / privilege-change tables
(src/data_generation/generate_dataset.py).  This module keeps the SAME
aggregates as running counters, so that every incoming event updates the
identity's feature row exactly as a full re-aggregation would, and the trained
models can re-predict after every single event.

Replaying an identity's real events from an empty state therefore ends on the
identical feature row (and prediction) as the batch pipeline - see
`python src/dashboard/live_engine.py --selftest`.
"""

import random
import sys
from pathlib import Path

import pandas as pd

SRC = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SRC))
from common import RAW  # noqa: E402

SENSITIVE = {"high", "critical"}
ADMIN_ACTIONS = {"export", "sql_query", "api_call"}
PRIV_RANK = {"user": 0, "power-user": 1, "admin": 2}
STATIC_COLS = ["department", "job_title", "privilege_level", "is_service", "is_contractor",
               "inactive_days", "mfa_enabled", "n_systems"]
KINDS = {"login", "access", "privilege"}


class LiveState:
    """Running aggregates for one identity (mirrors the batch aggregation)."""

    def __init__(self, static):
        self.static = {k: static[k] for k in STATIC_COLS}
        self.priv_level = self.static["privilege_level"]
        self.n_events = 0
        # login aggregates
        self.n_login = self.n_failed = self.n_night = 0
        self.countries, self.devices, self.mfa_sum = set(), set(), 0.0
        # privilege aggregates
        self.n_priv = self.n_grant = self.n_unapproved = 0
        self.held = {}                       # system -> highest rank granted / modified to
        # access aggregates
        self.n_access = self.n_sens = self.n_admin = 0
        self.resources, self.systems, self.volume = set(), set(), 0.0
        self.ok_resources, self.ok_systems = set(), set()   # successful access only (attacker reach)
        self.new_resources = set()           # resources first touched by injected (non-replay) events
        self.overrides = {}                  # manual "custom scenario" feature overrides, applied last

    def apply(self, ev):
        k = ev["kind"]
        injected = bool(ev.get("injected"))
        if k == "login":
            self.n_login += 1
            self.n_failed += ev["status"] == "failed"
            self.n_night += ev["time_class"] == "night"
            self.countries.add(ev["country"])
            self.devices.add(ev["device"])
            self.mfa_sum += float(ev["mfa_used"])
        elif k == "access":
            self.n_access += 1
            self.resources.add(ev["resource_id"])
            self.systems.add(ev["system"])
            self.n_sens += ev["sensitivity"] in SENSITIVE
            self.n_admin += ev["action"] in ADMIN_ACTIONS
            self.volume += float(ev["volume"])
            if ev["status"] == "success":
                if injected and ev["resource_id"] not in self.ok_resources:
                    self.new_resources.add(ev["resource_id"])
                self.ok_resources.add(ev["resource_id"])
                self.ok_systems.add(ev["system"])
        elif k == "privilege":
            self.n_priv += 1
            self.n_grant += ev["change_type"] == "grant"
            self.n_unapproved += ev["approval_status"] == "unapproved"
            if ev["change_type"] in ("grant", "modify"):
                r = PRIV_RANK[ev["new"]]
                self.held[ev["system"]] = max(self.held.get(ev["system"], -1), r)
            # An injected escalation also raises the identity's own privilege level
            if ev.get("raise_level") and PRIV_RANK[ev["new"]] > PRIV_RANK[self.priv_level]:
                self.priv_level = ev["new"]
        else:
            raise ValueError(f"unknown event kind {k!r}")
        self.n_events += 1
        # A manual "custom scenario" override is a snapshot prediction, not a standing fact -
        # once a new event streams in (replay resumes, or an attack scenario is injected) the
        # live-accumulated truth must win again, or the overridden fields would silently stay
        # frozen at the typed value forever, masking whatever the new events do to them.
        self.overrides = {}

    def set_overrides(self, values):
        """Replace the manual override dict (arbitrary subset of feature columns). Values are
        applied on TOP of the live-accumulated row, so a guide/examiner can type any scenario
        -- any numbers at all -- and get a real prediction, independent of the event history."""
        self.overrides = dict(values)
        if "privilege_level" in values:       # also drives the privilege graph / blast radius
            self.priv_level = values["privilege_level"]

    def clear_overrides(self):
        self.overrides = {}

    def features(self):
        """One-row frame with exactly the columns of identity_features.csv (minus targets)."""
        n = self.n_login
        row = dict(self.static)
        row["privilege_level"] = self.priv_level
        row.update(
            login_count=n,
            failed_login_rate=self.n_failed / n if n else 0.0,
            night_login_rate=self.n_night / n if n else 0.0,
            unique_countries=len(self.countries),
            unique_devices=len(self.devices),
            mfa_usage_rate=self.mfa_sum / n if n else 0.0,
            privilege_changes_count=self.n_priv,
            privilege_escalations=self.n_grant,
            unapproved_changes=self.n_unapproved,
            access_count=self.n_access,
            resource_count=len(self.resources),
            system_count=len(self.systems),
            sensitive_resource_access=self.n_sens,
            data_download_volume=self.volume,
            admin_actions=self.n_admin,
        )
        row.update(self.overrides)
        if "privilege_level" in self.overrides:
            row["privilege_level"] = self.overrides["privilege_level"]
        return pd.DataFrame([row])


class RawEvents:
    """The three raw event tables, loaded once, queried per identity."""

    def __init__(self):
        self.login = pd.read_csv(f"{RAW}/login_events.csv", usecols=[
            "identity_id", "timestamp", "country", "device_id", "status", "mfa_used", "time_class"])
        self.access = pd.read_csv(f"{RAW}/resource_access.csv", usecols=[
            "identity_id", "timestamp", "resource_id", "system_name", "sensitivity", "action",
            "data_volume", "status"])
        self.priv = pd.read_csv(f"{RAW}/privilege_changes.csv", usecols=[
            "identity_id", "timestamp", "change_type", "old_privilege", "new_privilege",
            "system_name", "approval_status"])
        self.usual = {}

    def events(self, iid):
        out = []
        for r in self.login[self.login["identity_id"] == iid].itertuples(index=False):
            out.append({"kind": "login", "ts": r.timestamp, "country": r.country, "device": r.device_id,
                        "status": r.status, "mfa_used": int(r.mfa_used), "time_class": r.time_class})
        for r in self.access[self.access["identity_id"] == iid].itertuples(index=False):
            out.append({"kind": "access", "ts": r.timestamp, "resource_id": r.resource_id,
                        "system": r.system_name, "sensitivity": r.sensitivity, "action": r.action,
                        "volume": float(r.data_volume), "status": r.status})
        for r in self.priv[self.priv["identity_id"] == iid].itertuples(index=False):
            out.append({"kind": "privilege", "ts": r.timestamp, "change_type": r.change_type,
                        "old": r.old_privilege, "new": r.new_privilege, "system": r.system_name,
                        "approval_status": r.approval_status})
        out.sort(key=lambda e: (e["ts"], e["kind"]))
        return out

    def usual_login(self, iid):
        """The identity's most common country and device (its normal pattern)."""
        if iid not in self.usual:
            d = self.login[self.login["identity_id"] == iid]
            if len(d):
                self.usual[iid] = (d["country"].mode().iloc[0], d["device_id"].mode().iloc[0])
            else:
                self.usual[iid] = ("India", "Laptop-01")
        return self.usual[iid]


def describe(ev):
    """One-line human description of an event for the live feed."""
    k = ev["kind"]
    if k == "login":
        ok = "Login" if ev["status"] == "success" else "FAILED login"
        mfa = "MFA" if ev["mfa_used"] else "no MFA"
        return f"{ok} from {ev['country']} on {ev['device']} ({ev['time_class'].replace('_', ' ')}, {mfa})"
    if k == "access":
        return (f"{ev['action']} {ev['resource_id']} on {ev['system']} "
                f"[{ev['sensitivity']}] {ev['volume']:.1f} MB ({ev['status']})")
    return (f"Privilege {ev['change_type']}: {ev['old']} -> {ev['new']} on {ev['system']} "
            f"({ev['approval_status']})")


SCENARIOS = {
    "normal": "Normal activity: business-hours logins from the usual country and device.",
    "brute_force": "Brute force: a burst of failed night-time logins from a new country and device.",
    "takeover": "Account takeover: successful no-MFA night logins from two new countries.",
    "exfiltration": "Data exfiltration: bulk exports of high / critical resources.",
    "escalation": "Privilege escalation: an unapproved grant of admin on a critical system.",
    "full_attack": "Full attack chain: takeover, then escalation, then exfiltration.",
}


def scenario_events(name, iid, raw, resources, state):
    """Generate the events of a named scenario. Deterministic per (identity, scenario, history)."""
    if name not in SCENARIOS:
        raise KeyError(name)
    rnd = random.Random(f"{iid}|{name}|{state.n_events}")
    home_country, home_device = raw.usual_login(iid)
    by_sens = {"critical": [], "high": []}
    for rid, (sens, system) in resources.items():
        if sens in by_sens:
            by_sens[sens].append((rid, system))
    by_sens = {k: sorted(v) for k, v in by_sens.items()}

    def login(status, country, device, tc, mfa):
        return {"kind": "login", "status": status, "country": country, "device": device,
                "time_class": tc, "mfa_used": mfa, "injected": True}

    def export(sens, vol):
        rid, system = rnd.choice(by_sens[sens])
        return {"kind": "access", "resource_id": rid, "system": system, "sensitivity": sens,
                "action": "export", "volume": round(rnd.uniform(*vol), 2), "status": "success",
                "injected": True}

    if name == "normal":
        return [login("success", home_country, home_device, "business_hours", 1) for _ in range(5)]
    if name == "brute_force":
        c = rnd.choice(["Romania", "Russia", "Nigeria", "Vietnam"])
        return [login("failed", c, "Unknown-Device-" + str(rnd.randint(10, 99)), "night", 0)
                for _ in range(20)]
    if name == "takeover":
        cs = rnd.sample(["Romania", "Russia", "Brazil", "Nigeria", "Vietnam"], 2)
        return [login("success", cs[i % 2], "Unknown-Device-" + str(rnd.randint(10, 99)), "night", 0)
                for i in range(6)]
    if name == "exfiltration":
        return [export(rnd.choice(["critical", "high"]), (80, 350)) for _ in range(10)]
    if name == "escalation":
        rid, system = rnd.choice(by_sens["critical"])
        return [{"kind": "privilege", "change_type": "grant", "old": state.priv_level, "new": "admin",
                 "system": system, "approval_status": "unapproved", "raise_level": True,
                 "injected": True}]
    # full chain
    return (scenario_events("takeover", iid, raw, resources, state)
            + scenario_events("escalation", iid, raw, resources, state)
            + scenario_events("exfiltration", iid, raw, resources, state))


# ───────────────────────────── self-test ─────────────────────────────────────
if __name__ == "__main__" and "--selftest" in sys.argv:
    import os
    import numpy as np
    from common import PROJECT_ROOT
    os.chdir(PROJECT_ROOT)
    feat = pd.read_csv("data/processed/identity_features.csv").set_index("identity_id", drop=False)
    raw = RawEvents()
    cols = ["login_count", "failed_login_rate", "night_login_rate", "unique_countries", "unique_devices",
            "mfa_usage_rate", "privilege_changes_count", "privilege_escalations", "unapproved_changes",
            "access_count", "resource_count", "system_count", "sensitive_resource_access",
            "data_download_volume", "admin_actions"]
    rng = np.random.default_rng(0)
    ids = list(rng.choice(feat.index, 300, replace=False))
    bad = 0
    for iid in ids:
        st = LiveState(feat.loc[iid])
        for ev in raw.events(iid):
            st.apply(ev)
        got, want = st.features().iloc[0][cols].astype(float), feat.loc[iid, cols].astype(float)
        if not np.allclose(got.values, want.values, atol=1e-6):
            bad += 1
            print("MISMATCH", iid, dict(zip(cols, zip(got.values, want.values))))
    print(f"replay-vs-batch feature rows identical for {len(ids) - bad}/{len(ids)} sampled identities")
    sys.exit(1 if bad else 0)


# Feature columns a free-text "custom scenario" panel may override, with input type and bounds.
CUSTOM_FIELDS = {
    "privilege_level": {"type": "choice", "choices": ["user", "power-user", "admin"]},
    "login_count": {"type": "number", "min": 0, "max": 2000},
    "failed_login_rate": {"type": "number", "min": 0, "max": 1},
    "night_login_rate": {"type": "number", "min": 0, "max": 1},
    "unique_countries": {"type": "number", "min": 0, "max": 50},
    "unique_devices": {"type": "number", "min": 0, "max": 100},
    "mfa_usage_rate": {"type": "number", "min": 0, "max": 1},
    "access_count": {"type": "number", "min": 0, "max": 5000},
    "resource_count": {"type": "number", "min": 0, "max": 1000},
    "system_count": {"type": "number", "min": 0, "max": 50},
    "sensitive_resource_access": {"type": "number", "min": 0, "max": 2000},
    "data_download_volume": {"type": "number", "min": 0, "max": 100000},
    "admin_actions": {"type": "number", "min": 0, "max": 2000},
    "privilege_changes_count": {"type": "number", "min": 0, "max": 500},
    "privilege_escalations": {"type": "number", "min": 0, "max": 500},
    "unapproved_changes": {"type": "number", "min": 0, "max": 500},
    "inactive_days": {"type": "number", "min": 0, "max": 2000},
    "mfa_enabled": {"type": "choice", "choices": [0, 1]},
}


def validate_overrides(body):
    """dict -> (clean overrides, error-or-None). Unknown keys / bad types are rejected."""
    out = {}
    for k, v in (body or {}).items():
        if k not in CUSTOM_FIELDS:
            return None, f"unknown field {k!r}"
        spec = CUSTOM_FIELDS[k]
        if spec["type"] == "choice":
            if v not in spec["choices"]:
                return None, f"{k} must be one of {spec['choices']}"
            out[k] = v
        else:
            try:
                fv = float(v)
            except (TypeError, ValueError):
                return None, f"{k} must be a number"
            if not (spec["min"] <= fv <= spec["max"]):
                return None, f"{k} must be between {spec['min']} and {spec['max']}"
            out[k] = fv
    return out, None
