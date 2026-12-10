#!/usr/bin/env python3
"""Make the lab API hold exactly what intent.yaml says: its VLANs and its ACL, nothing else.

    python3 sync.py intent.yaml --dry-run    # print the plan; change nothing
    python3 sync.py intent.yaml              # plan, apply, then check the result

Reads LAB_API_URL (default http://api:8000), LAB_USERNAME and LAB_PASSWORD from the environment.
No token or password is ever written in this file.
"""
import argparse
import ipaddress
import os
import random
import re
import sys
import time
import uuid

import requests
import yaml

API = os.environ.get("LAB_API_URL", "http://api:8000").rstrip("/")
NAME_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")
PROTOCOLS = {"tcp", "udp", "icmp", "any"}
ACL_FIELDS = ("action", "src", "dst", "protocol", "port", "description")  # what the API stores
MAX_TRIES = 6


# ---------------------------------------------------------------- the HTTP client
class Client:
    """A logged-in session with the lab API that copes with 401, 429, 503 and lost responses."""

    def __init__(self):
        self.token = None
        self.requests = 0
        self.writes = 0

    def login(self):
        try:
            user, password = os.environ["LAB_USERNAME"], os.environ["LAB_PASSWORD"]
        except KeyError:
            sys.exit("Set LAB_USERNAME and LAB_PASSWORD in the environment first.")
        for attempt in range(1, MAX_TRIES + 1):
            try:
                r = requests.post(f"{API}/api/v1/auth/token", json={"username": user, "password": password}, timeout=5)
            except (requests.ConnectionError, requests.Timeout):
                time.sleep(attempt)  # logging in changes nothing, so it's always safe to retry
                continue
            r.raise_for_status()
            self.token = r.json()["token"]
            print(f"  (logged in as {user})")
            return
        sys.exit("can't reach the API to log in")

    def call(self, method, path, body=None, idem_key=None):
        """Send one request until it succeeds, and return the response.

        Retries only what is safe to retry: GET, PUT and DELETE are idempotent, and a POST only
        when it carries an Idempotency-Key (the server then replays the first result).
        A DELETE whose response was lost may come back 404 on the retry: it already happened.
        """
        if self.token is None:
            self.login()
        safe = method in ("GET", "PUT", "DELETE") or idem_key is not None
        url = f"{API}{path}"
        failures, retried_after_loss = 0, False
        while True:
            headers = {"Authorization": f"Bearer {self.token}"}
            if idem_key:
                headers["Idempotency-Key"] = idem_key
            self.requests += 1
            try:
                r = requests.request(method, url, json=body, headers=headers, timeout=5)
            except (requests.ConnectionError, requests.Timeout) as e:
                if not safe:
                    sys.exit(f"{method} {path}: no response, and it isn't safe to retry — check the state by hand")
                problem, retried_after_loss = f"no response ({type(e).__name__})", True
            else:
                if r.status_code == 401:
                    print("  401: token expired — logging in again")
                    self.login()
                    continue
                if r.status_code == 429:
                    wait = float(r.headers.get("Retry-After", "1"))
                    time.sleep(wait)
                    continue
                if r.status_code == 503:
                    problem = "503"
                elif method == "DELETE" and r.status_code == 404 and retried_after_loss:
                    return r  # the first attempt deleted it; only the reply was lost
                else:
                    if not r.ok:
                        sys.exit(f"{method} {path}: {r.status_code} {r.reason}: {r.text.strip()}")
                    return r
            failures += 1
            if failures >= MAX_TRIES:
                sys.exit(f"{method} {path}: giving up after {failures} tries ({problem})")
            wait = 2 ** (failures - 1) * 0.5 + random.uniform(0, 0.3)
            print(f"  {method} {path}: {problem} — retrying in {wait:.1f}s")
            time.sleep(wait)

    def get(self, path):
        return self.call("GET", path).json()

    def write(self, method, path, body=None, idem_key=None):
        self.writes += 1
        return self.call(method, path, body, idem_key)


# ---------------------------------------------------------------- the intent
def load_intent(path):
    """Read intent.yaml and check its rules. Returns (vlans {id: name}, acl [entry, ...])."""
    with open(path) as f:
        intent = yaml.safe_load(f) or {}
    errors = []
    vlans, acl = {}, []
    for v in intent.get("vlans") or []:
        vid, name = v.get("id"), v.get("name")
        if not isinstance(vid, int) or not 2 <= vid <= 4094:
            errors.append(f"VLAN id {vid!r}: must be 2 to 4094")
        elif vid in vlans:
            errors.append(f"VLAN {vid} is listed twice")
        if not isinstance(name, str) or not NAME_RE.match(name):
            errors.append(f"VLAN {vid} name {name!r}: 1 to 32 letters, digits, '-' or '_'")
        vlans[vid] = name
    if len(vlans) < 6:
        errors.append("at least 6 VLANs are needed")
    block = ipaddress.ip_network(f"10.{int(str(intent.get('student_id_last4', '0000'))[2:])}.0.0/16")
    for e in intent.get("acl") or []:
        entry = normalise(e)
        acl.append(entry)
        if entry["action"] not in ("permit", "deny"):
            errors.append(f"{entry['description']}: action must be permit or deny")
        for f in ("src", "dst"):
            try:
                if not ipaddress.ip_network(str(entry[f]), strict=False).subnet_of(block):
                    errors.append(f"{entry['description']}: {f} {entry[f]} is outside {block}")
            except (ValueError, TypeError):
                errors.append(f"{entry['description']}: {f} {entry[f]!r} isn't a network")
        if entry["protocol"] not in PROTOCOLS:
            errors.append(f"{entry['description']}: protocol must be one of {sorted(PROTOCOLS)}")
        if entry["port"] is not None and (entry["protocol"] not in ("tcp", "udp") or not 1 <= entry["port"] <= 65535):
            errors.append(f"{entry['description']}: a port only on tcp or udp, 1 to 65535")
    if len(acl) < 4:
        errors.append("at least 4 ACL entries are needed")
    if not any(e["action"] == "permit" for e in acl) or not any(e["action"] == "deny" for e in acl):
        errors.append("the ACL needs at least one permit and one deny")
    if not any(e["port"] is not None for e in acl):
        errors.append("at least one ACL entry needs a port")
    if errors:
        print(f"{path} breaks the rules:")
        for e in errors:
            print(f"  - {e}")
        sys.exit(1)
    return vlans, acl


def normalise(e):
    """An ACL entry with exactly the fields the API stores, defaults filled in."""
    return {"action": e.get("action"), "src": e.get("src"), "dst": e.get("dst"),
            "protocol": e.get("protocol") or "any", "port": e.get("port"), "description": e.get("description") or ""}


def show(e):
    port = "" if e["port"] is None else f"/{e['port']}"
    return f"{e['action']} {e['src']} -> {e['dst']} {e['protocol']}{port} ({e['description']})"


# ---------------------------------------------------------------- plan, apply, check
def read_state(c):
    vlans = {v["id"]: v["name"] for v in c.get("/api/v1/vlans")["items"]}
    acl = c.get("/api/v1/acl/entries")["items"]
    return vlans, acl


def make_plan(want_vlans, want_acl, have_vlans, have_acl):
    """A list of steps: (description, method, path, body, idempotency key)."""
    plan = []
    for vid, name in sorted(want_vlans.items()):
        if vid not in have_vlans:
            plan.append((f"create VLAN {vid} {name}", "PUT", f"/api/v1/vlans/{vid}", {"name": name}, None))
        elif have_vlans[vid] != name:
            plan.append((f"rename VLAN {vid} {have_vlans[vid]} -> {name}", "PUT", f"/api/v1/vlans/{vid}", {"name": name}, None))
    for vid in sorted(have_vlans):
        if vid != 1 and vid not in want_vlans:
            plan.append((f"delete VLAN {vid} {have_vlans[vid]}", "DELETE", f"/api/v1/vlans/{vid}", None, None))

    # The ACL is ordered and the API can only append, so keep the longest run of existing entries
    # that already matches the start of the intent, delete everything after it, and append the rest.
    keep = 0
    while keep < len(have_acl) and keep < len(want_acl) and \
            {k: have_acl[keep].get(k) for k in ACL_FIELDS} == want_acl[keep]:
        keep += 1
    for e in have_acl[keep:]:
        plan.append((f"delete ACL entry {e['id']}: {show(e)}", "DELETE", f"/api/v1/acl/entries/{e['id']}", None, None))
    run = uuid.uuid4().hex[:12]  # chosen once per run, before any attempt
    for i, e in enumerate(want_acl[keep:], start=keep):
        plan.append((f"add ACL entry #{i + 1}: {show(e)}", "POST", "/api/v1/acl/entries", e, f"sync-{run}-{i}"))
    return plan


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("intent")
    ap.add_argument("--dry-run", action="store_true", help="print the plan and change nothing")
    a = ap.parse_args()

    want_vlans, want_acl = load_intent(a.intent)
    c = Client()
    have_vlans, have_acl = read_state(c)
    plan = make_plan(want_vlans, want_acl, have_vlans, have_acl)

    print(f"Plan: {len(plan)} change(s)" + (" — the API already matches the intent" if not plan else ""))
    for what, *_ in plan:
        print(f"  - {what}")
    if a.dry_run or not plan:
        if a.dry_run:
            print("Dry run: nothing changed.")
        return 0

    print("Applying:")
    for what, method, path, body, key in plan:
        r = c.write(method, path, body, key)
        replay = " (replayed)" if r.headers.get("Idempotent-Replayed") == "true" else ""
        print(f"  {r.status_code} {what}{replay}")

    have_vlans, have_acl = read_state(c)
    left = make_plan(want_vlans, want_acl, have_vlans, have_acl)
    print(f"{c.requests} requests sent, {c.writes} writes planned and applied.")
    if left:
        print("CHECK FAILED: the API does NOT match the intent:")
        for what, *_ in left:
            print(f"  - still to do: {what}")
        return 1
    print("CHECK OK: the API matches the intent.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
