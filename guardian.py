#!/usr/bin/env python3
# guardian.py - Part 1 WATCH (Week 14): pantau 7 perangkat, catat ke CSV
import warnings
warnings.filterwarnings("ignore")

import csv
import os
import re
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

import yaml
from netmiko import ConnectHandler

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PLAYBOOK = "deploy_golden.yaml"
INVENTORY_FILE = os.path.join(BASE_DIR, "inventory.yaml")
POLICY_FILE = os.path.join(BASE_DIR, "desired_state.yaml")
CSV_COLUMNS = ["timestamp", "cycle", "device", "code", "item",
               "expected", "actual", "status", "action"]


def load_policy():
    with open(POLICY_FILE) as f:
        policy = yaml.safe_load(f)
    policy["npm_xyz"] = str(policy["npm_xyz"])
    return policy


def load_inventory(policy):
    with open(INVENTORY_FILE) as f:
        data = yaml.safe_load(f)
    found = {}

    def walk(node, groups, inherited):
        node = node or {}
        gvars = dict(inherited)
        gvars.update(node.get("vars") or {})
        for host, hvars in (node.get("hosts") or {}).items():
            merged = dict(gvars)
            merged.update(hvars or {})
            entry = found.setdefault(host, {"groups": [], "vars": {}})
            entry["groups"] += groups
            entry["vars"].update(merged)
        for gname, gnode in (node.get("children") or {}).items():
            walk(gnode, groups + [gname], gvars)

    walk(data["all"] if "all" in data else {"children": data}, [], {})
    xyz = policy["npm_xyz"]
    devices = []
    for name, e in found.items():
        v = e["vars"]
        short = re.sub("-" + re.escape(xyz) + "$", "", name)
        is_router = any("router" in g.lower() for g in e["groups"]) or \
            (not e["groups"] and short.upper().startswith("R"))
        password = str(v.get("ansible_password", ""))
        devices.append({
            "name": name, "short": short,
            "role": "router" if is_router else "switch",
            "ip": v.get("ansible_host", name),
            "username": v.get("ansible_user"),
            "password": password,
            "secret": str(v.get("ansible_become_password", password)),
        })
    return devices


def make(code, item, expected, actual, status):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": status}


def run(conn, cmd):
    return conn.send_command(cmd, read_timeout=30)


def expected_items(dev, policy):
    items = [("GS-01", "hostname", f"{dev['short']}-{policy['npm_xyz']}"),
             ("GS-02", "syslog", f"logging host {policy['syslog_server']}")]
    if dev["role"] == "router":
        lb = policy["router_policy"]["loopback"]
        items.append(("GS-03", lb["name"], "up + ip + description"))
    else:
        v = policy["switch_policy"]["critical_vlan"]
        items.append(("GS-04", f"VLAN {v['id']}", v["name"]))
    return items


def check_hostname(conn, dev, policy):
    expected = f"{dev['short']}-{policy['npm_xyz']}"
    prompt = conn.find_prompt()
    m = re.match(r"[^\s#>(]+", prompt)
    current = m.group(0) if m else prompt
    if current == expected:
        return make("GS-01", "hostname", expected, current, "COMPLIANT")
    return make("GS-01", "hostname", expected, f"renamed to {current}", "DRIFT")


def check_syslog(conn, dev, policy):
    ip = str(policy["syslog_server"])
    out = run(conn, "show running-config | include logging host")
    ok = re.search(r"^\s*logging host\s+" + re.escape(ip) + r"(\s|$)", out, re.M)
    return make("GS-02", "syslog", f"logging host {ip}",
                "present" if ok else "missing",
                "COMPLIANT" if ok else "DRIFT")


def check_loopback(conn, dev, policy):
    lb = policy["router_policy"]["loopback"]
    name, ip, mask, desc = lb["name"], lb["ip"], lb["mask"], lb["description"]
    out = run(conn, f"show running-config interface {name}")
    problems = []
    if not re.search(rf"^interface {re.escape(name)}\s*$", out, re.M | re.I):
        problems.append("missing")
    else:
        if re.search(r"^\s*shutdown\s*$", out, re.M):
            problems.append("shutdown")
        m = re.search(r"^\s*ip address (\S+ \S+)\s*$", out, re.M)
        if not m:
            problems.append("ip missing")
        elif m.group(1) != f"{ip} {mask}":
            problems.append(f"ip {m.group(1)}")
        m = re.search(r"^\s*description (.*?)\s*$", out, re.M)
        if not m:
            problems.append("description missing")
        elif m.group(1) != desc:
            problems.append(f"description {m.group(1)}")
    return make("GS-03", name, "up + ip + description",
                ", ".join(problems) or "OK",
                "DRIFT" if problems else "COMPLIANT")


def check_vlan(conn, dev, policy):
    v = policy["switch_policy"]["critical_vlan"]
    vid, vname = v["id"], v["name"]
    out = run(conn, f"show vlan id {vid}")
    m = re.search(rf"^{vid}\s+(\S+)", out, re.M)
    if not m:
        actual, status = "missing", "DRIFT"
    elif m.group(1) == vname:
        actual, status = vname, "COMPLIANT"
    else:
        actual, status = f"renamed to {m.group(1)}", "DRIFT"
    return make("GS-04", f"VLAN {vid}", vname, actual, status)


def unreachable_rows(dev, policy, reason):
    return [make(c, i, e, f"no connection ({reason})", "UNREACHABLE")
            for c, i, e in expected_items(dev, policy)]


def poll_device(dev, policy):
    checks = [check_hostname, check_syslog,
              check_loopback if dev["role"] == "router" else check_vlan]
    try:
        conn = ConnectHandler(
            device_type="cisco_ios", host=dev["ip"],
            username=dev["username"], password=dev["password"],
            secret=dev["secret"], timeout=20,
            auth_timeout=30, banner_timeout=30)
    except Exception as e:
        rows = unreachable_rows(dev, policy, type(e).__name__)
    else:
        try:
            if not conn.check_enable_mode():
                conn.enable()
            rows = [check(conn, dev, policy) for check in checks]
        except Exception as e:
            rows = unreachable_rows(dev, policy, type(e).__name__)
        finally:
            try:
                conn.disconnect()
            except Exception:
                pass
    for r in rows:
        r["device"] = dev["short"]
    return rows


def poll_all(devices, policy):
    start = time.time()
    with ThreadPoolExecutor(max_workers=len(devices)) as pool:
        per_device = list(pool.map(lambda d: poll_device(d, policy), devices))
    return [r for rows in per_device for r in rows], time.time() - start


def init_csv(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        with open(path, "w", newline="") as f:
            csv.writer(f).writerow(CSV_COLUMNS)


def write_csv(path, stamp, cycle, results):
    with open(path, "a", newline="") as f:
        w = csv.writer(f)
        for r in results:
            w.writerow([stamp, cycle, r["device"], r["code"], r["item"],
                        r["expected"], r["actual"], r["status"], "NONE"])


def show_cycle(stamp, cycle, results, count, elapsed):
    print(f"\n[{stamp}] === cycle {cycle} ===")
    for r in results:
        who = f"{r['device']} {r['code']}"
        if r["status"] == "COMPLIANT":
            print(f"  [OK]    {who} {r['item']}")
        elif r["status"] == "DRIFT":
            print(f"  [DRIFT] {who} {r['item']}: expected {r['expected']}, "
                  f"actual {r['actual']}")
        else:
            print(f"  [UNREACHABLE] {who} {r['item']}: {r['actual']}")
    print(f"  polled {count} devices in {elapsed:.1f}s")


def main(max_cycles=None):
    policy = load_policy()
    devices = load_inventory(policy)
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    csv_path = os.path.join(BASE_DIR, f"monitoring_log_{xyz}.csv")
    init_csv(csv_path)
    names = ", ".join(d["short"] for d in devices)
    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")
    cycle = 0
    try:
        while True:
            cycle += 1
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            results, elapsed = poll_all(devices, policy)
            write_csv(csv_path, stamp, cycle, results)
            show_cycle(stamp, cycle, results, len(devices), elapsed)
            if max_cycles and cycle >= max_cycles:
                break
            time.sleep(interval)
    except KeyboardInterrupt:
        print(f"\n[GUARDIAN-{xyz}] stopped")


if __name__ == "__main__":
    main()
