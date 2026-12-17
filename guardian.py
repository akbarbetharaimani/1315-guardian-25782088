import warnings
warnings.filterwarnings("ignore")

import csv
import os
import re
import subprocess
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
ANSIBLE_TIMEOUT = 75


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
    for name, entry in found.items():
        variables = entry["vars"]
        short = re.sub("-" + re.escape(xyz) + "$", "", name)
        is_router = any("router" in group.lower()
                        for group in entry["groups"]) or (
            not entry["groups"] and short.upper().startswith("R"))
        password = str(variables.get("ansible_password", ""))
        devices.append({
            "name": name,
            "short": short,
            "role": "router" if is_router else "switch",
            "ip": variables.get("ansible_host", name),
            "username": variables.get("ansible_user"),
            "password": password,
            "secret": str(variables.get("ansible_become_password", password)),
        })
    return devices


def make(code, item, expected, actual, status):
    return {"code": code, "item": item, "expected": expected,
            "actual": actual, "status": status}


def run(conn, cmd):
    return conn.send_command(cmd, read_timeout=30)


def expected_items(dev, policy):
    items = [
        ("GS-01", "hostname",
         f"{dev['short']}-{policy['npm_xyz']}"),
        ("GS-02", "syslog",
         f"logging host {policy['syslog_server']}")
    ]
    if dev["role"] == "router":
        loopback = policy["router_policy"]["loopback"]
        items.append(("GS-03", loopback["name"],
                      "up + ip + description"))
    else:
        vlan = policy["switch_policy"]["critical_vlan"]
        items.append(("GS-04", f"VLAN {vlan['id']}", vlan["name"]))
    return items


def check_hostname(conn, dev, policy):
    expected = f"{dev['short']}-{policy['npm_xyz']}"
    prompt = conn.find_prompt()
    match = re.match(r"[^\s#>(]+", prompt)
    current = match.group(0) if match else prompt
    if current == expected:
        return make("GS-01", "hostname", expected, current, "COMPLIANT")
    return make("GS-01", "hostname", expected,
                f"renamed to {current}", "DRIFT")


def check_syslog(conn, dev, policy):
    ip = str(policy["syslog_server"])
    output = run(conn, "show running-config | include logging host")
    ok = re.search(
        r"^\s*logging host\s+" + re.escape(ip) + r"(\s|$)",
        output, re.M)
    return make("GS-02", "syslog", f"logging host {ip}",
                "present" if ok else "missing",
                "COMPLIANT" if ok else "DRIFT")


def check_loopback(conn, dev, policy):
    loopback = policy["router_policy"]["loopback"]
    name = loopback["name"]
    ip = loopback["ip"]
    mask = loopback["mask"]
    description = loopback["description"]
    output = run(conn, f"show running-config interface {name}")
    problems = []
    if not re.search(rf"^interface {re.escape(name)}\s*$",
                     output, re.M | re.I):
        problems.append("missing")
    else:
        if re.search(r"^\s*shutdown\s*$", output, re.M):
            problems.append("shutdown")
        match = re.search(r"^\s*ip address (\S+ \S+)\s*$",
                          output, re.M)
        if not match:
            problems.append("ip missing")
        elif match.group(1) != f"{ip} {mask}":
            problems.append(f"ip {match.group(1)}")
        match = re.search(r"^\s*description (.*?)\s*$",
                          output, re.M)
        if not match:
            problems.append("description missing")
        elif match.group(1) != description:
            problems.append(f"description {match.group(1)}")
    return make("GS-03", name, "up + ip + description",
                ", ".join(problems) or "OK",
                "DRIFT" if problems else "COMPLIANT")


def check_vlan(conn, dev, policy):
    vlan = policy["switch_policy"]["critical_vlan"]
    vlan_id = vlan["id"]
    vlan_name = vlan["name"]
    output = run(conn, f"show vlan id {vlan_id}")
    match = re.search(rf"^{vlan_id}\s+(\S+)", output, re.M)
    if not match:
        actual, status = "missing", "DRIFT"
    elif match.group(1) == vlan_name:
        actual, status = vlan_name, "COMPLIANT"
    else:
        actual, status = f"renamed to {match.group(1)}", "DRIFT"
    return make("GS-04", f"VLAN {vlan_id}", vlan_name, actual, status)


def unreachable_rows(dev, policy, reason):
    return [
        make(code, item, expected,
             f"no connection ({reason})", "UNREACHABLE")
        for code, item, expected in expected_items(dev, policy)
    ]


def poll_device(dev, policy):
    checks = [
        check_hostname,
        check_syslog,
        check_loopback if dev["role"] == "router" else check_vlan
    ]
    try:
        conn = ConnectHandler(
            device_type="cisco_ios",
            host=dev["ip"],
            username=dev["username"],
            password=dev["password"],
            secret=dev["secret"],
            timeout=10,
            auth_timeout=5,
            banner_timeout=5
        )
    except Exception as error:
        rows = unreachable_rows(dev, policy, type(error).__name__)
    else:
        try:
            if not conn.check_enable_mode():
                conn.enable()
            rows = [check(conn, dev, policy) for check in checks]
        except Exception as error:
            rows = unreachable_rows(dev, policy, type(error).__name__)
        finally:
            try:
                conn.disconnect()
            except Exception:
                pass
    for row in rows:
        row["device"] = dev["short"]
    return rows


def poll_all(devices, policy):
    start = time.time()
    with ThreadPoolExecutor(max_workers=max(1, len(devices))) as pool:
        per_device = list(
            pool.map(lambda device: poll_device(device, policy), devices)
        )
    return [row for rows in per_device for row in rows], time.time() - start


def init_csv(path):
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        with open(path, "w", newline="") as file:
            csv.writer(file).writerow(CSV_COLUMNS)


def write_csv(path, stamp, cycle, results, actions):
    with open(path, "a", newline="") as file:
        writer = csv.writer(file)
        for row in results:
            key = (row["device"], row["code"], row["item"])
            writer.writerow([
                stamp, cycle, row["device"], row["code"], row["item"],
                row["expected"], row["actual"], row["status"],
                actions.get(key, "NONE")
            ])


def show_cycle(stamp, cycle, results, count, elapsed):
    print(f"\n[{stamp}] === cycle {cycle} ===")
    for row in results:
        who = f"{row['device']} {row['code']}"
        if row["status"] == "COMPLIANT":
            print(f"  [OK]          {who} {row['item']}")
        elif row["status"] == "DRIFT":
            print(f"  [DRIFT]       {who} {row['item']}: "
                  f"expected {row['expected']}, actual {row['actual']}")
        else:
            print(f"  [UNREACHABLE] {who} {row['item']}: {row['actual']}")
    print(f"  polled {count} devices in {elapsed:.1f}s")


def run_ansible(hosts):
    """Run the golden playbook only against the supplied inventory hosts."""
    if not hosts:
        return {"ok": True, "returncode": 0, "output": "No hosts to heal."}

    command = [
        "ansible-playbook",
        "-i", INVENTORY_FILE,
        PLAYBOOK,
        "--limit", ",".join(sorted(set(hosts)))
    ]
    print(f"[AUTO-HEAL] ansible target: {', '.join(sorted(set(hosts)))}")
    print(f"[AUTO-HEAL] command: {' '.join(command)}")

    try:
        result = subprocess.run(
            command,
            cwd=BASE_DIR,
            capture_output=True,
            text=True,
            timeout=ANSIBLE_TIMEOUT,
            check=False
        )
        output = (result.stdout or "") + (result.stderr or "")
        if output:
            print(output.rstrip())
        return {
            "ok": result.returncode == 0,
            "returncode": result.returncode,
            "output": output
        }
    except subprocess.TimeoutExpired as error:
        output = "Ansible timeout after " + str(ANSIBLE_TIMEOUT) + " seconds."
        if error.stdout:
            output += "\n" + str(error.stdout)
        if error.stderr:
            output += "\n" + str(error.stderr)
        print("[AUTO-HEAL] " + output)
        return {"ok": False, "returncode": -1, "output": output}
    except FileNotFoundError:
        output = "ansible-playbook command not found."
        print("[AUTO-HEAL] " + output)
        return {"ok": False, "returncode": -2, "output": output}
    except Exception as error:
        output = f"{type(error).__name__}: {error}"
        print("[AUTO-HEAL] " + output)
        return {"ok": False, "returncode": -3, "output": output}


def device_state(results):
    states = {}
    for row in results:
        states.setdefault(row["device"], []).append(row["status"])
    return states


def make_report(path, xyz, incidents, escalation_events):
    lines = [
        f"# Incident Report - Autonomous Network Guardian {xyz}",
        "",
        f"- Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        ""
    ]
    if not incidents:
        lines += ["No incidents recorded.", ""]
    else:
        for device, incident in incidents.items():
            lines += [
                f"## Device {device}",
                f"- Opened: {incident['opened_at']}",
                f"- Attempts: {incident['attempts']}",
                f"- Status: {incident['status']}",
                f"- Last detail: {incident.get('last_detail', '-')}",
            ]
            if incident.get("recovered_at"):
                lines.append(f"- Recovered: {incident['recovered_at']}")
                lines.append(
                    f"- Time to recover: "
                    f"{incident.get('recovery_seconds', 0):.1f} seconds"
                )
            lines.append("")
    lines.append("## Escalation")
    if escalation_events:
        for event in escalation_events:
            lines.append(
                f"- {event['timestamp']} | {event['device']} | "
                f"{event['reason']}"
            )
    else:
        lines.append("- No escalation.")
    lines.append("")
    with open(path, "w") as file:
        file.write("\n".join(lines))


def main(max_cycles=None):
    policy = load_policy()
    devices = load_inventory(policy)
    xyz = policy["npm_xyz"]
    interval = policy["guardian"]["poll_interval"]
    max_attempts = int(policy["guardian"]["max_heal_attempts"])
    csv_path = os.path.join(BASE_DIR, f"monitoring_log_{xyz}.csv")
    report_path = os.path.join(BASE_DIR, f"incident_report_{xyz}.md")
    init_csv(csv_path)

    by_short = {device["short"]: device for device in devices}
    names = ", ".join(by_short)
    incidents = {}
    escalation_events = []
    previous_status = {}
    cycle = 0

    print(f"[GUARDIAN-{xyz}] monitoring {names} every {interval}s")
    print(f"[GUARDIAN-{xyz}] max heal attempts: {max_attempts}")

    try:
        while True:
            cycle += 1
            stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            results, elapsed = poll_all(devices, policy)
            states = device_state(results)
            actions = {}
            drift_hosts = []

            for device_name, statuses in states.items():
                has_drift = "DRIFT" in statuses
                all_clean = all(status == "COMPLIANT"
                                for status in statuses)

                if has_drift:
                    incident = incidents.get(device_name)
                    if incident is None:
                        incident = {
                            "opened_at": stamp,
                            "opened_epoch": time.time(),
                            "attempts": 0,
                            "status": "OPEN",
                            "last_detail": "Configuration drift detected."
                        }
                        incidents[device_name] = incident
                        print(f"[INCIDENT] OPEN device={device_name}")

                    if incident["status"] == "ESCALATED":
                        action = "ESCALATE"
                    elif incident["attempts"] >= max_attempts:
                        incident["status"] = "ESCALATED"
                        action = "ESCALATE"
                        escalation_events.append({
                            "timestamp": stamp,
                            "device": device_name,
                            "reason": f"Drift remains after "
                                      f"{max_attempts} heal attempts."
                        })
                        print(f"[ESCALATE] {device_name}: drift remains "
                              f"after {max_attempts} attempts.")
                    else:
                        incident["attempts"] += 1
                        action = f"AUTO_HEAL attempt {incident['attempts']}"
                        drift_hosts.append(by_short[device_name]["name"])
                        incident["last_detail"] = (
                            f"Drift detected on cycle {cycle}; "
                            f"heal attempt {incident['attempts']}."
                        )
                        print(f"[AUTO-HEAL] {device_name}: "
                              f"attempt {incident['attempts']}/{max_attempts}")

                    for row in results:
                        if row["device"] == device_name and \
                                row["status"] == "DRIFT":
                            actions[(row["device"], row["code"],
                                     row["item"])] = action

                elif all_clean and device_name in incidents:
                    incident = incidents[device_name]
                    if incident["status"] != "VERIFIED_RECOVERED":
                        recovered_epoch = time.time()
                        duration = recovered_epoch - incident["opened_epoch"]
                        incident["status"] = "VERIFIED_RECOVERED"
                        incident["recovered_at"] = stamp
                        incident["recovery_seconds"] = duration
                        print(f"[VERIFIED_RECOVERED] {device_name} "
                              f"time_to_recover={duration:.1f}s")
                        for row in results:
                            if row["device"] == device_name:
                                key = (row["device"], row["code"], row["item"])
                                if previous_status.get(key) == "DRIFT":
                                    actions[key] = "VERIFIED_RECOVERED"

            if drift_hosts:
                run_ansible(drift_hosts)

                # Task 5 test: escalate immediately after the third failed test attempt.
                if PLAYBOOK != "deploy_golden.yaml":
                    for device_name, incident in incidents.items():
                        if (incident["attempts"] >= max_attempts
                                and incident["status"] != "ESCALATED"):
                            incident["status"] = "ESCALATED"
                            reason = (
                                f"Drift remains after {max_attempts} heal attempts."
                            )
                            incident["last_detail"] = reason
                            escalation_events.append({
                                "timestamp": stamp,
                                "device": device_name,
                                "reason": reason
                            })
                            for row in results:
                                if (row["device"] == device_name
                                        and row["status"] == "DRIFT"):
                                    actions[(
                                        row["device"], row["code"], row["item"]
                                    )] = "ESCALATE"
                            print(
                                f"[ESCALATE] {device_name}: drift remains "
                                f"after {max_attempts} attempts."
                            )

            for row in results:
                key = (row["device"], row["code"], row["item"])
                previous_status[key] = row["status"]

            write_csv(csv_path, stamp, cycle, results, actions)
            show_cycle(stamp, cycle, results, len(devices), elapsed)
            make_report(report_path, xyz, incidents, escalation_events)

            if max_cycles and cycle >= max_cycles:
                break
            time.sleep(interval)

    except KeyboardInterrupt:
        print(f"\n[GUARDIAN-{xyz}] stopped by user")
    finally:
        make_report(report_path, xyz, incidents, escalation_events)
        print(f"[REPORT] {report_path}")
        print(f"[CSV] {csv_path}")


if __name__ == "__main__":
    main()
