import os
import json
import random
import hashlib
from datetime import datetime, timedelta, timezone

# Settings
SEED = 420
OUTPUT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output")
BASE_TIME = datetime(2026, 6, 25, 9, 0, 0, tzinfo=timezone.utc)

BRUTE_FORCE_MIN_FAILS = 8
BRUTE_FORCE_WINDOW    = 60

STUFFING_MIN_USERS    = 12
STUFFING_WINDOW       = 120

SPRAY_MIN_IPS         = 8
SPRAY_WINDOW          = 600

TAKEOVER_MIN_FAILS    = 6
TAKEOVER_WINDOW       = 120

HONEYTOKENS = {"svc-backup-DONOTUSE", "[email protected]"}

USERS = ["ona", "petras", "eimante", "jonas", "kestas", "rokas", "vilte", "ieva", "nojus", "greta", "kostas", "egle"]
NORMAL_IPS = [f"10.0.{a}.{b}" for a in range(0, 3) for b in range(10, 40)]

# 1 DEMO -----------------------------------------------------------------------------

def random_user_agent():
    return random.choice([
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 13_5)",
        "Mozilla/5.0 (X11; Linux x86_64)",
    ])


def generate_auth_events():
    random.seed(SEED)
    events = []
    next_id = [0]

    def add_event(when, ip, user, result):
        next_id[0] += 1
        events.append({
            "id": next_id[0],
            "time": when,
            "ip": ip,
            "user": user,
            "result": result,
            "agent": random_user_agent(),
        })

    # Normal traffic
    for _ in range(220):
        when = BASE_TIME + timedelta(seconds=random.randint(0, 1800))
        ip = random.choice(NORMAL_IPS)
        user = random.choice(USERS)
        result = "failure" if random.random() < 0.06 else "success"
        add_event(when, ip, user, result)

    # Brute force attack
    attacker_ip = "203.0.113.66"
    start = BASE_TIME + timedelta(minutes=5)
    for i in range(15):
        add_event(start + timedelta(seconds=i * 3), attacker_ip, "ona", "failure")
    add_event(start + timedelta(seconds=15 * 3 + 2), attacker_ip, "ona", "success")

    # Credential stuffing attack
    stuffing_ip = "198.51.100.23"
    start = BASE_TIME + timedelta(minutes=12)
    victims = USERS + [f"user{n}" for n in range(20)]
    random.shuffle(victims)
    for i, user in enumerate(victims[:28]):
        result = "success" if user in ("petras", "user7") else "failure"
        add_event(start + timedelta(seconds=i * 3), stuffing_ip, user, result)

    # Password spray attack
    start = BASE_TIME + timedelta(minutes=20)
    spray_ips = [f"45.83.{a}.{b}" for a, b in
                 [(12, 9), (12, 88), (33, 4), (33, 210), (77, 5),(77, 140), (90, 17), (90, 222), (101, 8), (101, 99)]]
    for i, ip in enumerate(spray_ips):
        add_event(start + timedelta(seconds=i * 45), ip, "admin", "failure")

    # Honeytoken attack
    add_event(BASE_TIME + timedelta(minutes=24, seconds=10), "203.0.113.66", "svc-backup-DONOTUSE", "success")

    events.sort(key=lambda e: (e["time"], e["id"]))
    return events


def make_alert(rule_id, severity, title, entity, count, first_time, last_time, mitre, evidence_ids=None):
    alert = {
        "rule_id": rule_id,
        "severity": severity,
        "title": title,
        "entity": entity,
        "count": count,
        "first_seen": first_time.isoformat(),
        "last_seen": last_time.isoformat(),
        "detect_latency_s": float(round(seconds_between(first_time, last_time), 1)),
        "mitre": mitre,
    }
    if evidence_ids is not None:
        alert["evidence_ids"] = evidence_ids
    return alert


# The vulnerability
def show_vulnerable(events):
    print_step("VULNERABILITY - only successful logs, no alerts")
    logged = [e for e in events if e["result"] == "success"]
    print("   Audit log                  :", len(logged))
    print("   Alerts raised              : 0")

# Rule 1
def detect_brute_force(events):
    alerts = []
    recent = {}
    already_fired = set()
    for e in events:
        if e["result"] != "failure":
            continue
        key = (e["ip"], e["user"])
        bucket = recent.get(key, [])
        bucket.append((e["time"], e["id"]))
        bucket = [pair for pair in bucket
                  if seconds_between(pair[0], e["time"]) <= BRUTE_FORCE_WINDOW]
        recent[key] = bucket
        if len(bucket) >= BRUTE_FORCE_MIN_FAILS and key not in already_fired:
            already_fired.add(key)
            alerts.append(make_alert(
                "R1 BRUTE_FORCE", "HIGH", "Repeated failed logins",
                e["ip"] + " -> " + e["user"],
                len(bucket), bucket[0][0], e["time"],
                "T1110 Brute Force"))
    return alerts

# Rule 2
def detect_credential_stuffing(events):
    alerts = []
    recent = {}
    already_fired = set()
    for e in events:
        if e["result"] != "failure":
            continue
        bucket = recent.get(e["ip"], [])
        bucket.append((e["time"], e["user"], e["id"]))
        bucket = [r for r in bucket
                  if seconds_between(r[0], e["time"]) <= STUFFING_WINDOW]
        recent[e["ip"]] = bucket
        distinct_users = set(r[1] for r in bucket)
        if len(distinct_users) >= STUFFING_MIN_USERS and e["ip"] not in already_fired:
            already_fired.add(e["ip"])
            alerts.append(make_alert(
                "R2 CRED_STUFFING", "HIGH", "One IP tried many accounts",
                e["ip"], len(distinct_users), bucket[0][0], e["time"],
                "T1110.004 Credential Stuffing",
                [r[2] for r in bucket]))
    return alerts

# Rule 3
def detect_password_spray(events):
    alerts = []
    recent = {}
    already_fired = set()
    for e in events:
        if e["result"] != "failure":
            continue
        bucket = recent.get(e["user"], [])
        bucket.append((e["time"], e["ip"], e["id"]))
        bucket = [r for r in bucket
                  if seconds_between(r[0], e["time"]) <= SPRAY_WINDOW]
        recent[e["user"]] = bucket
        distinct_ips = set(r[1] for r in bucket)
        if len(distinct_ips) >= SPRAY_MIN_IPS and e["user"] not in already_fired:
            already_fired.add(e["user"])
            alerts.append(make_alert(
                "R3 PASSWORD_SPRAY", "MEDIUM", "Many sources, one account",
                e["user"], len(distinct_ips), bucket[0][0], e["time"],
                "T1110.003 Password Spraying",
                [r[2] for r in bucket]))
    return alerts

# Rule 4
def detect_account_takeover(events):
    alerts = []
    recent_fails = {}
    for e in events:
        key = (e["ip"], e["user"])
        fails = recent_fails.get(key, [])
        fails = [t for t in fails if seconds_between(t, e["time"]) <= TAKEOVER_WINDOW]
        if e["result"] == "failure":
            fails.append(e["time"])
            recent_fails[key] = fails
        else:
            if len(fails) >= TAKEOVER_MIN_FAILS:
                alerts.append(make_alert(
                    "R4 TAKEOVER", "CRITICAL", "Successful login after a lot of failures",
                    e["ip"] + " -> " + e["user"],
                    len(fails), fails[0], e["time"],
                    "T1078 Valid Accounts",
                    [e["id"]]))
            recent_fails[key] = []
    return alerts

# Rule 5
def detect_honeytoken(events):
    alerts = []
    for e in events:
        if e["user"] in HONEYTOKENS:
            alerts.append(make_alert(
                "R5 HONEYTOKEN", "CRITICAL", "Decoy account used",
                e["ip"] + " -> " + e["user"],
                1, e["time"], e["time"],
                "T1496 Honeytoken",
                [e["id"]]))
    return alerts


def run_detection(events):
    alerts = []
    alerts += detect_brute_force(events)
    alerts += detect_credential_stuffing(events)
    alerts += detect_password_spray(events)
    alerts += detect_account_takeover(events)
    alerts += detect_honeytoken(events)
    severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    alerts.sort(key=lambda a: (severity_order[a["severity"]], a["rule_id"], a["entity"]))
    return alerts


def print_alerts(alerts):
    print_step("IMPROVED - full logging + detection rules")
    if not alerts:
        print("No alerts")
        return
    for a in alerts:
        print("\n   [" + a["severity"] + "] " + a["title"])
        print("   rule        : " + a["rule_id"])
        print("   IP          : " + a["entity"])
        print("   evidence    : " + str(a["count"]) + " related events")
        print("   time gap    : " + a["first_seen"] + "  ->  " + a["last_seen"])
        print("   detected in : " + ("%.0f" % a["detect_latency_s"]) + "s after the begining")
        print("   technique   : " + a["mitre"])


def run_demo1():
    print_header("DEMO 1")
    events = generate_auth_events()
    failures = sum(1 for e in events if e["result"] == "failure")
    successes = sum(1 for e in events if e["result"] == "success")
    print("Collected " + str(len(events)) + " login attempts (" + str(failures) + " failures, " + str(successes) + " successes).")

    show_vulnerable(events)

    alerts = run_detection(events)
    print_alerts(alerts)

    print_step("Analysis")
    print("   Vulnerability : 0 alerts")
    print("   Improved      : " + str(len(alerts)) + " alerts")

    # saving to files    
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    with open(os.path.join(OUTPUT_DIR, "events.jsonl"), "w") as f:
        for e in events:
            row = dict(e)
            row["time"] = e["time"].isoformat()
            f.write(json.dumps(row) + "\n")
    with open(os.path.join(OUTPUT_DIR, "alerts.json"), "w") as f:
        json.dump(alerts, f, indent=2)


# 2 DEMO -----------------------------------------------------------------------------

GENESIS_HASH = "0" * 64

def sha256_hex(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()

def record_hash(seq, ts, msg, prev_hash):
    return sha256_hex(str(seq) + "|" + ts + "|" + msg + "|" + prev_hash)

def build_chain(messages):
    chain = []
    prev_hash = GENESIS_HASH
    for seq, msg in enumerate(messages):
        ts = (BASE_TIME + timedelta(seconds=seq)).isoformat()
        h = record_hash(seq, ts, msg, prev_hash)
        chain.append({"seq": seq, "ts": ts, "msg": msg, "prev": prev_hash, "hash": h})
        prev_hash = h
    return chain

def make_anchor(chain):
    head = chain[-1]["hash"] if chain else GENESIS_HASH
    return {"count": len(chain), "head": head}

def verify_chain(chain, anchor=None):
    problems = []
    expected_prev = GENESIS_HASH
    for i, r in enumerate(chain):
        if r["seq"] != i:
            problems.append("seq " + str(i) + "- sequence number is " + str(r["seq"]))
        if r["prev"] != expected_prev:
            problems.append("seq " + str(i) + "- previous hash link broken")
        if record_hash(r["seq"], r["ts"], r["msg"], r["prev"]) != r["hash"]:
            problems.append("seq " + str(i) + "- content was changed ")
        expected_prev = r["hash"]

    if anchor is not None:
        if anchor["count"] != len(chain):
            problems.append("Anchor: log length - " + str(len(chain)) + " but original size is " + str(anchor["count"]))
        else:
            head = chain[-1]["hash"] if chain else GENESIS_HASH
            if anchor["head"] != head:
                problems.append("Anchor: head hash does not match the published one")
    return (len(problems) == 0, problems)


def audit_trail():
    return [
        "auth: user ona login success from 10.0.1.20",
        "auth: user petras login success from 10.0.2.31",
        "ADMIN: role 'reader' granted to ona by system",
        "auth: user attacker login success from 203.0.113.66", 
        "DATA: export customers.csv (412,990 rows) by attacker",
        "ADMIN: api-key 'prod-billing' created by attacker",
        "auth: user ieva login success from 10.0.1.29",
        "auth: user kostas login success from 10.0.2.18",
    ]

def run_demo2():
    print_header("DEMO 2")
    trail = audit_trail()

    print_step("VULNERABILITY - plain log")
    plain_log = list(trail)
    print("   Audit trail written: " + str(len(plain_log)) + " lines.")
    before = len(plain_log)
    plain_log = [line for line in plain_log if "attacker" not in line]
    print("   Attacker deletes 3 incriminating lines ("
          + str(before) + " -> " + str(len(plain_log)) + " lines).")
    print("   Result: the export are gone, is tampering detected? no.")

    print_step("Improved - hash-chained log + external anchor")
    chain = build_chain(trail)
    anchor = make_anchor(chain)
    ok, problems = verify_chain(chain, anchor)
    print("   Chain of " + str(len(chain)) + " records. Anchor -> "
          "count=" + str(anchor["count"]) + ", head=" + anchor["head"][:10] + "..")
    print("   Integrity on clean log: " + ("good" if ok else "failed"))

    # 1 attack
    print_step("Attack 1 - modify a record")
    chain = build_chain(trail)
    chain[4]["msg"] = "DATA: backup completed"
    ok, problems = verify_chain(chain, anchor)
    print("   Attacker rewrites record to look harmless.")
    print("   Verifier: " + ("okay" if ok else "tampering detected"))
    for p in problems:
        print("      - " + p)

    # 2 attack
    print_step("Attack 2 - delete 3 records")
    chain = build_chain(trail)
    chain = [r for r in chain if "attacker" not in r["msg"]]
    ok, problems = verify_chain(chain, anchor)
    print("   Attacker removes the 3 'attacker' records (8 -> "
          + str(len(chain)) + " records).")
    print("   Verifier: " + ("okay" if ok else "tampering detected"))
    for p in problems[:4]:
        print("      - " + p)

    # 3 attack
    print_step("Attack 3 - CLEAR the entire log")
    chain = []
    ok, problems = verify_chain(chain, anchor)
    print("   Attacker wipes the log completely.")
    print("   Verifier vs. external anchor: " + ("okay" if ok else "tampering detected"))
    for p in problems:
        print("      - " + p)

    print_step("Analysis")
    print("   Plain log  : deletion of 3 lines was undetected")
    print("   Chained log: modify - caught, delete - caught, full wipe - caught")

    # saving to files
    os.makedirs(OUTPUT_DIR, exist_ok=True)
    clean_chain = build_chain(trail)
    with open(os.path.join(OUTPUT_DIR, "audit_log.jsonl"), "w") as f:
        for r in clean_chain:
            f.write(json.dumps(r) + "\n")
    with open(os.path.join(OUTPUT_DIR, "anchor.json"), "w") as f:
        json.dump(make_anchor(clean_chain), f, indent=2)

def print_header(text):
    line = "=" * 74
    print("\n" + line)
    print("  " + text)
    print(line)

def print_step(text):
    print("\n-- " + text)

def seconds_between(earlier, later):
    return (later - earlier).total_seconds()

# MAIN
def main():
    print("Seed = " + str(SEED))
    run_demo1()
    run_demo2()
    print_header("Finito")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
