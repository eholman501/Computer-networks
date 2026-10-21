import json
import random
import re
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from socket import AF_INET, SOCK_DGRAM, socket

CONFIG_FILE = sys.argv[1] if len(sys.argv) > 1 else "topology.json"
INITIAL_HOP_LIMIT = 16
REQUEST_TIMEOUT_SECONDS = 5.0
MAX_PACKET_BYTES = 1200
PACKET_FIELDS = {
    "run_id", "message_id", "correlation_id", "message_type",
    "src", "dst", "hop_limit", "payload",
}


def load_config(path):
    try:
        with open(path) as f:
            config = json.load(f)
    except FileNotFoundError:
        sys.exit(f"Config error: {path} not found")
    except json.JSONDecodeError as e:
        sys.exit(f"Config error in {path}, line {e.lineno}: {e.msg}")

    devices = config.get("devices") if isinstance(config, dict) else None
    if not isinstance(devices, dict) or not devices:
        sys.exit(f"Config error: {path} has no 'devices' section")

    errors, warnings = [], []
    address_owner, endpoint_owner = {}, {}
    for dev, d in devices.items():
        if not isinstance(d, dict):
            errors.append(f"{dev}: must be an object with role, address, udp, neighbors, routes")
            continue
        missing = [k for k in ("role", "address", "udp", "neighbors", "routes") if k not in d]
        if missing:
            errors.append(f"{dev}: missing {', '.join(missing)}")
            continue
        if d["role"] not in ("host", "router"):
            errors.append(f'{dev}: role must be "host" or "router"')
        if not isinstance(d["address"], str):
            errors.append(f'{dev}: address must be a string like "10.0.0.1"')
        elif d["address"] in address_owner:
            errors.append(f"{dev}: address {d['address']} is already used by {address_owner[d['address']]}")
        else:
            address_owner[d["address"]] = dev
        udp = d["udp"]
        if not (isinstance(udp, list) and len(udp) == 2 and isinstance(udp[0], str)
                and isinstance(udp[1], int)):
            errors.append(f'{dev}: udp must look like ["127.0.0.1", 6001]')
        elif tuple(udp) in endpoint_owner:
            errors.append(f"{dev}: UDP endpoint {udp} is already used by {endpoint_owner[tuple(udp)]}")
        else:
            endpoint_owner[tuple(udp)] = dev
        if not isinstance(d["neighbors"], list):
            errors.append(f"{dev}: neighbors must be a list of device names")
        if not isinstance(d["routes"], dict):
            errors.append(f"{dev}: routes must map destination addresses to neighbor names")
    if errors:
        sys.exit(f"Config errors in {path}:\n  " + "\n  ".join(errors))

    hosts = {dev for dev, d in devices.items() if d["role"] == "host"}
    for dev, d in devices.items():
        for nb in d["neighbors"]:
            if nb not in devices:
                errors.append(f"{dev}: neighbor {nb} is not a device")
            elif dev not in devices[nb]["neighbors"]:
                errors.append(f"{dev} lists {nb} as a neighbor, but {nb} doesn't list {dev}")
            elif dev in hosts and nb in hosts:
                errors.append(f"{dev} and {nb} are both hosts; hosts must connect through routers")
        for dst, hop in d["routes"].items():
            if dst not in address_owner:
                warnings.append(f"{dev}: route for unknown address {dst}")
            if hop not in d["neighbors"]:
                warnings.append(f"{dev}: next hop {hop} for {dst} is not a neighbor")
        for h in sorted(hosts - {dev}):
            if devices[h]["address"] not in d["routes"]:
                warnings.append(f"{dev}: no route to {h} ({devices[h]['address']})")
    if errors:
        sys.exit(f"Config errors in {path}:\n  " + "\n  ".join(errors))
    return devices, warnings, config.get("link_conditions", [])


link_settings = {}


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate_link_conditions(conditions, devices):
    if not isinstance(conditions, list):
        sys.exit("Config error: link_conditions must be a list")
    errors = []
    seen = set()
    for i, c in enumerate(conditions, start=1):
        where = f"link_conditions entry {i}"
        if not isinstance(c, dict):
            errors.append(f"{where}: must be an object")
            continue
        missing = [k for k in ("from", "to", "loss_rate", "delay_ms", "seed") if k not in c]
        if missing:
            errors.append(f"{where}: missing {', '.join(missing)}")
            continue
        src, dst = c["from"], c["to"]
        if not (isinstance(src, str) and isinstance(dst, str)) or src not in devices or dst not in devices:
            errors.append(f"{where}: {src} -> {dst} uses a device that isn't in the config")
        elif dst not in devices[src]["neighbors"]:
            errors.append(f"{where}: {src} and {dst} aren't neighbors, so there's no link between them")
        elif (src, dst) in seen:
            errors.append(f"{where}: {src} -> {dst} is listed more than once")
        else:
            seen.add((src, dst))
        if not is_number(c["loss_rate"]) or not 0 <= c["loss_rate"] <= 1:
            errors.append(f"{where}: loss_rate must be a number from 0 to 1")
        if not is_number(c["delay_ms"]) or c["delay_ms"] < 0:
            errors.append(f"{where}: delay_ms must be a number of 0 or more")
        if type(c["seed"]) is not int:
            errors.append(f"{where}: seed must be a whole number")
    if errors:
        sys.exit("Config errors in link_conditions:\n  " + "\n  ".join(errors))


def setup_links(conditions):
    mine = [c for c in conditions if c["from"] == name]
    for c in mine:
        link_settings[c["to"]] = (c["loss_rate"], c["delay_ms"], random.Random(c["seed"]))
        log_event("link_condition", next_hop=c["to"],
                  reason=f"loss_rate={c['loss_rate']} delay_ms={c['delay_ms']} seed={c['seed']}")
    return mine


def send_on_link(data, hop):
    endpoint = tuple(devices[hop]["udp"])
    if hop not in link_settings:
        serverSocket.sendto(data, endpoint)
        return "sent"
    loss_rate, delay_ms, rng = link_settings[hop]
    if rng.random() < loss_rate:
        return "lost"
    if delay_ms > 0:
        timer = threading.Timer(delay_ms / 1000, serverSocket.sendto, args=(data, endpoint))
        timer.daemon = True
        timer.start()
        return "delayed"
    serverSocket.sendto(data, endpoint)
    return "sent"


def log_time(record):
    return datetime.fromisoformat(record["timestamp"].replace("Z", "+00:00"))


def ms_between(start, end):
    return (log_time(end) - log_time(start)).total_seconds() * 1000


def run_trace(args):
    if len(args) not in (1, 2):
        sys.exit("usage: python forward.py trace <run_id> [message_id]")
    trace_run = args[0]
    safe = re.sub(r"[^A-Za-z0-9_-]", "_", trace_run)
    records = []
    for log_file in sorted(Path("logs").glob(f"{safe}_*.jsonl")):
        for line in log_file.read_text(encoding="utf-8").splitlines():
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if record.get("run_id") == trace_run:
                records.append(record)
    if not records:
        sys.exit(f"No logs found for run {trace_run} in the logs folder")
    records.sort(key=lambda r: r["timestamp"])

    if len(args) == 1:
        requests = [r for r in records if r["event"] == "send" and r["message_type"] == "request"]
        matched = timed_out = 0
        print(f"Run {trace_run}: requests sent and what happened to each")
        print(f"  {'message_id':<10} {'from':<10} {'to':<10} result")
        for request in requests:
            later = [r for r in records
                     if r["message_id"] == request["message_id"] and r["device"] == request["device"]]
            match = next((r for r in later if r["event"] == "response_matched"), None)
            if match:
                matched += 1
                result = f"matched in {ms_between(request, match):.1f} ms"
            elif any(r["event"] == "timeout" for r in later):
                timed_out += 1
                result = "timed out"
            else:
                result = "no result yet"
            print(f"  {request['message_id'][:8]:<10} {request['src']:<10} {request['dst']:<10} {result}")
        missing = 100 * timed_out / len(requests) if requests else 0
        print(f"Total: {len(requests)} requests, {matched} matched, {timed_out} timed out ({missing:.0f}% missing)")
        print(f"To trace one: python forward.py trace {trace_run} <message_id>")
        return

    wanted = args[1]
    ids = sorted({r["message_id"] for r in records if r["message_id"] and r["message_id"].startswith(wanted)})
    if not ids:
        sys.exit(f"No message starting with {wanted} in run {trace_run}")
    if len(ids) > 1:
        sys.exit(f"{wanted} matches {len(ids)} messages; type more of the message_id")
    trace = [r for r in records if r["message_id"] == ids[0]]
    start = trace[0]
    print(f"Message {ids[0]} in run {trace_run}")
    print(f"  {'time':>9}  {'device':<6} {'event':<17} {'type':<9} {'src -> dst':<22} {'next hop':<8} {'hop':>3}  reason")
    for r in trace:
        route = f"{r['src']} -> {r['dst']}"
        hop_limit = r["hop_limit"] if r["hop_limit"] is not None else ""
        print(f"  {ms_between(start, r):7.1f}ms  {r['device']:<6} {r['event']:<17} {r['message_type'] or '':<9} "
              f"{route:<22} {r['next_hop'] or '':<8} {hop_limit:>3}  {r.get('reason', '')}")
    for kind in ("request", "response"):
        hops = []
        for r in trace:
            if r["message_type"] == kind and r["event"] in ("send", "receive") and (not hops or hops[-1] != r["device"]):
                hops.append(r["device"])
        if hops:
            print(f"{kind} path: {' -> '.join(hops)}")


if len(sys.argv) > 1 and sys.argv[1] == "trace":
    run_trace(sys.argv[2:])
    sys.exit()


devices, warnings, link_conditions = load_config(CONFIG_FILE)
validate_link_conditions(link_conditions, devices)
name = input(f"Which node? ({', '.join(devices)}): ").strip().upper()
if name not in devices:
    sys.exit(f"Unknown node: {name}")
me = devices[name]

run_id = input("Run ID (enter the same value on every node): ").strip()
if not run_id:
    sys.exit("Run ID cannot be empty")

safe_run_id = re.sub(r"[^A-Za-z0-9_-]", "_", run_id)
log_path = Path("logs") / f"{safe_run_id}_{name}.jsonl"
log_path.parent.mkdir(parents=True, exist_ok=True)
if log_path.exists():
    print(f"WARNING: {log_path} already exists, so this run will be added to it. "
          "Use a new run ID to keep runs separate.")
log_lock = threading.Lock()
pending_requests = {}
pending_lock = threading.Lock()

serverSocket = socket(AF_INET, SOCK_DGRAM)
try:
    serverSocket.bind(tuple(me["udp"]))
except OSError as e:
    sys.exit(f"Startup error: {name} can't use UDP {me['udp'][0]}:{me['udp'][1]} ({e})")


def log_event(event, packet=None, next_hop=None, reason=None):
    packet = packet if isinstance(packet, dict) else {}
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z"),
        "run_id": packet.get("run_id", run_id),
        "device": name,
        "message_id": packet.get("message_id"),
        "correlation_id": packet.get("correlation_id"),
        "message_type": packet.get("message_type"),
        "event": event,
        "src": packet.get("src"),
        "dst": packet.get("dst"),
        "next_hop": next_hop,
        "hop_limit": packet.get("hop_limit"),
    }
    if reason is not None:
        record["reason"] = reason

    with log_lock:
        with log_path.open("a", encoding="utf-8") as log_file:
            log_file.write(json.dumps(record, separators=(",", ":")) + "\n")


def next_hop(dst):
    return me["routes"].get(dst)


def transmit(packet, event):
    hop = next_hop(packet["dst"])
    if hop is None:
        log_event("drop", packet, reason="unknown_destination")
        print(f"{name}: no route to {packet['dst']}, dropped")
        return False
    if hop not in me["neighbors"]:
        log_event("drop", packet, next_hop=hop, reason="invalid_next_hop")
        print(f"{name}: next hop {hop} is not a neighbor, dropped")
        return False
    data = json.dumps(packet, separators=(",", ":")).encode("utf-8")
    if len(data) > MAX_PACKET_BYTES:
        log_event("drop", packet, next_hop=hop, reason="oversized")
        print(f"{name}: packet is over {MAX_PACKET_BYTES} bytes, dropped")
        return False

    log_event(event, packet, next_hop=hop)
    result = send_on_link(data, hop)
    print(
        f"{name}: {event} {packet['message_id']} "
        f"{packet['src']} -> {packet['dst']} via {hop} "
        f"(hop limit {packet['hop_limit']})"
    )
    if result == "lost":
        log_event("drop", packet, next_hop=hop, reason="link_loss")
        print(f"{name}: {packet['message_id']} was lost on the link {name} -> {hop}")
    elif result == "delayed":
        log_event("delay", packet, next_hop=hop, reason="link_delay")
    return True


def start_request(dst, text):
    correlation_id = str(uuid.uuid4())
    packet = {
        "run_id": run_id,
        "message_id": str(uuid.uuid4()),
        "correlation_id": correlation_id,
        "message_type": "request",
        "src": me["address"],
        "dst": dst,
        "hop_limit": INITIAL_HOP_LIMIT,
        "payload": text,
    }
    with pending_lock:
        pending_requests[correlation_id] = (
            time.monotonic() + REQUEST_TIMEOUT_SECONDS,
            packet,
        )
    if not transmit(packet, "send"):
        with pending_lock:
            pending_requests.pop(correlation_id, None)


def timeout_monitor():
    while True:
        now = time.monotonic()
        with pending_lock:
            expired = [
                pending_requests.pop(correlation_id)[1]
                for correlation_id, (deadline, _) in list(pending_requests.items())
                if now >= deadline
            ]
        for packet in expired:
            log_event("timeout", packet, reason="response_timeout")
            print(f"{name}: timed out waiting for response to {packet['message_id']}")
        time.sleep(0.1)


def valid_packet(packet):
    if not isinstance(packet, dict) or not PACKET_FIELDS.issubset(packet):
        return False
    if not all(isinstance(packet[field], str) and packet[field] for field in (
        "run_id", "message_id", "correlation_id", "message_type", "src", "dst"
    )):
        return False
    if packet["message_type"] not in {"request", "response"}:
        return False
    if not isinstance(packet["hop_limit"], int) or isinstance(packet["hop_limit"], bool):
        return False
    if not isinstance(packet["payload"], str):
        return False
    return True


def receive():
    while True:
        try:
            message, _ = serverSocket.recvfrom(65535)
        except ConnectionResetError:
            continue

        if len(message) > MAX_PACKET_BYTES:
            log_event("drop", reason="oversized")
            print(f"{name}: dropped oversized packet")
            continue

        try:
            packet = json.loads(message.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
            log_event("drop", reason="malformed")
            print(f"{name}: dropped malformed packet")
            continue

        if not valid_packet(packet):
            log_event("drop", packet, reason="malformed")
            print(f"{name}: dropped malformed packet")
            continue
        if packet["run_id"] != run_id:
            log_event("drop", packet, reason="wrong_run")
            print(f"{name}: dropped packet from a different run")
            continue

        log_event("receive", packet)
        if packet["dst"] == me["address"]:
            log_event("deliver", packet)
            print(f"{name}: DELIVERED from {packet['src']}: {packet['payload']}")
            if packet["message_type"] == "request":
                response = {
                    "run_id": run_id,
                    "message_id": packet["message_id"],
                    "correlation_id": packet["correlation_id"],
                    "message_type": "response",
                    "src": packet["dst"],
                    "dst": packet["src"],
                    "hop_limit": INITIAL_HOP_LIMIT,
                    "payload": packet["payload"],
                }
                transmit(response, "send")
            elif packet["message_type"] == "response":
                with pending_lock:
                    matched = pending_requests.pop(packet["correlation_id"], None)
                if matched:
                    log_event("response_matched", packet)
                    print(f"{name}: got matching response to {packet['message_id']}")
                else:
                    log_event("response_unmatched", packet)
                    print(f"{name}: response {packet['message_id']} matches no waiting request")
        elif me["role"] == "host":
            log_event("drop", packet, reason="not_for_this_host")
            print(f"{name}: dropped {packet['message_id']} (not addressed to this host)")
        elif packet["hop_limit"] <= 1:
            log_event("drop", packet, reason="hop_limit_expired")
            print(f"{name}: dropped {packet['message_id']} (hop limit expired)")
        else:
            forwarded_packet = dict(packet)
            forwarded_packet["hop_limit"] -= 1
            transmit(forwarded_packet, "forward")


for condition in setup_links(link_conditions):
    print(f"Link condition on {name} -> {condition['to']}: loss_rate {condition['loss_rate']}, "
          f"delay {condition['delay_ms']} ms, seed {condition['seed']}")
for warning in warnings:
    print(f"WARNING: {warning}")
threading.Thread(target=receive, daemon=True).start()
threading.Thread(target=timeout_monitor, daemon=True).start()
print(f"{name} is ready to receive; writing logs to {log_path}")
print("To send, type: <destination IP> <message>   e.g.  10.0.0.2 hello")

while True:
    dst, separator, text = input().partition(" ")
    if separator and dst and text:
        start_request(dst, text)
    else:
        print("Enter a destination IP followed by a message.")