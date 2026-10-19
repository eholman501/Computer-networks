import json
import re
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from socket import AF_INET, SOCK_DGRAM, socket

CONFIG_FILE = sys.argv[1] if len(sys.argv) > 1 else "config.json"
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
    return devices, warnings


devices, warnings = load_config(CONFIG_FILE)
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
    serverSocket.sendto(data, tuple(devices[hop]["udp"]))
    print(
        f"{name}: {event} {packet['message_id']} "
        f"{packet['src']} -> {packet['dst']} via {hop} "
        f"(hop limit {packet['hop_limit']})"
    )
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