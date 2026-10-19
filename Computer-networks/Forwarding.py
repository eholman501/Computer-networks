import json
import re
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from socket import AF_INET, SOCK_DGRAM, socket

NODES = {
    "H1": {"port": 5001, "ips": ["10.0.1.2"], "neighbors": {"10.0.1.1": 5002},
           "routes": {"default": "10.0.1.1"}},
    "R1": {"port": 5002, "ips": ["10.0.1.1", "10.1.0.1"],
           "neighbors": {"10.0.1.2": 5001, "10.1.0.2": 5003},
           "routes": {"10.0.2": "10.1.0.2"}},
    "R2": {"port": 5003, "ips": ["10.1.0.2", "10.0.2.1"],
           "neighbors": {"10.1.0.1": 5002, "10.0.2.2": 5004},
           "routes": {"10.0.1": "10.1.0.1"}},
    "H2": {"port": 5004, "ips": ["10.0.2.2"], "neighbors": {"10.0.2.1": 5003},
           "routes": {"default": "10.0.2.1"}},
}
INITIAL_HOP_LIMIT = 16
REQUEST_TIMEOUT_SECONDS = 5.0
PACKET_FIELDS = {
    "run_id", "message_id", "correlation_id", "message_type",
    "src", "dst", "hop_limit", "payload",
}

name = input("Which node? (H1, R1, R2, H2): ").strip().upper()
if name not in NODES:
    raise ValueError(f"Unknown node: {name}")
me = NODES[name]

run_id = input("Run ID (enter the same value on every node): ").strip()
if not run_id:
    raise ValueError("Run ID cannot be empty")

safe_run_id = re.sub(r"[^A-Za-z0-9_-]", "_", run_id)
log_path = Path("logs") / f"{safe_run_id}_{name}.jsonl"
log_path.parent.mkdir(parents=True, exist_ok=True)
log_lock = threading.Lock()
pending_requests = {}
pending_lock = threading.Lock()

serverSocket = socket(AF_INET, SOCK_DGRAM)
serverSocket.bind(("", me["port"]))


def log_event(event, packet=None, next_hop=None, reason=None):
    packet = packet if isinstance(packet, dict) else {}
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "run_id": packet.get("run_id", run_id),
        "device": name,
        "message_id": packet.get("message_id"),
        "correlation_id": packet.get("correlation_id"),
        "reply_to": packet.get("reply_to"),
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
    if dst in me["neighbors"]:
        return dst
    network = dst.rsplit(".", 1)[0]
    return me["routes"].get(network, me["routes"].get("default"))


def transmit(packet, event):
    hop = next_hop(packet["dst"])
    if hop not in me["neighbors"]:
        log_event("drop", packet, next_hop=hop, reason="no_route")
        print(f"{name}: no route to {packet['dst']}, dropped")
        return False

    serverSocket.sendto(
        json.dumps(packet, separators=(",", ":")).encode("utf-8"),
        ("127.0.0.1", me["neighbors"][hop]),
    )
    log_event(event, packet, next_hop=hop)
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
        "src": me["ips"][0],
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
            message, _ = serverSocket.recvfrom(2048)
        except ConnectionResetError:
            continue

        try:
            packet = json.loads(message.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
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
        if packet["dst"] in me["ips"]:
            log_event("deliver", packet)
            print(f"{name}: DELIVERED from {packet['src']}: {packet['payload']}")
            if packet["message_type"] == "request":
                response = {
                    "run_id": run_id,
                    "message_id": str(uuid.uuid4()),
                    "correlation_id": packet["correlation_id"],
                    "reply_to": packet["message_id"],
                    "message_type": "response",
                    "src": packet["dst"],
                    "dst": packet["src"],
                    "hop_limit": INITIAL_HOP_LIMIT,
                    "payload": f"ACK: {packet['payload']}",
                }
                transmit(response, "send")
            elif packet["message_type"] == "response":
                with pending_lock:
                    pending_requests.pop(packet["correlation_id"], None)
        elif packet["hop_limit"] <= 1:
            log_event("drop", packet, reason="hop_limit_expired")
            print(f"{name}: dropped {packet['message_id']} (hop limit expired)")
        else:
            forwarded_packet = dict(packet)
            forwarded_packet["hop_limit"] -= 1
            transmit(forwarded_packet, "forward")


threading.Thread(target=receive, daemon=True).start()
threading.Thread(target=timeout_monitor, daemon=True).start()
print(f"{name} is ready to receive; writing logs to {log_path}")
print("To send, type: <destination IP> <message>   e.g.  10.0.2.2 hello")

while True:
    dst, separator, text = input().partition(" ")
    if separator and dst and text:
        start_request(dst, text)
    else:
        print("Enter a destination IP followed by a message.")
