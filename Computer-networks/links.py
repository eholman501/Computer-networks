import json
import math
import os
import random
import socket
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

SCRIPT_DIR = Path(__file__).resolve().parent
EVENT_FILE = SCRIPT_DIR / "link_events.json"
TOPOLOGY_FILE = SCRIPT_DIR / "topology.json"
POLL_SECONDS = 0.1

recompute_trigger = None
conditions_to = {}
down_links = set()
node = {}


def link_key(a, b):
    return tuple(sorted((a, b)))


def is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def validate(conditions, devices):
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
        if not is_number(c["delay_ms"]) or not 0 <= c["delay_ms"] < math.inf:
            errors.append(f"{where}: delay_ms must be a finite number of 0 or more")
        if type(c["seed"]) is not int:
            errors.append(f"{where}: seed must be a whole number")
    if errors:
        sys.exit("Config errors in link_conditions:\n  " + "\n  ".join(errors))


def read_events():
    try:
        with open(EVENT_FILE, encoding="utf-8") as f:
            events = json.load(f)
        return events if isinstance(events, list) else []
    except (FileNotFoundError, OSError, ValueError):
        return []


def down_set(events):
    state = {}
    for e in events:
        if isinstance(e, dict) and e.get("state") in ("up", "down"):
            link = e.get("link")
            if isinstance(link, list) and len(link) == 2:
                state[link_key(*link)] = e["state"]
    return {link for link, s in state.items() if s == "down"}


def is_up(neighbor):
    if "name" not in node:
        return True
    return link_key(node["name"], neighbor) not in down_links


def setup(name, devices, sock, conditions, log_event):
    global down_links
    endpoints = {}
    for neighbor in devices[name].get("neighbors", []):
        if neighbor in devices and "udp" in devices[neighbor]:
            host, port = devices[neighbor]["udp"]
            endpoints[(host, port)] = neighbor
            try:
                endpoints[(socket.gethostbyname(host), port)] = neighbor
            except OSError:
                pass
    node.update(name=name, devices=devices, sock=sock, log_event=log_event, endpoints=endpoints)

    for c in conditions:
        if c.get("from") == name:
            conditions_to[c["to"]] = (c["loss_rate"], c["delay_ms"], random.Random(c["seed"]))

    down_links = down_set(read_events())
    for neighbor in devices[name].get("neighbors", []):
        if not is_up(neighbor):
            log_event("link_down", next_hop=neighbor, reason="down_at_startup")
            print(f"{name}: link {name}-{neighbor} is DOWN")

    threading.Thread(target=watch_events, daemon=True).start()


def watch_events():
    global down_links
    while True:
        time.sleep(POLL_SECONDS)
        new_down = down_set(read_events())
        if new_down != down_links:
            old_down, down_links = down_links, new_down
            if "name" in node and "devices" in node and "log_event" in node:
                for neighbor in node["devices"].get(node["name"], {}).get("neighbors", []):
                    link = link_key(node["name"], neighbor)
                    if (link in old_down) != (link in new_down):
                        went_up = link not in new_down
                        node["log_event"]("link_up" if went_up else "link_down", next_hop=neighbor)
                        print(f"\n{node['name']}: link {node['name']}-{neighbor} is now {'UP' if went_up else 'DOWN'}")
            if recompute_trigger:
                try:
                    recompute_trigger(down_links)
                except Exception as e:
                    print(f"Recompute error: {e}")


def send(data, neighbor, packet=None):
    if not is_up(neighbor):
        return "link_down"
    endpoint = tuple(node["devices"][neighbor]["udp"])
    if neighbor not in conditions_to:
        node["sock"].sendto(data, endpoint)
        return "sent"
    loss_rate, delay_ms, rng = conditions_to[neighbor]
    if rng.random() < loss_rate:
        return "lost"
    if delay_ms > 0:
        timer = threading.Timer(delay_ms / 1000, send_after_delay, args=(data, neighbor, endpoint, packet))
        timer.daemon = True
        timer.start()
        return "delayed"
    node["sock"].sendto(data, endpoint)
    return "sent"


def send_after_delay(data, neighbor, endpoint, packet):
    if is_up(neighbor):
        try:
            node["sock"].sendto(data, endpoint)
        except OSError:
            pass
    else:
        if "log_event" in node:
            node["log_event"]("drop", packet, next_hop=neighbor, reason="link_down_during_delay")
        print(f"{node.get('name')}: dropped delayed packet because link {node.get('name')}-{neighbor} went down")


def accept(endpoint):
    neighbor = node.get("endpoints", {}).get(endpoint)
    if neighbor is None:
        return None, "not_a_neighbor"
    if not is_up(neighbor):
        return neighbor, "link_down"
    return neighbor, None


def write_events(events):
    temp = EVENT_FILE.with_suffix(".tmp")
    with open(temp, "w", encoding="utf-8") as f:
        json.dump(events, f, indent=1)
    for _ in range(20):
        try:
            os.replace(temp, EVENT_FILE)
            return
        except OSError:
            time.sleep(0.05)


def controller(args):
    usage = ("usage: python links.py [--topology PATH] <command>\n"
             "  python links.py down RB RD   disable the link between RB and RD\n"
             "  python links.py up RB RD     enable it again\n"
             "  python links.py status       show every link\n"
             "  python links.py reset        enable every link")
    topology_file = TOPOLOGY_FILE
    if args and args[0] == "--topology":
        if len(args) < 3:
            sys.exit(usage)
        topology_file = Path(args[1])
        args = args[2:]
    if not args:
        print(usage)
        return
    if args == ["reset"]:
        write_events([])
        print("All links are up")
        return

    try:
        with open(topology_file, encoding="utf-8") as f:
            topo = json.load(f)
            nodes = set(topo.get("nodes", []))
            all_links = sorted({link_key(link["from"], link["to"]) for link in topo.get("links", [])})
    except Exception as error:
        sys.exit(f"Can't read topology from {topology_file}: {error}")

    down = down_set(read_events())

    if args == ["status"]:
        print("Link status:")
        for a, b in all_links:
            print(f"  {a}-{b}: {'DOWN' if (a, b) in down else 'up'}")
        return

    if len(args) != 3 or args[0].lower() not in ("down", "up"):
        sys.exit(usage)

    action, a, b = args[0].lower(), args[1].upper(), args[2].upper()
    if a not in nodes or b not in nodes:
        sys.exit(f"Unknown device. Nodes are: {', '.join(sorted(nodes))}")
    if link_key(a, b) not in all_links:
        sys.exit(f"{a} and {b} aren't connected by a link in the topology")

    events = read_events()
    events.append({
        "time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "link": [a, b],
        "state": action,
    })
    write_events(events)
    print(f"Link {a}-{b} is now {action.upper()}")


if __name__ == "__main__":
    controller(sys.argv[1:])
