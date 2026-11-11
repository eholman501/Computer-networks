import json
import os
import random
import socket
import sys
import threading
import time
from datetime import datetime, timezone

EVENT_FILE = "link_events.json"
CONFIG_FILE = "topology.json"
POLL_SECONDS = 0.5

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
        if not is_number(c["delay_ms"]) or c["delay_ms"] < 0:
            errors.append(f"{where}: delay_ms must be a number of 0 or more")
        if type(c["seed"]) is not int:
            errors.append(f"{where}: seed must be a whole number")
    if errors:
        sys.exit("Config errors in link_conditions:\n  " + "\n  ".join(errors))


def read_events():
    try:
        with open(EVENT_FILE) as f:
            events = json.load(f)
    except FileNotFoundError:
        return []
    except (OSError, ValueError):
        return None
    return events if isinstance(events, list) else None


def down_set(events):
    state = {}
    for e in events:
        if not isinstance(e, dict) or e.get("state") not in ("up", "down"):
            continue
        link = e.get("link")
        if isinstance(link, list) and len(link) == 2 and all(isinstance(d, str) for d in link):
            state[link_key(*link)] = e["state"]
    return {link for link, s in state.items() if s == "down"}


def is_up(neighbor):
    return link_key(node["name"], neighbor) not in down_links


def setup(name, devices, sock, conditions, log_event):
    global down_links
    endpoints = {}
    for neighbor in devices[name]["neighbors"]:
        host, port = devices[neighbor]["udp"]
        endpoints[(socket.gethostbyname(host), port)] = neighbor
    node.update(name=name, devices=devices, sock=sock, log_event=log_event, endpoints=endpoints)

    for c in conditions:
        if c["from"] == name:
            conditions_to[c["to"]] = (c["loss_rate"], c["delay_ms"], random.Random(c["seed"]))
            log_event("link_condition", next_hop=c["to"],
                      reason=f"loss_rate={c['loss_rate']} delay_ms={c['delay_ms']} seed={c['seed']}")
            print(f"Link condition on {name} -> {c['to']}: loss_rate {c['loss_rate']}, "
                  f"delay {c['delay_ms']} ms, seed {c['seed']}")

    events = read_events()
    if events is None:
        print(f"WARNING: {EVENT_FILE} can't be read, so all links start up. Run: python links.py reset")
    down_links = down_set(events or [])
    for neighbor in devices[name]["neighbors"]:
        if not is_up(neighbor):
            log_event("link_down", next_hop=neighbor, reason="down_at_startup")
            print(f"{name}: link {name}-{neighbor} is DOWN")
            if recompute_trigger:
                recompute_trigger(neighbor, False)
    threading.Thread(target=watch_events, daemon=True).start()


def watch_events():
    global down_links
    while True:
        time.sleep(POLL_SECONDS)
        events = read_events()
        if events is None:
            continue
        new_down = down_set(events)
        if new_down == down_links:
            continue
        old_down, down_links = down_links, new_down
        for neighbor in node["devices"][node["name"]]["neighbors"]:
            link = link_key(node["name"], neighbor)
            if (link in old_down) == (link in new_down):
                continue
            went_up = link not in new_down
            node["log_event"]("link_up" if went_up else "link_down", next_hop=neighbor)
            print(f"{node['name']}: link {node['name']}-{neighbor} is now {'UP' if went_up else 'DOWN'}")
            if recompute_trigger:
                recompute_trigger(neighbor, went_up)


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
        node["sock"].sendto(data, endpoint)
    else:
        node["log_event"]("drop", packet, next_hop=neighbor, reason="link_down_during_delay")
        print(f"{node['name']}: dropped a delayed packet because link {node['name']}-{neighbor} went down")


def accept(endpoint):
    neighbor = node["endpoints"].get(endpoint)
    if neighbor is None:
        return None, "not_a_neighbor"
    if not is_up(neighbor):
        return neighbor, "link_down"
    return neighbor, None


def write_events(events):
    temp_file = EVENT_FILE + ".tmp"
    with open(temp_file, "w") as f:
        json.dump(events, f, indent=1)
    for _ in range(20):
        try:
            os.replace(temp_file, EVENT_FILE)
            return
        except PermissionError:
            time.sleep(0.05)
    sys.exit(f"Couldn't update {EVENT_FILE}. Try the command again.")


def controller(args):
    usage = ("usage:\n"
             "  python links.py down RB RD   disable the link between RB and RD\n"
             "  python links.py up RB RD     enable it again\n"
             "  python links.py status       show every link\n"
             "  python links.py reset        enable every link")
    if args == ["reset"]:
        write_events([])
        print("All links are up")
        return
    try:
        with open(CONFIG_FILE) as f:
            devices = json.load(f)["devices"]
    except (OSError, ValueError, KeyError, TypeError):
        sys.exit(f"Can't read the devices from {CONFIG_FILE}")
    events = read_events()
    if events is None:
        sys.exit(f"{EVENT_FILE} is damaged. Run: python links.py reset")
    down = down_set(events)
    if args == ["status"]:
        all_links = sorted({link_key(d, n) for d in devices for n in devices[d].get("neighbors", [])})
        for a, b in all_links:
            print(f"  {a}-{b}: {'DOWN' if (a, b) in down else 'up'}")
        return
    if len(args) != 3 or args[0] not in ("down", "up"):
        sys.exit(usage)
    action, a, b = args[0], args[1].upper(), args[2].upper()
    for d in (a, b):
        if d not in devices:
            sys.exit(f"Unknown device {d}. Devices are {', '.join(devices)}")
    if b not in devices[a].get("neighbors", []):
        sys.exit(f"{a} and {b} aren't neighbors, so there's no link between them")
    events.append({"time": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
                   "link": [a, b], "state": action})
    write_events(events)
    print(f"Link {a}-{b} is now {action.upper()}")


if __name__ == "__main__":
    controller(sys.argv[1:])