# Computer-networks

## Forwarding & Routing Engine

### 1. Running a Node
Run any router or host with:
```bash
python Forwarding.py
```
Or from the project root:
```bash
python Computer-networks/Forwarding.py
```
You will be prompted for:
1. **Node name:** `H1`, `RA`, `RB`, `RC`, `RD`, or `H2`
2. **Run ID:** Any shared string identifying the experiment run (e.g. `run1`)

**Commands inside a running node:**
- `<destination IP> <message>` (e.g. `10.0.0.2 hello`) — Sends a probe/request.
- `routes` — Displays the current forwarding table, costs, and full paths.

---

### 2. Failure Controller (`links.py`)
Control virtual links dynamically in another terminal:
```bash
python links.py status         # Show status of all links
python links.py down RB RD     # Disable link between RB and RD
python links.py up RB RD       # Re-enable link between RB and RD
python links.py reset          # Re-enable all links
```

When nodes use a custom topology, pass the same file to the controller with `python links.py --topology PATH status` (or use `down` or `up` in place of `status`). Link up/down applies in both directions. Each `link_conditions` entry applies from its source to its destination. Add a reverse entry for two-way loss or delay.

---

### 3. Tracing Packet Paths
After sending probes, trace what happened across all nodes:
```bash
python Forwarding.py trace <run_id>
python Forwarding.py trace <run_id> <message_id>
```
