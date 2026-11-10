# Computer-networks

## Forwarding

Run the network with:

```text
python Computer-networks\Forwarding.py
```

`Computer-networks\config.json` contains device addresses and UDP endpoints.
`Computer-networks\topology.json` defines the undirected links and their
positive costs. Change a link's `cost` to configure the routing preference.
The forwarding table is calculated at startup with the project's Dijkstra
implementation; each destination entry includes its total cost and full path.
Equal-cost routes use the lexicographically smallest full path. Unreachable
destinations remain in the table with `reachable: false` and are dropped
explicitly when addressed.

Alternate files can be provided as:

```text
python Computer-networks\Forwarding.py <config-file> <topology-file>
```