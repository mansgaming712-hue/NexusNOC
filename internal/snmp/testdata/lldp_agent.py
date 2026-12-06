"""Controlled LLDP-MIB fixture for the Net-SNMP pass_persist protocol."""
import sys

entry = (1, 0, 8802, 1, 1, 2, 1, 4, 1, 1)
index = (100, 2, 1)
rows = {entry + (col,) + index: cell for col, cell in {
    4: ("integer", "7"), 5: ("string", "fixture-chassis"),
    6: ("integer", "5"), 7: ("string", "fixture-port"),
    9: ("string", "Fixture neighbor"),
}.items()}

if sys.argv[1:] == ["cdp"]:
    entry = (1, 3, 6, 1, 4, 1, 9, 9, 23, 1, 2, 1, 1)
    rows = {entry + (col, 1, 9): ("string", text) for col, text in {
        6: "Fixture CDP peer", 7: "Gi0/1", 8: "Controlled agent"
    }.items()}

for line in sys.stdin:
    cmd = line.strip()
    if cmd == "PING":
        print("PONG", flush=True)
    elif cmd in ("get", "getnext"):
        key = tuple(map(int, sys.stdin.readline().strip().strip(".").split(".")))
        result = key if cmd == "get" else next((k for k in sorted(rows) if k > key), None)
        if result in rows:
            print("." + ".".join(map(str, result)), *rows[result], sep="\n", flush=True)
        else:
            print("NONE", flush=True)
    else:
        break
