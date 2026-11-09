"""Differential helper: rebuild each TCP direction from raw payloads and list TLS records in the
order their last byte hit the wire. Usage: tls_records.py PCAP [maxrecs]
Ports: 18443 reality-ktls, 18493 Xray-core, 18444 the nginx cover."""
import subprocess, sys, collections
pcap = sys.argv[1]; maxrecs = int(sys.argv[2]) if len(sys.argv) > 2 else 12
out = subprocess.run(["tshark","-r",pcap,"-Y","tcp.len>0","-T","fields","-E","separator=|",
    "-e","frame.time_relative","-e","tcp.stream","-e","tcp.srcport","-e","tcp.dstport","-e","tcp.seq_raw","-e","tcp.payload"],
    capture_output=True, text=True).stdout
NAMES = {18443:"reality-ktls", 18493:"xray-core", 18444:"nginx"}
TYPES = {20:"CCS",21:"Alert",22:"HS",23:"App"}
segs = collections.defaultdict(list); meta = {}
for line in out.splitlines():
    t, st, sp, dp, seq, pl = line.split("|"); sp, dp = int(sp), int(dp)
    server = sp if sp in NAMES else dp
    d = "S>C" if sp == server else "C>S"
    meta.setdefault(int(st), (server, float(t)))
    segs[(int(st), d)].append((float(t), int(seq), bytes.fromhex(pl.replace(":", ""))))
events = collections.defaultdict(list); segsizes = collections.defaultdict(list)
for (st, d), lst in segs.items():
    lst.sort(key=lambda x: x[1]); base = lst[0][1]; buf = bytearray(); arrive = []
    seen = set()
    for t, seq, data in lst:
        if seq in seen: continue
        seen.add(seq); off = seq - base
        if off != len(buf): continue  # retransmission/gap; loopback has none
        buf += data; arrive.append((len(buf), t)); segsizes[(st, d)].append(len(data))
    i = 0
    while i + 5 <= len(buf) and buf[i] in TYPES and buf[i+1] == 3:
        n = int.from_bytes(buf[i+3:i+5], "big"); end = i + 5 + n
        if end > len(buf): break
        t = next(tt for ln, tt in arrive if ln >= end)
        name = TYPES[buf[i]] + (f"({buf[i+5]})" if buf[i] == 22 else "")
        events[st].append((t, d, f"{d} {name}:{n}"))
        i = end
for st in sorted(meta, key=lambda s: meta[s][1]):
    server, t0 = meta[st]
    ev = sorted(events[st], key=lambda e: e[0])[:maxrecs]
    print(f"stream {st:>3} t={t0:5.2f} {NAMES[server]:<12} " + "  ".join(e[2] for e in ev))
    print(f"{'':>30}first S>C segments: {segsizes[(st,'S>C')][:4]}")
