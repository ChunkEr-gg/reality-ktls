#!/usr/bin/env python3
"""Extracts Vision TLS-record shapes from a capture and compares two servers.

Reads a classic pcap written by ``tcpdump -w``, reassembles the TCP streams of
every session that targeted the REALITY port, and reports, per scenario and per
record position:

  * the record-count distribution,
  * size min / median / max,
  * a two-sample Kolmogorov-Smirnov test of the sizes against the reference.

A session is one TCP connection from the Xray client to the server. Record
positions are counted from the first application-data (0x17) record in each
direction, which is the first Vision-framed record after the REALITY handshake.

The KS test is implemented here rather than imported so the harness has no
scientific-Python dependency.
"""

import argparse
import json
import math
import os
import struct
import sys

REALITY_PORT = 18443
POSITIONS = 10


def read_pcap(path):
    with open(path, "rb") as handle:
        data = handle.read()
    if len(data) < 24:
        raise SystemExit(f"{path}: too short for a pcap header")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit(f"{path}: unsupported pcap magic {magic!r}")
    nanoseconds = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    offset = 24
    packets = []
    while offset + 16 <= len(data):
        ts_sec, ts_frac, incl, _orig = struct.unpack(
            endian + "IIII", data[offset:offset + 16]
        )
        offset += 16
        if offset + incl > len(data):
            break
        stamp = ts_sec + ts_frac / (1e9 if nanoseconds else 1e6)
        packets.append((stamp, data[offset:offset + incl]))
        offset += incl
    return linktype, packets


def ip_payload(linktype, frame):
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        if ethertype != 0x0800:
            return None
        return frame[14:]
    if linktype == 101:  # raw IP
        return frame
    if linktype == 113:  # Linux cooked
        if len(frame) < 16:
            return None
        return frame[16:]
    return None


def tcp_segment(linktype, frame):
    ip = ip_payload(linktype, frame)
    if ip is None or len(ip) < 20:
        return None
    version_ihl = ip[0]
    if version_ihl >> 4 != 4:
        return None
    ihl = (version_ihl & 0x0F) * 4
    if len(ip) < ihl + 20 or ip[9] != 6:
        return None
    src = ".".join(str(byte) for byte in ip[12:16])
    dst = ".".join(str(byte) for byte in ip[16:20])
    tcp = ip[ihl:]
    sport, dport, seq = struct.unpack("!HHI", tcp[:8])
    data_offset = (tcp[12] >> 4) * 4
    payload = tcp[data_offset:]
    return src, sport, dst, dport, seq, payload


def reassemble(linktype, packets):
    """Returns {(src, sport, dst, dport): (bytes, [(offset, time)])}.

    ``boundaries`` maps a byte offset in the reassembled stream to the capture
    time of the segment that first carried it, which is what lets the analysis
    timestamp an individual TLS record.
    """
    streams = {}
    for stamp, frame in packets:
        segment = tcp_segment(linktype, frame)
        if segment is None:
            continue
        src, sport, dst, dport, seq, payload = segment
        if not payload:
            continue
        key = (src, sport, dst, dport)
        entry = streams.setdefault(key, {"segments": {}, "first": stamp})
        entry["segments"][seq] = (payload, stamp)
    result = {}
    for key, entry in streams.items():
        ordered = sorted(entry["segments"].items())
        data = bytearray()
        boundaries = []
        expected = None
        for seq, (payload, stamp) in ordered:
            if expected is not None and seq > expected:
                # A gap would corrupt record framing; keep what we have.
                break
            if expected is not None and seq < expected:
                payload = payload[expected - seq:]
            boundaries.append((len(data), stamp))
            data.extend(payload)
            expected = seq + len(payload)
        result[key] = (bytes(data), boundaries)
    return result


def segment_time(boundaries, offset):
    """Returns the capture time of the segment that carried ``offset``."""
    stamp = None
    for start, when in boundaries:
        if start > offset:
            break
        stamp = when
    return stamp


def tls_records(stream, boundaries=None):
    """Parses a TLS record sequence, stopping at the first malformed header."""
    records = []
    offset = 0
    while offset + 5 <= len(stream):
        content_type = stream[offset]
        length = struct.unpack("!H", stream[offset + 3:offset + 5])[0]
        if content_type not in (20, 21, 22, 23) or length > 18432:
            break
        end = offset + 5 + length
        if end > len(stream):
            break
        stamp = None if boundaries is None else segment_time(boundaries, offset)
        records.append((content_type, length, stamp))
        offset = end
    return records


def sessions(linktype, packets):
    """Groups streams into sessions keyed by the client's ephemeral port."""
    streams = reassemble(linktype, packets)
    grouped = {}
    for (_src, sport, _dst, dport), (data, boundaries) in streams.items():
        if dport == REALITY_PORT:
            key = sport
            grouped.setdefault(key, {"up": b"", "down": b"", "up_bounds": [], "down_bounds": []})
            base = len(grouped[key]["up"])
            grouped[key]["up"] += data
            grouped[key]["up_bounds"].extend(
                (base + start, when) for start, when in boundaries
            )
        elif sport == REALITY_PORT:
            key = dport
            grouped.setdefault(key, {"up": b"", "down": b"", "up_bounds": [], "down_bounds": []})
            base = len(grouped[key]["down"])
            grouped[key]["down"] += data
            grouped[key]["down_bounds"].extend(
                (base + start, when) for start, when in boundaries
            )
    return grouped


def post_handshake_records(up_parsed, down_parsed):
    """Returns (up_post, down_post) after stripping the TLS 1.3 handshake flight.

    In TLS 1.3 over REALITY:
      * C->S handshake is ClientHello (22), CCS (20, len 1), Finished (23, len 53),
        so post-handshake C->S records start at index 3.
      * S->C handshake is ServerHello (22), CCS (20, len 1), EncryptedExtensions,
        Certificate, CertificateVerify, Finished (23, len 53), which completes
        before the client sends its first post-handshake record. Post-handshake
        S->C records start immediately after the server's 53-byte Finished record
        (index 6).
    """
    up_start = 3 if len(up_parsed) >= 3 and up_parsed[0][0] == 22 and up_parsed[1][0] == 20 else 0
    down_start = len(down_parsed)
    for index, (content_type, length, _stamp) in enumerate(down_parsed):
        if index >= 2 and content_type == 23 and length == 53:
            down_start = index + 1
            break
    return up_parsed[up_start:], down_parsed[down_start:]


def summarise(values):
    if not values:
        return {"n": 0}
    ordered = sorted(values)
    count = len(ordered)
    median = (
        float(ordered[count // 2])
        if count % 2
        else (ordered[count // 2 - 1] + ordered[count // 2]) / 2.0
    )
    is_float = any(isinstance(v, float) for v in ordered)
    return {
        "n": count,
        "min": float(ordered[0]) if is_float else int(ordered[0]),
        "median": median,
        "max": float(ordered[-1]) if is_float else int(ordered[-1]),
    }


def kolmogorov_smirnov(first, second):
    """Two-sample KS statistic and asymptotic p-value."""
    if len(first) < 2 or len(second) < 2:
        return {"p": None, "note": "insufficient samples"}
    left = sorted(first)
    right = sorted(second)
    n1, n2 = len(left), len(right)
    i = j = 0
    statistic = 0.0
    while i < n1 and j < n2:
        value = min(left[i], right[j])
        while i < n1 and left[i] <= value:
            i += 1
        while j < n2 and right[j] <= value:
            j += 1
        statistic = max(statistic, abs(i / n1 - j / n2))
    while i < n1:
        i += 1
        statistic = max(statistic, abs(i / n1 - j / n2))
    while j < n2:
        j += 1
        statistic = max(statistic, abs(i / n1 - j / n2))

    effective = math.sqrt(n1 * n2 / (n1 + n2))
    lam = effective * statistic
    if lam < 0.2:
        p_value = 1.0
    else:
        total = 0.0
        for k in range(1, 101):
            term = 2.0 * ((-1) ** (k - 1)) * math.exp(-2.0 * k * k * lam * lam)
            total += term
            if abs(term) < 1e-12:
                break
        p_value = min(1.0, max(0.0, total))
    return {"p": p_value, "statistic": statistic}


def analyse(capture, label, target_log=None):
    linktype, packets = read_pcap(capture)
    grouped = sessions(linktype, packets)
    ordered_sessions = sorted(
        grouped.values(), key=lambda session: min(session["up_bounds"] or [(0, 0.0)])[1]
    )
    report = {
        "label": label,
        "sessions": len(grouped),
        "directions": {
            "up": {"counts": [], "positions": [[] for _ in range(POSITIONS)]},
            "down": {"counts": [], "positions": [[] for _ in range(POSITIONS)]},
        },
        "first_record_times": [],
    }
    for session in ordered_sessions:
        up_parsed = tls_records(session["up"], session["up_bounds"])
        down_parsed = tls_records(session["down"], session["down_bounds"])
        if not up_parsed:
            continue
        up_post, down_post = post_handshake_records(up_parsed, down_parsed)
        for direction, post in (("up", up_post), ("down", down_post)):
            lengths = [length for _type, length, _stamp in post]
            report["directions"][direction]["counts"].append(len(lengths))
            for position in range(POSITIONS):
                if len(lengths) > position:
                    report["directions"][direction]["positions"][position].append(
                        lengths[position]
                    )
        report["first_record_times"].append(down_post[0][2] if down_post else None)

    if target_log and os.path.exists(target_log):
        with open(target_log, encoding="utf-8") as handle:
            target_times = [float(line) for line in handle if line.strip()]
        delays = []
        for target_time, record_time in zip(
            target_times, report.get("first_record_times", []), strict=False
        ):
            if record_time is not None:
                delays.append((record_time - target_time) * 1000.0)
        report["target_to_first_record_ms"] = summarise(delays)
    return report


def fmt_stats(stats):
    if not stats or stats.get("n", 0) == 0:
        return "—"
    return f"{stats['min']}/{stats['median']:.1f}/{stats['max']}"


def render(reference, candidate, scenario):
    lines = [f"### {scenario}", ""]
    lines.append(
        "| direction | position | xray n | xray min/med/max | ours n | ours min/med/max | KS p |"
    )
    lines.append("|---|---|---|---|---|---|---|")
    for direction in ("up", "down"):
        ref_dir = reference["directions"][direction]
        cand_dir = candidate["directions"][direction]
        ref_counts = ref_dir["counts"]
        cand_counts = cand_dir["counts"]
        rc_stats = summarise(ref_counts)
        cc_stats = summarise(cand_counts)
        lines.append(
            f"| {direction} | records | {rc_stats.get('n', 0)} | "
            f"{fmt_stats(rc_stats)} | {cc_stats.get('n', 0)} | "
            f"{fmt_stats(cc_stats)} | — |"
        )
        for position in range(POSITIONS):
            ref_sizes = ref_dir["positions"][position]
            cand_sizes = cand_dir["positions"][position]
            if not ref_sizes and not cand_sizes:
                continue
            ref_stats = summarise(ref_sizes)
            cand_stats = summarise(cand_sizes)
            test = kolmogorov_smirnov(ref_sizes, cand_sizes)
            p_value = "n/a" if test["p"] is None else f"{test['p']:.3g}"
            lines.append(
                f"| {direction} | {position} | {ref_stats.get('n', 0)} | "
                f"{fmt_stats(ref_stats)} | {cand_stats.get('n', 0)} | "
                f"{fmt_stats(cand_stats)} | {p_value} |"
            )
    ref_delay = reference.get("target_to_first_record_ms")
    cand_delay = candidate.get("target_to_first_record_ms")
    if (ref_delay and ref_delay.get("n", 0) > 0) or (cand_delay and cand_delay.get("n", 0) > 0):
        r_str = (
            f"{ref_delay['min']:.2f}/{ref_delay['median']:.2f}/{ref_delay['max']:.2f}"
            if ref_delay and ref_delay.get("n", 0) > 0
            else "—"
        )
        c_str = (
            f"{cand_delay['min']:.2f}/{cand_delay['median']:.2f}/{cand_delay['max']:.2f}"
            if cand_delay and cand_delay.get("n", 0) > 0
            else "—"
        )
        lines.append(
            f"| down | target->1st-rec (ms) | {ref_delay.get('n', 0) if ref_delay else 0} | "
            f"{r_str} | {cand_delay.get('n', 0) if cand_delay else 0} | {c_str} | — |"
        )
    lines.append("")
    return "\n".join(lines)


def main(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--reference", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--scenario", required=True)
    parser.add_argument("--reference-target-log")
    parser.add_argument("--candidate-target-log")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv[1:])

    reference = analyse(args.reference, "xray", args.reference_target_log)
    candidate = analyse(args.candidate, "ours", args.candidate_target_log)
    if args.json:
        json.dump({"reference": reference, "candidate": candidate}, sys.stdout, indent=2)
        return 0
    print(render(reference, candidate, args.scenario))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
