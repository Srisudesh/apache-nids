import pandas as pd, time, math
from kafka_io import make_producer
from typing import Dict, Any

TOPIC = "network_packets"

# ---- MAPPERS (edit to match your CSV headers) ----

def map_cic_ids2017(row: pd.Series) -> Dict[str, Any]:
    # Common CIC-IDS columns (adjust names if your file differs)
    # e.g., 'Source Port','Destination Port','Protocol','Flow Bytes/s','Label'
    proto_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
    proto = proto_map.get(int(row.get("Protocol", 6)), "TCP")
    size = row.get("Flow Bytes/s", 0)
    try:
        size = int(size) if not math.isnan(float(size)) else 0
    except Exception:
        size = 0

    return {
        "src_ip": str(row.get(" Source IP", row.get("Src IP", "10.0.0.1"))).strip(),
        "dst_ip": str(row.get(" Destination IP", row.get("Dst IP", "10.0.0.2"))).strip(),
        "src_port": int(row.get(" Source Port", row.get("Src Port", 49152))),
        "dst_port": int(row.get(" Destination Port", row.get("Dst Port", 80))),
        "protocol": proto,
        "size": max(size, 0),
        "payload": " ",                 # no payload available; keep it simple
        "timestamp": time.time(),
        "true_label": "attack" if "Benign" not in str(row.get(" Label", "Benign")) else "normal",
        "attack_type": str(row.get(" Label", "Benign")).strip()
    }

def map_unsw_nb15(row: pd.Series) -> Dict[str, Any]:
    """
    Robust mapper for UNSW-NB15 CSVs.

    Supports two layouts:
    1) FULL variant with IP/port columns: srcip, sport, dstip, dsport, proto, label, attack_cat, sbytes
    2) Training/testing variant (like your file) without IP/ports. We synthesize them from 'id'
       and take the string label from the second-last column, with the final column as 0/1.
    """

    # --- if FULL columns exist, use them directly ---
    if "srcip" in row and "dstip" in row and "sport" in row and "dsport" in row:
        protocol = str(row.get("proto", "tcp")).upper()
        try:
            size = int(row.get("sbytes", 0)) if pd.notna(row.get("sbytes", 0)) else 0
        except Exception:
            size = 0

        # Prefer explicit label/attack_cat if present; fallback to numeric label
        attack_cat = str(row.get("attack_cat", "")).strip() if "attack_cat" in row else ""
        if attack_cat == "" or attack_cat.lower() == "nan":
            # fall back to numeric label
            is_attack = int(row.get("label", 0)) == 1 if "label" in row and pd.notna(row.get("label")) else False
            attack_cat = "Attack" if is_attack else "Normal"

        true_label = "attack" if attack_cat.lower() != "normal" else "normal"

        return {
            "src_ip": str(row.get("srcip", "10.0.0.1")),
            "dst_ip": str(row.get("dstip", "10.0.0.2")),
            "src_port": int(row.get("sport", 49152)),
            "dst_port": int(row.get("dsport", 80)),
            "protocol": protocol,
            "size": size,
            "payload": " ",
            "timestamp": time.time(),
            "true_label": true_label,
            "attack_type": attack_cat
        }

    # --- else: training/testing CSV (no IP/ports) ---
    rid = int(row.get("id", 0)) if pd.notna(row.get("id", 0)) else 0
    src_ip = f"10.0.0.{rid % 255}"
    dst_ip = f"192.168.0.{(rid // 255) % 255}"
    src_port = 10000 + (rid % 50000)
    proto_str = str(row.get("proto", "tcp")).lower()
    dst_port = 80 if proto_str == "tcp" else (53 if proto_str == "udp" else 0)

    protocol = proto_str.upper()

    try:
        size = int(row.get("sbytes", 0)) if pd.notna(row.get("sbytes", 0)) else 0
    except Exception:
        size = 0

    # Second-last column is the text label ("Normal" or attack name)
    # Last column is often 0/1. We'll prefer the string label for attack_type.
    attack_type = str(row.iloc[-2]).strip() if len(row) >= 2 else "Normal"
    true_label = "normal" if attack_type.lower() == "normal" else "attack"

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "size": size,
        "payload": " ",
        "timestamp": time.time(),
        "true_label": true_label,
        "attack_type": attack_type
    }

# ---- PRODUCER ----

def replay_csv(csv_path: str, mapper="cic", rate=500, limit=None, chunksize=1000):
    prod = make_producer()
    map_fn = map_cic_ids2017 if mapper == "cic" else map_unsw_nb15

    sent = 0
    for chunk in pd.read_csv(csv_path, chunksize=chunksize):
        for _, row in chunk.iterrows():
            try:
                packet = map_fn(row)
            except Exception as e:
                # skip bad row but keep sending others
                # (optional) print(f"skip row due to mapping error: {e}")
                continue
            prod.send(TOPIC, packet, key=packet["src_ip"])
            sent += 1
            if sent % 1000 == 0:
                print(f"sent {sent} rows…", flush=True)

            if rate > 0:
                time.sleep(1.0 / rate)
            if limit and sent >= limit:
                prod.flush(); print(f"sent {sent} rows"); return
    prod.flush()
    print(f"sent {sent} rows")

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--csv", required=True, help="Path to dataset CSV")
    ap.add_argument("--mapper", choices=["cic","unsw"], default="cic")
    ap.add_argument("--rate", type=int, default=500, help="rows/sec (approx)")
    ap.add_argument("--limit", type=int, default=None, help="max rows to send")
    args = ap.parse_args()
    replay_csv(args.csv, mapper=args.mapper, rate=args.rate, limit=args.limit)
