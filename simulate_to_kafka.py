# simulate_to_kafka.py
import time
import json
import base64
from kafka_io import make_producer
from nidsml import MLNIDSCore, DatasetGenerator


TOPIC = "network_packets"

def to_wire_packet(pkt: dict) -> dict:
    out = dict(pkt)
    # Ensure payload is JSON-serializable (utf-8). If bytes, try decode else base64
    payload = out.get("payload", b"")
    if isinstance(payload, (bytes, bytearray)):
        try:
            out["payload"] = payload.decode("utf-8", errors="ignore")
        except Exception:
            out["payload"] = base64.b64encode(payload).decode("ascii")
    return out

def main(rate_per_sec=10, runtime_sec=60):
    prod = make_producer()
    gen = DatasetGenerator()
    start = time.time()
    sent = 0
    while time.time() - start < runtime_sec:
        # 80% normal, 20% attack (reuse your simulator logic)
        if sent % 5 == 0:
            pkt = gen._generate_attack_packet("sql_injection")  # rotate types if you want
            pkt["true_label"] = "attack"
            pkt["attack_type"] = "sql_injection"
        else:
            pkt = gen._generate_normal_packet()
            pkt["true_label"] = "normal"
        pkt["timestamp"] = time.time()

        prod.send(TOPIC, to_wire_packet(pkt))
        sent += 1
        time.sleep(1.0 / rate_per_sec)
    prod.flush()

if __name__ == "__main__":
    main()
