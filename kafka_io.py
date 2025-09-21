# kafka_io.py
from kafka import KafkaProducer, KafkaConsumer
import json
import os
from typing import Optional, Iterable, Any
from schemas import (
    PacketEventWire, AlertEventWire,
    PacketEvent, AlertEvent,
    to_wire_packet, from_wire_packet,
    to_wire_alert
)

# --------- CONFIG ---------
BROKERS = os.getenv("KAFKA_BROKERS", "localhost:29092").split(",")
PACKET_TOPIC = os.getenv("PACKET_TOPIC", "network_packets")
ALERTS_TOPIC = os.getenv("ALERTS_TOPIC", "nids_alerts")
DLQ_TOPIC = os.getenv("DLQ_TOPIC", "nids_packets_dlq")

# --------- SERIALIZERS / DESERIALIZERS ---------

def _json_serializer(v: Any) -> bytes:
    return json.dumps(v).encode("utf-8")

def _key_serializer(k: Optional[str]) -> Optional[bytes]:
    return k.encode("utf-8") if k else None

def _safe_json_deserializer(m: Optional[bytes]):
    """
    Returns:
      - dict/list/scalar parsed from JSON, or
      - None if the payload is not valid JSON (so caller can skip / DLQ it)
    """
    if m is None:
        return None
    s = m.decode("utf-8", errors="ignore").strip()
    if not s:
        return None
    try:
        return json.loads(s)
    except Exception:
        return None

# --------- PRODUCER ---------

def make_producer() -> KafkaProducer:
    return KafkaProducer(
        bootstrap_servers=BROKERS,
        acks="1",
        linger_ms=5,
        batch_size=32768,
        retries=3,
        value_serializer=_json_serializer,
        key_serializer=_key_serializer,
    )

# --------- CONSUMER ---------

def make_consumer(
    topic: str,
    group_id: str = "ml-nids-consumer",
    auto_offset_reset: str = "earliest",
    max_poll_records: int = 200,
) -> KafkaConsumer:
    """
    auto_offset_reset='earliest' ensures a new group reads existing messages.
    """
    return KafkaConsumer(
        topic,
        bootstrap_servers=BROKERS,
        group_id=group_id,
        enable_auto_commit=True,
        auto_offset_reset=auto_offset_reset,
        max_poll_records=max_poll_records,
        value_deserializer=_safe_json_deserializer,
    )

# --------- SEND HELPERS ---------

def send_packet_event(producer: KafkaProducer, pkt: PacketEvent, key: Optional[str] = None):
    w = to_wire_packet(pkt)
    producer.send(PACKET_TOPIC, w.model_dump(), key=key)

def send_alert_event(producer: KafkaProducer, alert: AlertEvent, key: Optional[str] = None):
    w = to_wire_alert(alert)
    producer.send(ALERTS_TOPIC, w.model_dump(), key=key)

def send_dlq(producer: KafkaProducer, raw_value: Any, error: str):
    """Send malformed record to DLQ with context."""
    payload = {"error": error, "raw": raw_value}
    producer.send(DLQ_TOPIC, payload)

# --------- READ PACKETS (validated) ---------

def iter_packets(consumer: KafkaConsumer, dlq_producer: Optional[KafkaProducer] = None) -> Iterable[PacketEvent]:
    """
    Yields validated PacketEvent objects from Kafka.
    - Non-JSON records are skipped (and optionally sent to DLQ).
    - JSON records that fail schema validation go to DLQ (if provided) and are skipped.
    """
    while True:
        batches = consumer.poll(timeout_ms=500)
        for _, msgs in batches.items():
            for msg in msgs:
                # 1) Drop non-JSON / empty
                if msg.value is None:
                    if dlq_producer:
                        send_dlq(dlq_producer, None, "non_json_or_empty")
                    continue

                # 2) Schema validation
                try:
                    wire = PacketEventWire.model_validate(msg.value)
                except Exception as e:
                    if dlq_producer:
                        # include the best effort "raw" (already deserialized JSON or None)
                        send_dlq(dlq_producer, msg.value, f"schema_error: {e}")
                    continue

                # 3) Convert to domain object and yield
                try:
                    pkt: PacketEvent = from_wire_packet(wire)
                    yield pkt
                except Exception as e:
                    if dlq_producer:
                        send_dlq(dlq_producer, msg.value, f"transform_error: {e}")
                    continue
