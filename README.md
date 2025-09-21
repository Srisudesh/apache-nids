# ML-NIDS with Kafka Streaming (Mac-friendly)

This project is a Machine-Learning Network Intrusion Detection System (ML-NIDS) that can:
- Train/load models locally
- Stream **network-like events** via **Kafka**
- Consume those events and raise **alerts** to another Kafka topic

It supports **dataset replay** (e.g., UNSW-NB15) so you can see real detections without root/pcap capture.

---

## Prerequisites

- **Python 3.10+**
- **Docker Desktop** (for Kafka + Zookeeper)
- **macOS terminal** (zsh/bash is fine)

> If you don't have Docker, install from Docker Desktop for Mac.

---

## Quick Start (TL;DR)

```bash
# 0) Clone & install
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# 1) Start Kafka via Docker
docker compose up -d
docker compose ps     # should show kafka & zookeeper "Up"

# 2) Download dataset (UNSW-NB15)
# Download and unzip locally; note the training CSV path, e.g.:
#   ~/Downloads/archive/UNSW_NB15_training-set.csv

# 3) Set broker env in every new terminal you use
export KAFKA_BROKERS=127.0.0.1:29092

# 4) (Optional) Clean-create the topic
docker exec -it nidsproject-kafka-1 \
  kafka-topics --bootstrap-server localhost:9092 \
  --create --topic network_packets --partitions 1 --replication-factor 1

# 5) Replay a small burst from the dataset into Kafka
python3 -u dataset_to_kafka.py \
  --csv "$HOME/Downloads/archive/UNSW_NB15_training-set.csv" \
  --mapper unsw --rate 200 --limit 2000

# 6) Verify topic has data (inside container)
docker exec -it nidsproject-kafka-1 \
  kafka-console-consumer --bootstrap-server localhost:9092 \
  --topic network_packets --from-beginning --timeout-ms 3000 | head

# 7) Run the consumer (ML engine) with a fresh group id
python3 nidsml.py --mode kafka --runtime 60 --model-path ml_nids_models.pkl \
  --group-id nids-run-$(date +%s)
