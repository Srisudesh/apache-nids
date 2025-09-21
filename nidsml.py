#!/usr/bin/env python3


import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier, IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler, LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.neural_network import MLPClassifier
import joblib
import socket
import struct
import threading
import time
import logging
import sqlite3
from datetime import datetime
from collections import defaultdict, deque
import json
import warnings
import logging
from kafka_io import make_consumer, make_producer

warnings.filterwarnings('ignore')

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('ml_nids.log'),
        logging.StreamHandler()
    ]
)

class NetworkFeatureExtractor:
    """Extract features from network packets for ML models"""
    
    def __init__(self, window_size=100):
        self.window_size = window_size
        self.packet_history = deque(maxlen=window_size)
        self.connection_stats = defaultdict(dict)
        self.port_stats = defaultdict(int)
        self.ip_stats = defaultdict(dict)
        
    def extract_features(self, packet_info):
        """Extract comprehensive features from packet"""
        features = {}
        
        # Basic packet features
        features['packet_size'] = packet_info.get('size', 0)
        features['protocol'] = self._encode_protocol(packet_info.get('protocol', 'TCP'))
        features['src_port'] = packet_info.get('src_port', 0)
        features['dst_port'] = packet_info.get('dst_port', 0)
        
        # Payload features
        payload = packet_info.get('payload', b'')
        features['payload_length'] = len(payload)
        features['payload_entropy'] = self._calculate_entropy(payload)
        features['has_suspicious_strings'] = self._check_suspicious_patterns(payload)
        
        # Flow-based features
        connection_key = f"{packet_info.get('src_ip')}:{packet_info.get('dst_ip')}"
        features.update(self._extract_flow_features(connection_key, packet_info))
        
        # Statistical features from recent history
        features.update(self._extract_statistical_features(packet_info))
        
        # Port-based features
        features.update(self._extract_port_features(packet_info))
        
        # Time-based features
        features.update(self._extract_time_features(packet_info))
        
        return features
    
    def _encode_protocol(self, protocol):
        """Encode protocol as numeric value"""
        protocol_map = {'TCP': 1, 'UDP': 2, 'ICMP': 3, 'HTTP': 4, 'HTTPS': 5}
        return protocol_map.get(protocol, 0)
    
    def _calculate_entropy(self, data):
        """Calculate Shannon entropy of data"""
        if not data:
            return 0
        
        byte_counts = defaultdict(int)
        for byte in data:
            byte_counts[byte] += 1
        
        entropy = 0
        data_len = len(data)
        for count in byte_counts.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * np.log2(probability)
        
        return entropy
    
    def _check_suspicious_patterns(self, payload):
        """Check for suspicious patterns in payload"""
        if not payload:
            return 0
        
        suspicious_patterns = [
            b'select', b'union', b'drop', b'insert', b'delete',  # SQL injection
            b'<script>', b'javascript:', b'onerror=',            # XSS
            b'../../../../', b'..\\..\\..\\',                   # Directory traversal
            b'eval(', b'exec(', b'system(',                     # Code injection
            b'AAAA' * 10,                                       # Buffer overflow
            b'nmap', b'sqlmap', b'nikto', b'dirb'              # Security tools
        ]
        
        payload_lower = payload.lower()
        suspicious_count = sum(1 for pattern in suspicious_patterns if pattern in payload_lower)
        return min(suspicious_count, 5)  # Cap at 5
    
    def _extract_flow_features(self, connection_key, packet_info):
        """Extract flow-based features"""
        features = {}
        
        if connection_key not in self.connection_stats:
            self.connection_stats[connection_key] = {
                'packet_count': 0,
                'total_bytes': 0,
                'start_time': time.time(),
                'last_time': time.time(),
                'port_changes': 0,
                'last_port': packet_info.get('dst_port', 0)
            }
        
        stats = self.connection_stats[connection_key]
        stats['packet_count'] += 1
        stats['total_bytes'] += packet_info.get('size', 0)
        current_time = time.time()
        stats['last_time'] = current_time
        
        # Port changing behavior (potential port scanning)
        if stats['last_port'] != packet_info.get('dst_port', 0):
            stats['port_changes'] += 1
            stats['last_port'] = packet_info.get('dst_port', 0)
        
        # Flow features
        features['flow_packet_count'] = min(stats['packet_count'], 1000)  # Cap for normalization
        features['flow_total_bytes'] = min(stats['total_bytes'], 100000)
        features['flow_duration'] = min(current_time - stats['start_time'], 3600)  # Cap at 1 hour
        features['flow_packet_rate'] = stats['packet_count'] / max(features['flow_duration'], 0.1)
        features['flow_byte_rate'] = stats['total_bytes'] / max(features['flow_duration'], 0.1)
        features['flow_avg_packet_size'] = stats['total_bytes'] / max(stats['packet_count'], 1)
        features['flow_port_changes'] = min(stats['port_changes'], 100)
        
        return features
    
    def _extract_statistical_features(self, packet_info):
        """Extract statistical features from recent packet history"""
        features = {}
        
        self.packet_history.append(packet_info)
        
        if len(self.packet_history) < 10:
            # Not enough history
            features.update({
                'recent_packet_size_mean': packet_info.get('size', 0),
                'recent_packet_size_std': 0,
                'recent_unique_ports': 1,
                'recent_unique_ips': 1,
                'recent_same_dst_port_ratio': 1.0
            })
        else:
            recent_packets = list(self.packet_history)[-50:]  # Last 50 packets
            
            # Size statistics
            sizes = [p.get('size', 0) for p in recent_packets]
            features['recent_packet_size_mean'] = np.mean(sizes)
            features['recent_packet_size_std'] = np.std(sizes)
            
            # Port diversity
            unique_ports = len(set(p.get('dst_port', 0) for p in recent_packets))
            features['recent_unique_ports'] = unique_ports
            
            # IP diversity
            unique_ips = len(set(p.get('dst_ip', '') for p in recent_packets))
            features['recent_unique_ips'] = unique_ips
            
            # Same destination port ratio (scanning behavior)
            current_dst_port = packet_info.get('dst_port', 0)
            same_port_count = sum(1 for p in recent_packets if p.get('dst_port', 0) == current_dst_port)
            features['recent_same_dst_port_ratio'] = same_port_count / len(recent_packets)
        
        return features
    
    def _extract_port_features(self, packet_info):
        """Extract port-based features"""
        features = {}
        
        src_port = packet_info.get('src_port', 0)
        dst_port = packet_info.get('dst_port', 0)
        
        # Port categories
        features['src_port_is_privileged'] = 1 if src_port < 1024 else 0
        features['dst_port_is_privileged'] = 1 if dst_port < 1024 else 0
        features['src_port_is_ephemeral'] = 1 if src_port > 32768 else 0
        features['dst_port_is_ephemeral'] = 1 if dst_port > 32768 else 0
        
        # Common service ports
        common_ports = {21, 22, 23, 25, 53, 80, 110, 143, 443, 993, 995}
        features['dst_port_is_common'] = 1 if dst_port in common_ports else 0
        
        # Port statistics
        self.port_stats[dst_port] += 1
        features['dst_port_frequency'] = min(self.port_stats[dst_port], 1000)
        
        return features
    
    def _extract_time_features(self, packet_info):
        """Extract time-based features"""
        features = {}
        
        current_time = datetime.now()
        features['hour_of_day'] = current_time.hour
        features['day_of_week'] = current_time.weekday()
        features['is_weekend'] = 1 if current_time.weekday() >= 5 else 0
        features['is_night_time'] = 1 if current_time.hour < 6 or current_time.hour > 22 else 0
        
        return features

class MLModelManager:
    """Manages multiple ML models for intrusion detection"""
    
    def __init__(self):
        self.models = {}
        self.scaler = StandardScaler()
        self.feature_columns = None
        self.is_trained = False
        
    def create_models(self):
        """Create ML models"""
        self.models = {
            'random_forest': RandomForestClassifier(
                n_estimators=100,
                max_depth=10,
                random_state=42,
                n_jobs=-1
            ),
            'neural_network': MLPClassifier(
                hidden_layer_sizes=(100, 50),
                max_iter=500,
                random_state=42,
                early_stopping=True,
                validation_fraction=0.1
            ),
            'isolation_forest': IsolationForest(
                contamination=0.1,
                random_state=42,
                n_jobs=-1
            ),
            'one_class_svm': OneClassSVM(
                kernel='rbf',
                gamma='scale',
                nu=0.1
            )
        }
        logging.info("ML models created successfully")
    
    def train_models(self, X, y=None):
        """Train all models"""
        logging.info("Starting model training...")

        # Prepare data
        X_scaled = self.scaler.fit_transform(X)
        self.feature_columns = X.columns.tolist()

        if y is not None:
            # Supervised learning
            X_train, X_test, y_train, y_test = train_test_split(
                X_scaled, y, test_size=0.2, random_state=42
        )

        # ✅ Ensure labels are numeric
        if y_train.dtype == "object" or isinstance(y_train[0], str):
            le = LabelEncoder()
            y_train = le.fit_transform(y_train)
            y_test = le.transform(y_test)

        # ✅ Ensure features are float
        X_train = X_train.astype(float)
        X_test = X_test.astype(float)

        # Train supervised models
        for name in ['random_forest', 'neural_network']:
            if name in self.models:
                logging.info(f"Training {name}...")
                self.models[name].fit(X_train, y_train)

                # Evaluate
                y_pred = self.models[name].predict(X_test)
                accuracy = accuracy_score(y_test, y_pred)
                logging.info(f"{name} accuracy: {accuracy:.3f}")

    # Train unsupervised models (anomaly detection)
        for name in ['isolation_forest', 'one_class_svm']:
            if name in self.models:
                logging.info(f"Training {name}...")
                self.models[name].fit(X_scaled)

        self.is_trained = True
        logging.info("Model training completed")


    
    def predict(self, features_dict):
        """Make predictions using ensemble of models"""
        if not self.is_trained:
            return {'prediction': 'normal', 'confidence': 0.5, 'details': 'Models not trained'}
        
        # Convert features to DataFrame
        features_df = pd.DataFrame([features_dict])
        
        # Ensure all expected features are present
        for col in self.feature_columns:
            if col not in features_df.columns:
                features_df[col] = 0
        
        features_df = features_df[self.feature_columns]
        features_scaled = self.scaler.transform(features_df)
        
        predictions = {}
        anomaly_scores = []
        
        # Get predictions from each model
        for name, model in self.models.items():
            try:
                if name in ['random_forest', 'neural_network']:
                    pred = model.predict(features_scaled)[0]
                    pred_proba = model.predict_proba(features_scaled)[0]
                    predictions[name] = {
                        'prediction': pred,
                        'confidence': max(pred_proba)
                    }
                elif name in ['isolation_forest', 'one_class_svm']:
                    pred = model.predict(features_scaled)[0]
                    predictions[name] = {
                        'prediction': 'anomaly' if pred == -1 else 'normal',
                        'confidence': abs(pred)
                    }
                    if pred == -1:
                        anomaly_scores.append(1.0)
                    else:
                        anomaly_scores.append(0.0)
            except Exception as e:
                logging.error(f"Error in {name} prediction: {e}")
                predictions[name] = {'prediction': 'normal', 'confidence': 0.5}
        
        # Ensemble decision
        anomaly_count = sum(1 for p in predictions.values() if p['prediction'] in ['anomaly', '1', 1])
        total_models = len(predictions)
        
        if anomaly_count >= total_models * 0.5:  # Majority vote
            final_prediction = 'attack'
            confidence = anomaly_count / total_models
        else:
            final_prediction = 'normal'
            confidence = 1.0 - (anomaly_count / total_models)
        
        return {
            'prediction': final_prediction,
            'confidence': confidence,
            'details': predictions,
            'anomaly_score': np.mean(anomaly_scores) if anomaly_scores else 0.0
        }
    
    def save_models(self, filepath):
        """Save trained models"""
        model_data = {
            'models': self.models,
            'scaler': self.scaler,
            'feature_columns': self.feature_columns,
            'is_trained': self.is_trained
        }
        joblib.dump(model_data, filepath)
        logging.info(f"Models saved to {filepath}")
    
    def load_models(self, filepath):
        """Load trained models"""
        try:
            model_data = joblib.load(filepath)
            self.models = model_data['models']
            self.scaler = model_data['scaler']
            self.feature_columns = model_data['feature_columns']
            self.is_trained = model_data['is_trained']
            logging.info(f"Models loaded from {filepath}")
            return True
        except Exception as e:
            logging.error(f"Error loading models: {e}")
            return False

class DatasetGenerator:
    """Generate training dataset from network traffic"""
    
    def __init__(self):
        self.feature_extractor = NetworkFeatureExtractor()
        self.dataset = []
    
    def create_synthetic_dataset(self, num_normal=1000, num_attack=500):
        """Create synthetic dataset for training"""
        logging.info("Generating synthetic dataset...")
        
        dataset = []
        
        # Generate normal traffic
        for i in range(num_normal):
            packet = self._generate_normal_packet()
            features = self.feature_extractor.extract_features(packet)
            features['label'] = 'normal'
            dataset.append(features)
        
        # Generate attack traffic
        attack_types = ['port_scan', 'sql_injection', 'buffer_overflow', 'brute_force', 'dos']
        
        for i in range(num_attack):
            attack_type = attack_types[i % len(attack_types)]
            packet = self._generate_attack_packet(attack_type)
            features = self.feature_extractor.extract_features(packet)
            features['label'] = 'attack'
            dataset.append(features)
        
        # Convert to DataFrame
        df = pd.DataFrame(dataset)
        
        # Separate features and labels
        X = df.drop('label', axis=1)
        y = df['label']
        
        logging.info(f"Generated dataset: {len(X)} samples, {len(X.columns)} features")
        return X, y
    
    def _generate_normal_packet(self):
        """Generate normal network packet"""
        normal_ports = [80, 443, 22, 21, 25, 53, 993, 995]
        normal_payloads = [
            b'GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n',
            b'POST /api/data HTTP/1.1\r\nContent-Type: application/json\r\n\r\n{"status":"ok"}',
            b'SSH-2.0-OpenSSH_8.0\r\n',
            b'220 mail.example.com SMTP service ready\r\n',
            b'SELECT version()',  # Normal database query
        ]
        
        return {
            'src_ip': f"192.168.1.{np.random.randint(1, 100)}",
            'dst_ip': f"192.168.1.{np.random.randint(100, 200)}",
            'src_port': np.random.randint(1024, 65535),
            'dst_port': np.random.choice(normal_ports),
            'protocol': 'TCP',
            'size': np.random.randint(64, 1500),
            'payload': np.random.choice(normal_payloads)
        }
    
    def _generate_attack_packet(self, attack_type):
        """Generate attack packet based on type"""
        base_packet = {
            'src_ip': f"10.0.0.{np.random.randint(200, 255)}",  # Different subnet for attacks
            'dst_ip': f"192.168.1.{np.random.randint(1, 100)}",
            'src_port': np.random.randint(1024, 65535),
            'protocol': 'TCP'
        }
        
        if attack_type == 'port_scan':
            base_packet.update({
                'dst_port': np.random.randint(1, 1024),
                'size': np.random.randint(40, 100),
                'payload': b''  # Empty payload for scanning
            })
        
        elif attack_type == 'sql_injection':
            sqli_payloads = [
                b"GET /login.php?user=admin' UNION SELECT * FROM users--",
                b"POST /search.php\r\n\r\nquery='; DROP TABLE users; --",
                b"GET /admin.php?id=1' OR '1'='1",
                b"' UNION SELECT password FROM admin_users--"
            ]
            base_packet.update({
                'dst_port': 80,
                'size': np.random.randint(200, 800),
                'payload': np.random.choice(sqli_payloads)
            })
        
        elif attack_type == 'buffer_overflow':
            base_packet.update({
                'dst_port': np.random.choice([21, 23, 135]),
                'size': np.random.randint(500, 2000),
                'payload': b'USER ' + b'A' * np.random.randint(100, 500) + b'\r\n'
            })
        
        elif attack_type == 'brute_force':
            base_packet.update({
                'dst_port': 22,
                'size': np.random.randint(100, 300),
                'payload': b'SSH login attempt: admin:' + str(np.random.randint(1000, 9999)).encode()
            })
        
        elif attack_type == 'dos':
            base_packet.update({
                'dst_port': 80,
                'size': np.random.randint(1000, 5000),
                'payload': b'GET /' + b'X' * np.random.randint(1000, 3000) + b' HTTP/1.1\r\n'
            })
        
        return base_packet

class MLNIDSCore:
    """Main ML-NIDS engine"""
    
    def __init__(self):
        self.feature_extractor = NetworkFeatureExtractor()
        self.model_manager = MLModelManager()
        self.running = False
        self.packet_queue = deque(maxlen=10000)
        self.alert_callback = None
        self.stats = {
            'packets_processed': 0,
            'attacks_detected': 0,
            'normal_packets': 0,
            'start_time': time.time()
        }
        
    def initialize(self, model_path=None, retrain=False):
        """Initialize the ML-NIDS system"""
        logging.info("Initializing ML-NIDS...")
        
        # Try to load existing models
        if model_path and not retrain:
            if self.model_manager.load_models(model_path):
                logging.info("Using pre-trained models")
                return True
        
        # Train new models
        logging.info("Training new models...")
        self.model_manager.create_models()
        
        # Generate training data
        dataset_generator = DatasetGenerator()
        X, y = dataset_generator.create_synthetic_dataset(num_normal=2000, num_attack=1000)
        
        # Train models
        self.model_manager.train_models(X, y)
        
        # Save models
        if model_path:
            self.model_manager.save_models(model_path)
        
        logging.info("ML-NIDS initialization completed")
        return True
    
    def start_detection(self, alert_callback=None):
        """Start the detection engine"""
        self.alert_callback = alert_callback
        self.running = True
        
        # Start packet simulation
        simulation_thread = threading.Thread(target=self._simulate_traffic, daemon=True)
        simulation_thread.start()
        
        # Start detection loop
        detection_thread = threading.Thread(target=self._detection_loop, daemon=True)
        detection_thread.start()
        
        logging.info("ML-NIDS detection started")
    
    def _simulate_traffic(self):
        """Simulate network traffic"""
        dataset_generator = DatasetGenerator()
        
        while self.running:
            try:
                # Generate mix of normal and attack traffic
                if np.random.random() < 0.8:  # 80% normal
                    packet = dataset_generator._generate_normal_packet()
                    packet['true_label'] = 'normal'
                else:  # 20% attack
                    attack_types = ['port_scan', 'sql_injection', 'buffer_overflow', 'brute_force', 'dos']
                    attack_type = np.random.choice(attack_types)
                    packet = dataset_generator._generate_attack_packet(attack_type)
                    packet['true_label'] = 'attack'
                    packet['attack_type'] = attack_type
                
                packet['timestamp'] = time.time()
                self.packet_queue.append(packet)
                
                time.sleep(np.random.uniform(0.1, 1.0))  # Variable delay
                
            except Exception as e:
                logging.error(f"Error in traffic simulation: {e}")
                time.sleep(1)
    
    def _detection_loop(self):
        """Main detection loop"""
        while self.running:
            try:
                if self.packet_queue:
                    packet = self.packet_queue.popleft()
                    self._process_packet(packet)
                else:
                    time.sleep(0.1)
            except Exception as e:
                logging.error(f"Error in detection loop: {e}")
                time.sleep(1)
    
    def _process_packet(self, packet):
        """Process packet through ML models"""
        try:
            # Extract features
            features = self.feature_extractor.extract_features(packet)
            
            # Get ML prediction
            result = self.model_manager.predict(features)
            
            # Update statistics
            self.stats['packets_processed'] += 1
            
            if result['prediction'] == 'attack':
                self.stats['attacks_detected'] += 1
                
                # Create alert
                alert = {
                    'timestamp': packet.get('timestamp', time.time()),
                    'src_ip': packet.get('src_ip', ''),
                    'dst_ip': packet.get('dst_ip', ''),
                    'src_port': packet.get('src_port', 0),
                    'dst_port': packet.get('dst_port', 0),
                    'prediction': result['prediction'],
                    'confidence': result['confidence'],
                    'anomaly_score': result.get('anomaly_score', 0.0),
                    'true_label': packet.get('true_label', 'unknown'),
                    'attack_type': packet.get('attack_type', 'unknown'),
                    'model_details': result.get('details', {})
                }
                
                # Send alert
                if self.alert_callback:
                    self.alert_callback(alert)
                
                # Log high-confidence attacks
                if result['confidence'] > 0.7:
                    logging.warning(
                        f"ATTACK DETECTED: {packet.get('src_ip')} -> {packet.get('dst_ip')}:"
                        f"{packet.get('dst_port')} | Confidence: {result['confidence']:.2f}"
                    )
            else:
                self.stats['normal_packets'] += 1
                
        except Exception as e:
            logging.error(f"Error processing packet: {e}")
    
    def get_statistics(self):
        """Get detection statistics"""
        runtime = time.time() - self.stats['start_time']
        detection_rate = self.stats['attacks_detected'] / max(self.stats['packets_processed'], 1)
        processing_rate = self.stats['packets_processed'] / max(runtime, 1)
        
        return {
            'runtime': runtime,
            'packets_processed': self.stats['packets_processed'],
            'attacks_detected': self.stats['attacks_detected'],
            'normal_packets': self.stats['normal_packets'],
            'detection_rate': detection_rate,
            'processing_rate': processing_rate,
            'models_trained': self.model_manager.is_trained
        }
    
    def stop(self):
        """Stop the ML-NIDS"""
        self.running = False
        logging.info("ML-NIDS stopped")
# ===== Kafka runner =====

PACKET_TOPIC = "network_packets"
ALERTS_TOPIC = "nids_alerts"

class MLNIDSKafkaRunner:
    def __init__(self, model_path="ml_nids_models.pkl", retrain=False, group_id="ml-nids-consumer"):
        self.core = MLNIDSCore()
        self.model_path = model_path
        self.retrain = retrain
        self.packet_consumer = make_consumer(PACKET_TOPIC, group_id=group_id)
        self.alert_producer = make_producer()
        self.running = False

    def alert_handler(self, alert: dict):
        # mirror to Kafka alerts topic
        alert_event = dict(alert)
        alert_event["ts"] = alert_event.pop("timestamp", time.time())
        self.alert_producer.send(ALERTS_TOPIC, alert_event)

        # Also log to console (optional)
        print(f"🚨 {alert_event['src_ip']}:{alert_event['src_port']} -> "
              f"{alert_event['dst_ip']}:{alert_event['dst_port']} | "
              f"{alert_event['prediction']} | conf={alert_event['confidence']:.2f}")

    def run(self, runtime_sec=60, stats_every=10, group_id="ml-nids-consumer"):
        # Initialize & train/load models
        ok = self.core.initialize(model_path=self.model_path, retrain=self.retrain)
        if not ok:
            print("❌ Failed to initialize ML models")
            return

        print("✅ ML models initialized. Consuming from Kafka…")
        self.core.alert_callback = self.alert_handler
        self.core.running = True
        self.running = True

        start = time.time()
        last_stats = start
        try:
            while time.time() - start < runtime_sec and self.running:
                # Poll a batch for efficiency
                records = self.packet_consumer.poll(timeout_ms=500)
                if not records:
                    continue

                for tp, msgs in records.items():
                    for msg in msgs:
                        packet = msg.value
                        # Ensure payload is bytes for your feature extractor
                        payload = packet.get("payload", b"")
                        if isinstance(payload, str):
                            payload = payload.encode("utf-8", errors="ignore")
                        packet["payload"] = payload

                        # Process through your existing pipeline
                        self.core._process_packet(packet)

                # periodic stats
                if time.time() - last_stats >= stats_every:
                    s = self.core.get_statistics()
                    print(f"📈 Stats: {s['packets_processed']} pkts | {s['attacks_detected']} attacks | "
                          f"{s['processing_rate']:.1f} pkt/s | det={s['detection_rate']*100:.1f}%")
                    last_stats = time.time()
        except KeyboardInterrupt:
            pass
        finally:
            self.core.stop()
            self.running = False
            final = self.core.get_statistics()
            print("\n🏁 Final:", final)


def simulate_main():
    """Main function"""
    import argparse
    
    parser = argparse.ArgumentParser(description='ML-Based Network Intrusion Detection System')
    parser.add_argument('--model-path', default='ml_nids_models.pkl', help='Model file path')
    parser.add_argument('--retrain', action='store_true', help='Force retrain models')
    parser.add_argument('--runtime', type=int, default=60, help='Runtime in seconds')
    
    args = parser.parse_args()
    
    # Alert handler
    alerts = []
    def alert_handler(alert):
        alerts.append(alert)
        print(f"🚨 ALERT: {alert['src_ip']}:{alert['src_port']} -> "
              f"{alert['dst_ip']}:{alert['dst_port']} | "
              f"Confidence: {alert['confidence']:.2f}")
    
    # Initialize and start ML-NIDS
    ml_nids = MLNIDSCore()
    
    print("🤖 Machine Learning Network Intrusion Detection System")
    print("=" * 60)
    
    # Initialize
    if ml_nids.initialize(model_path=args.model_path, retrain=args.retrain):
        print("✅ ML models initialized successfully")
    else:
        print("❌ Failed to initialize ML models")
        return
    
    # Start detection
    ml_nids.start_detection(alert_callback=alert_handler)
    print(f"🔍 Detection started for {args.runtime} seconds...")
    print("📊 Statistics will be shown every 10 seconds")
    print("-" * 60)
    
    try:
        # Run for specified time with periodic updates
        start_time = time.time()
        last_stats_time = start_time
        
        while time.time() - start_time < args.runtime:
            time.sleep(1)
            
            # Show stats every 10 seconds
            if time.time() - last_stats_time >= 10:
                stats = ml_nids.get_statistics()
                print(f"\n📈 Stats: {stats['packets_processed']} packets | "
                      f"{stats['attacks_detected']} attacks | "
                      f"Rate: {stats['processing_rate']:.1f} pps | "
                      f"Detection: {stats['detection_rate']*100:.1f}%")
                last_stats_time = time.time()
    
    except KeyboardInterrupt:
        print("\n⏹️  Stopping ML-NIDS...")
    
    # Stop and show final results
    ml_nids.stop()
    
    final_stats = ml_nids.get_statistics()
    print(f"\n🏁 Final Results:")
    print(f"   Runtime: {final_stats['runtime']:.1f} seconds")
    print(f"   Packets processed: {final_stats['packets_processed']}")
    print(f"   Attacks detected: {final_stats['attacks_detected']}")
    print(f"   Normal packets: {final_stats['normal_packets']}")
    print(f"   Detection rate: {final_stats['detection_rate']*100:.2f}%")
    print(f"   Processing rate: {final_stats['processing_rate']:.2f} packets/second")
    
    # Show alert summary
    if alerts:
        print(f"\n🚨 Alert Summary ({len(alerts)} total alerts):")
        
        # Group by confidence levels
        high_conf = [a for a in alerts if a['confidence'] > 0.8]
        med_conf = [a for a in alerts if 0.5 < a['confidence'] <= 0.8]
        low_conf = [a for a in alerts if a['confidence'] <= 0.5]
        
        print(f"   🔴 High confidence (>0.8): {len(high_conf)}")
        print(f"   🟡 Medium confidence (0.5-0.8): {len(med_conf)}")
        print(f"   🟢 Low confidence (≤0.5): {len(low_conf)}")
        
        # Show accuracy if we have true labels
        true_positives = sum(1 for a in alerts if a['true_label'] == 'attack')
        false_positives = sum(1 for a in alerts if a['true_label'] == 'normal')
        
        if true_positives + false_positives > 0:
            precision = true_positives / (true_positives + false_positives)
            print(f"   📊 Alert Precision: {precision*100:.1f}%")
        
        # Show top attack types detected
        attack_types = {}
        for alert in alerts:
            attack_type = alert.get('attack_type', 'unknown')
            attack_types[attack_type] = attack_types.get(attack_type, 0) + 1
        
        print(f"\n🎯 Top Attack Types:")
        for attack_type, count in sorted(attack_types.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"   • {attack_type}: {count} alerts")
    else:
        print("\n✅ No attacks detected during runtime")
    
    print(f"\n💾 Models saved to: {args.model_path}")
    print("🔍 Check ml_nids.log for detailed logs")

if __name__ == "__main__":
    import argparse
    p = argparse.ArgumentParser(description='ML-Based Network Intrusion Detection System')
    p.add_argument('--mode', choices=['simulate', 'kafka'], default='simulate',
                   help='Run built-in simulator (simulate) or consume from Kafka (kafka)')
    p.add_argument('--model-path', default='ml_nids_models.pkl', help='Model file path')
    p.add_argument('--retrain', action='store_true', help='Force retrain models')
    p.add_argument('--runtime', type=int, default=60, help='Runtime in seconds')
    p.add_argument('--stats-every', type=int, default=10, help='Stats print interval (sec)')
    p.add_argument('--group-id', default='ml-nids-consumer', help='Kafka consumer group id (kafka mode)')
    args = p.parse_args()

    if args.mode == 'simulate':
        # your original flow
        simulate_main()
    else:
        # Kafka mode
        runner = MLNIDSKafkaRunner(model_path=args.model_path, retrain=args.retrain, group_id=args.group_id)
        runner.run(runtime_sec=args.runtime, stats_every=args.stats_every, group_id=args.group_id)
