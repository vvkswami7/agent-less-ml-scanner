import numpy as np
from sklearn.feature_extraction import FeatureHasher
from sklearn.ensemble import IsolationForest

class VulnerabilityScannerML:
    def __init__(self, n_features=1024, contamination=0.05):
        """
        Initializes the Feature Hasher and the Isolation Forest.
        - n_features: Size of the hashed vector. 1024 is lightweight and minimizes collisions.
        - contamination: Expected % of anomalies in training data (5% is standard).
        """
        self.n_features = n_features
        self.hasher = FeatureHasher(n_features=self.n_features, input_type='string')
        
        # n_jobs=-1 forces scikit-learn to use all available CPU cores for maximum speed
        self.model = IsolationForest(
            n_estimators=150, 
            contamination=contamination, 
            random_state=42, 
            n_jobs=-1 
        )
        self.is_trained = False

    def _vectorize(self, raw_data_list):
        """
        Phase 2: Feature Engineering.
        Converts messy lists of strings (ports, processes) into a mathematical matrix.
        """
        features = []
        for machine in raw_data_list:
            combined_features = []
            # Prefixing prevents a port "80" from colliding with a process named "80"
            combined_features.extend([f"port_{p}" for p in machine.get('ports', [])])
            combined_features.extend([f"proc_{str(p).lower()}" for p in machine.get('processes', [])])
            combined_features.extend([f"reg_{str(r).lower()}" for r in machine.get('startup', [])])
            
            features.append(combined_features)
            
        # Transform into a sparse matrix, then to a dense NumPy array
        return self.hasher.transform(features).toarray()

    def train_baseline(self, baseline_data):
        """
        Phase 3a: Training the Engine.
        Feeds known 'normal' machine configurations into the model to establish a baseline.
        """
        print("[*] Vectorizing baseline data...")
        X_train = self._vectorize(baseline_data)
        
        print("[*] Training Isolation Forest on baseline...")
        self.model.fit(X_train)
        self.is_trained = True
        print("[+] Training complete!")

    def scan_targets(self, live_data, threshold=70.0):
        """
        Phase 3b: Live Inference.
        Scores new machines. Returns a 0-100 anomaly score.
        """
        if not self.is_trained:
            raise RuntimeError("Model must be trained with baseline data before scanning!")

        print(f"[*] Scanning {len(live_data)} targets...")
        X_live = self._vectorize(live_data)
        
        # scikit-learn returns ~[-0.5 to 0.5]. Lower means more anomalous.
        raw_scores = self.model.decision_function(X_live)
        
        # Math trick: Invert and normalize to a 0-100 scale so 100 = CRITICAL, 0 = PERFECT
        normalized_scores = 100 * (0.5 - raw_scores)
        anomaly_scores = np.clip(normalized_scores, 0, 100)

        results = []
        for i, target in enumerate(live_data):
            score = anomaly_scores[i]
            is_flagged = score > threshold
            
            results.append({
                "ip": target.get("machine_ip", f"Unknown_{i}"),
                "anomaly_score": round(score, 2),
                "status": "CRITICAL - ANOMALY DETECTED" if is_flagged else "NORMAL",
                "flagged": is_flagged
            })
            
        return results
    
import json

if __name__ == "__main__":
    print("\n" + "="*50)
    print("🚀 AGENT-LESS ZERO-DAY & CONFIGURATION SCANNER 🚀")
    print("="*50)
    
    print("[*] Loading enterprise telemetry data from disk...")
    with open("telemetry_data.json", "r") as f:
        dataset = json.load(f)
        
    # Split the dataset for the demo
    # We train the baseline on the 500 normal endpoints
    baseline_data = dataset[:500]
    
    # For the live scan demo, we will scan the last 10 endpoints 
    # (8 normal machines + the 2 hidden malware machines at the very end)
    live_scan_data = dataset[-10:] 
    
    # Initialize our ML Engine (Setting contamination very low since our baseline is clean)
    scanner = VulnerabilityScannerML(n_features=1024, contamination=0.01)
    
    print("\n--- PHASE 1: BASELINE TRAINING ---")
    scanner.train_baseline(baseline_data)
    
    print("\n--- PHASE 2: LIVE NETWORK SCAN ---")
    results = scanner.scan_targets(live_scan_data, threshold=50.0) 
    
    print("\n" + "="*20 + " SCAN RESULTS " + "="*20)
    for res in results:
        if res["flagged"]:
            # \033[91m is the ANSI code for Bright Red text
            print(f"\033[91m[!] CRITICAL ALERT: IP {res['ip']:<15} | Anomaly Score: {res['anomaly_score']:>5.2f}/100 | ISOLATE IMMEDIATELY\033[0m")
        else:
            # \033[92m is the ANSI code for Bright Green text
            print(f"\033[92m[+] NORMAL:         IP {res['ip']:<15} | Anomaly Score: {res['anomaly_score']:>5.2f}/100 | State Clean\033[0m")
            
    print("="*54 + "\n")