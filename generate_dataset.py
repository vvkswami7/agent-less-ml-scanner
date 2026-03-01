import json
import random

def generate_telemetry(num_normal=500):
    """Generates synthetic endpoint telemetry for a hackathon demo."""
    
    # Common Windows baselines
    standard_ports = [80, 443, 135, 139, 445, 3389]
    standard_procs = ["svchost.exe", "explorer.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "smss.exe", "taskhostw.exe"]
    standard_startup = ["OneDrive", "WindowsDefender", "Teams", "Spotify", "Discord"]

    dataset = []

    print(f"[*] Generating {num_normal} normal endpoint baselines...")
    for i in range(1, num_normal + 1):
        # Add slight random variations to make the baseline look realistic, not perfectly uniform
        machine_ports = random.sample(standard_ports, k=random.randint(2, len(standard_ports)))
        machine_procs = random.sample(standard_procs, k=random.randint(4, len(standard_procs)))
        machine_startup = random.sample(standard_startup, k=random.randint(1, 3))
        
        dataset.append({
            "machine_ip": f"10.100.{i // 254}.{i % 254 + 1}",
            "ports": machine_ports,
            "processes": machine_procs,
            "startup": machine_startup,
            "label": "normal" # For our reference, the unsupervised ML won't see this
        })

    print("[*] Injecting Zero-Day & Malware Anomalies...")
    
    # Anomaly 1: Cryptocurrency Miner (Weird port, weird process)
    dataset.append({
        "machine_ip": "10.100.5.50",
        "ports": [80, 443, 3333], # 3333 is common for mining pools
        "processes": ["svchost.exe", "explorer.exe", "xmrig.exe"], 
        "startup": ["OneDrive", "Windows Update Core"], # Sneaky persistence name
        "label": "anomaly_miner"
    })

    # Anomaly 2: Reverse Shell Backdoor (Netcat listening on 4444)
    dataset.append({
        "machine_ip": "10.100.5.51",
        "ports": [135, 445, 4444], 
        "processes": ["svchost.exe", "lsass.exe", "nc.exe", "cmd.exe"],
        "startup": ["WindowsDefender", "SysTray_Persist"],
        "label": "anomaly_backdoor"
    })

    # Save to disk
    with open("telemetry_data.json", "w") as f:
        json.dump(dataset, f, indent=4)
        
    print("[+] Dataset saved to 'telemetry_data.json'!")

if __name__ == "__main__":
    generate_telemetry()