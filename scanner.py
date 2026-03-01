import winrm
import json
import pandas as pd
from requests.exceptions import ConnectionError, Timeout

def fetch_system_state(ip, username, password, timeout=10):
    """
    Connects to a Windows machine via WinRM from Linux and extracts system state.
    """
    print(f"[*] Attempting agent-less connection to {ip}...")
    
    # PowerShell payload: Gathers listening ports, process names, and HKLM run keys.
    ps_script = """
    $ErrorActionPreference = 'SilentlyContinue'
    
    $ports = (Get-NetTCPConnection -State Listen).LocalPort | Select-Object -Unique
    $procs = (Get-Process).Name | Select-Object -Unique
    $run_keys = (Get-ItemProperty -Path 'Registry::HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run').PSObject.Properties.Name
    
    $state = @{
        ports = if ($ports) { $ports } else { @() }
        processes = if ($procs) { $procs } else { @() }
        startup = if ($run_keys) { $run_keys } else { @() }
    }
    
    $state | ConvertTo-Json -Depth 2 -Compress
    """
    
    try:
        # Establish secure WinRM connection using NTLM (works nicely from Linux -> Windows)
        session = winrm.Session(
            f'http://{ip}:5985/wsman', 
            auth=(username, password),
            transport='ntlm', 
            operation_timeout_sec=timeout,
            read_timeout_sec=timeout + 2
        )
        
        result = session.run_ps(ps_script)
        
        if result.status_code == 0:
            data = json.loads(result.std_out.decode('utf-8'))
            data['machine_ip'] = ip
            print(f"[+] Successfully extracted telemetry from {ip}")
            return data
        else:
            print(f"[!] Target Error on {ip}: {result.std_err.decode('utf-8')}")
            return None
            
    except Exception as e:
        print(f"[!] Connection failed to {ip}: {e}")
        return None

# --- TEST EXECUTION BLOCK ---
if __name__ == "__main__":
    # TODO: Replace with your actual Windows target VM details
    TARGET_IP = "192.168.1.X" 
    TARGET_USER = "Admin"
    TARGET_PASS = "Password123"
    
    raw_data = fetch_system_state(TARGET_IP, TARGET_USER, TARGET_PASS)
    
    if raw_data:
        # Convert to Pandas DataFrame to prove the data is structured correctly
        df = pd.DataFrame([raw_data])
        print("\n--- Extracted DataFrame ---")
        print(df.to_string())