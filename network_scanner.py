import subprocess
import socket
import sys
import csv
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime

# ======= CONFIGURATION =========
NETWORK_PREFIX = "192.168.100.255"  #Change to your network
START_IP = 1
END_IP = 254                  #Scans 192.168.1.1 - 193.168.1.254
COMMON_PORTS = [21,22,23,53,80,110,135,139,143,443,445,993
                ,995,1433,3306,3389,5432, 5900,8080,8443]
PING_TIMEOUT = 1              #Second per ping 
PORT_SCAN_TIMEOUT = 0.5       #second per port
MAX_THREADS = 100             #for port scanning

def ping_host(ip):
    """return True if host responds to a single ping."""
    #windows uses '-n', Linux/Mac use '-c'
    param = '-n' if sys.platform.lower().startswith('win') else '-c'
    command = ['ping', param, '1', '-w', str(PING_TIMEOUT * 1000), ip]
    try:
        result = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except Exception:
        return False
    
def scan_port(ip, port):
    """Attempt TCP connection to a single port"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(PORT_SCAN_TIMEOUT)
            if sock.connect_ex(ip, port) == 0:
                return port
    except:
        pass
    return None

def scan_host_ports(ip, ports):
    """scan a list of ports on a single IP (multithreaded internally)"""
    open_ports = []
    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        future_to_port = {executor.submit(scan_port, ip, port): port for port in ports}
        for future in as_completed(future_to_port):
            result = future.result()
            if result:
                open_ports.append(result)
            
    return sorted(open_ports)


def save_results(results, filename_base="scan_results"):
    """save results to csv and plain text files"""
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    csv_file = f"{filename_base}_{timestamp}.csv"
    text_file = f"{filename_base}_{timestamp}.txt"
    
    #write CSV
    with open(csv_file, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["IP Address", "Open Ports"])
        for ip, ports in results.items():
            writer.writerow([ip, ", ".join(map(str,ports)) if ports else "None"])
    print(f"[+] CSV saved to {csv_file}")

    #write text report
    with open(text_file, 'w') as f:
        f.write("Network Scan Report\n")
        f.write(f"Generated: {datetime.now()}\n")
        f.write("="*50 + "\n\n")
        for ip, ports in results.items():
            f.write(f"{ip}:\n")
            if ports:
                f.write(f" Open ports: {', '.join(map(str, ports))}\n")
            else:
                f.write(" No open common ports found. \n")
    print(f"[+] Text report saved to {text_file}")

def main():
    print(f"Starting scan of {NETWORK_PREFIX}.{START_IP} - {NETWORK_PREFIX}.{END_IP}")
    print(f"Scanning {len(COMMON_PORTS)} common ports per live host.\n")

    #1. Find live hosts by ping
    live_hosts = []
    print("[*] Pinging hosts ...")
    for i in range(START_IP, END_IP + 1):
        ip = f"{NETWORK_PREFIX}.{i}"
        if ping_host(ip):
            print(f"   {ip} is up")
            live_hosts.append(ip)
    print(f"\n[*] Found {len(live_hosts)} live host(s)\n")

    if not live_hosts:
        print("No live hosts found. Exiting ...")
        return

    #2. Port scan each live host
    results = {}
    print("[*] scanning ports (this may take a while)...")
    for ip in live_hosts:
        print(f"  Scanning {ip} ...")
        open_ports = scan_host_ports(ip, COMMON_PORTS)
        results[ip] = open_ports
        if open_ports:
            print(f"       Open: {open_ports}")

    #3. Save results
    save_results(results)
    print("\n[+] Scan complete.")

if __name__ == "__main__":
    main()