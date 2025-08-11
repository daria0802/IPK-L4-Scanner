import subprocess
import re
import socket
import threading
import time

OPEN_TCP_PORT = 9999
OPEN_UDP_PORT = 9998
CLOSED_PORT = 65534 
FILTERED_PORT = 65533  

# Function to start a simple TCP server (simulates an open TCP port)
def start_tcp_server():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", OPEN_TCP_PORT))
        server.listen(1)
        server.accept()  

# Function to start a simple UDP server (simulates an open UDP port)
def start_udp_server():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind(("127.0.0.1", OPEN_UDP_PORT))
        while True:
            server.recvfrom(1024)  

# Start servers in background threads
tcp_thread = threading.Thread(target=start_tcp_server, daemon=True)
udp_thread = threading.Thread(target=start_udp_server, daemon=True)

tcp_thread.start()
udp_thread.start()

time.sleep(1)

# Test cases
tests = [
    # Argument tests
    {
        "name": "No arguments (list interfaces)",
        "command": ["./ipk-l4-scan"],
        "expected_output": "Active network interfaces"
    },
    {
        "name": "Help message",
        "command": ["./ipk-l4-scan", "-h"],
        "expected_output": "Usage:"
    },
    {
        "name": "Invalid TCP port format",
        "command": ["./ipk-l4-scan", "-t", "abc", "localhost"],
        "expected_output": "ERROR: Invalid TCP ports"
    },
    {
        "name": "Invalid UDP port format",
        "command": ["./ipk-l4-scan", "-u", "xyz", "localhost"],
        "expected_output": "ERROR: Invalid UDP ports"
    },
    {
        "name": "Invalid target IP",
        "command": ["./ipk-l4-scan", "-t", "22", "invalid-ip"],
        "expected_output": "ERROR: Invalid target"
    },

    # TCP Scanning Tests
    {
        "name": f"TCP scan on simulated open port {OPEN_TCP_PORT}",
        "command": ["./ipk-l4-scan", "-t", str(OPEN_TCP_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_TCP_PORT} tcp open"
    },
    {
        "name": "TCP scan on closed port",
        "command": ["./ipk-l4-scan", "-t", str(CLOSED_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {CLOSED_PORT} tcp closed"
    },
    {
        "name": "TCP scan on filtered port (firewall simulation)",
        "command": ["./ipk-l4-scan", "-w", "2000", "-t", str(FILTERED_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {FILTERED_PORT} tcp filtered"
    },

    # UDP Scanning Tests
    {
        "name": f"UDP scan on simulated open port {OPEN_UDP_PORT}",
        "command": ["./ipk-l4-scan", "-u", str(OPEN_UDP_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_UDP_PORT} udp open"
    },
    {
        "name": "UDP scan on closed port",
        "command": ["./ipk-l4-scan", "-u", str(CLOSED_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {CLOSED_PORT} udp closed"
    },

    # Multiple Port Ranges & Combinations
    {
        "name": "Scan multiple TCP ports",
        "command": ["./ipk-l4-scan", "-t", f"{OPEN_TCP_PORT},{CLOSED_PORT}", "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_TCP_PORT} tcp open|127\.0\.0\.1 {CLOSED_PORT} tcp closed"
    },
    {
        "name": "Scan multiple UDP ports",
        "command": ["./ipk-l4-scan", "-u", f"{OPEN_UDP_PORT},{CLOSED_PORT}", "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_UDP_PORT} udp open|127\.0\.0\.1 {CLOSED_PORT} udp closed"
    },
    {
        "name": "Scan mixed TCP & UDP",
        "command": ["./ipk-l4-scan", "-t", str(OPEN_TCP_PORT), "-u", str(OPEN_UDP_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_TCP_PORT} tcp open|127\.0\.0\.1 {OPEN_UDP_PORT} udp open"
    },

    # Interface Selection & Timeout
    {
        "name": "Use a specific network interface",
        "command": ["./ipk-l4-scan", "-i", "lo", "-t", str(OPEN_TCP_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_TCP_PORT} tcp open"
    },
    {
        "name": "Custom timeout",
        "command": ["./ipk-l4-scan", "-w", "2000", "-t", str(OPEN_TCP_PORT), "127.0.0.1"],
        "expected_output": rf"127\.0\.0\.1 {OPEN_TCP_PORT} tcp open"
    }
]

def run_test(test):
    """Runs a test case and checks the output."""
    print(f"Running: {test['name']}")

    try:
        result = subprocess.run(test["command"], capture_output=True, text=True, timeout=10)
        output = result.stdout + result.stderr
        if re.search(test["expected_output"], output, re.MULTILINE):
            print("✅ PASSED")
        else:
            print("❌ FAILED")
            print(f"Expected: {test['expected_output']}")
            print(f"Got: {output}")
    except subprocess.TimeoutExpired:
        print("TIMEOUT: Test took too long to execute")
    except Exception as e:
        print(f"❌ ERROR: {e}")

    print("-" * 50)

for test in tests:
    run_test(test)

print("All tests completed!")
