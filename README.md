# Project 2 – OMEGA: L4 Scanner

**Author**: Daria Kinash (xkinas00)  
**Date**: 27 March 2025  

---

## Executive Summary

The OMEGA L4 Scanner is a command-line tool designed to scan TCP and UDP ports for both IPv4 and IPv6 addresses. It uses raw sockets to craft and send custom packets and interprets responses to determine whether ports are open, closed, or filtered. The scanner lets the user choose the network interface, set timeouts, and scan a range of ports. It uses threads to make scanning faster and run tasks in parallel.

---

## Technical Overview

### TCP SYN Scanning

TCP scanning is based on sending a manually crafted SYN packet to a target port and observing the response:

- **SYN+ACK received** → Port is **open**  
- **RST received** → Port is **closed**  
- **No response** → Retries once; if still silent, port is **filtered**

Custom IP and TCP headers are manually constructed using `struct iphdr` and `struct tcphdr`.  

#### IP Header (IPv4)

The IP header includes version, protocol, total length, and source/destination addresses.

![IPv4 Header](picture/IPv4.png)

#### TCP Header

The TCP header includes port numbers, flags (SYN), sequence number, and window size.

![TCP Header](picture/TCP.png)

---

#### TCP Checksum and Pseudo-header

The TCP checksum needs a pseudo-header to make sure the data is correct This includes:

- Source IP  
- Destination IP  
- Protocol type (TCP)  
- TCP segment length  

This helps make sure the data is correct, because the TCP checksum checks both the transport and network layer data.

---

### UDP Scanning

UDP is a connectionless protocol, so open ports usually don’t reply. To identify closed ports, the scanner relies on ICMP responses:

- **ICMP Type 3 Code 3** → Port is **closed**  
- **No response** → Port is **open**

The program sends a basic UDP datagram using a standard socket and listens for ICMP replies using a raw socket. Packet analysis is done using `struct iphdr` and `struct icmphdr`.

#### ICMP Header

![ICMP Header](picture/ICMP.png)

---

### IPv6 Support

For IPv6, the scanner:

- Sends TCP and UDP packets using raw sockets (TCP) or datagram sockets (UDP)  
- Uses `struct sockaddr_in6` and `in6_addr` for addressing  
- Handles checksum using an extended IPv6 pseudo-header, including:
  - Source and destination addresses
  - TCP length
  - Next Header field (TCP)

Unlike IPv4, the IPv6 header is automatically added by the kernel when using raw sockets for TCP.

---

### Multithreading

The scanner uses threads to handle sending and receiving in parallel. This design avoids blocking and improves performance:

- **Main thread**: sends packets  
- **Receiver thread**: listens for responses (TCP RST/SYN-ACK or ICMP errors)

---

### Main Structures

#### `ScanConfig` (args_parser.h)

Stores parsed command-line configuration:

- Interface  
- Target address  
- Timeout  
- Port lists  
- Protocol options (TCP/UDP)

#### `ResponseTask` and `UDPResponseTask`

Used in multithreading to pass parameters to response handlers:

- Sockets  
- Target  
- Port lists  
- Timeout  
- Address family (IPv4/IPv6)

---

## Core Components

### `main.c`
- Entry point  
- Calls argument parser and triggers the scanning logic

### `args_parser.c/h`
- Parses and validates input arguments  
- Supports custom timeout, port ranges, and interface selection

### `scanner.c/h`
- Resolves hostname (IPv4/IPv6) to IP  
- Initiates TCP and/or UDP scans based on user options

### `tcp_scan.c/h`
- Sends TCP SYN packets over raw sockets    
- Handles response detection (open/closed/filtered)

### `udp_scan.c/h`
- Sends UDP packets using standard sockets  
- Listens for ICMP replies using raw sockets  
- Determines port state based on ICMP feedback

### `network_utils.c/h`
- Gets default or specific interface IP  
- Lists active interfaces  
- Resolves hostnames

---

## Program Usage

To compile and run the scanner:

```
make
```
```
sudo ./ipk-l4-scan [-i interface | --interface interface] [--pu port-ranges | --pt port-ranges | -u port-ranges | -t port-ranges] {-w timeout} [domain-name | ip-address]
```
> This project is designed for **Linux only**.

---

## Testing and Verification

This section describes how the scanner was tested to make sure it works correctly. 

### What Was Tested

- TCP and UDP port scanning on localhost
- Detection of open, closed, and filtered ports
- The `--interface` flag to show available interfaces
- Argument combinations and invalid input handling

### Why It Was Tested

To check that the scanner:

- Can detect different port states (open, closed, filtered)
- Works with both TCP and UDP protocols
- Handles different user inputs correctly
- Lists network interfaces as expected

### How It Was Tested

- Compared the results with tools like `netstat`, `nmap`, and `tcpdump`
- Used `iptables` to block a port and simulate filtering
- Ran the scanner with different arguments and options
- Checked output manually to confirm correctness

---

### Example Test Commands and Outputs

#### Scan filtered TCP port (port 65533 blocked by iptables)
```bash
./ipk-l4-scan -t 65533 127.0.0.1
```
**Output:**
```
127.0.0.1 65533 tcp filtered
```

#### List all network interfaces
```bash
./ipk-l4-scan --interface
```
**Output:**
```
Active network interfaces:
 - lo (127.0.0.1)
 - wlp0s20f3 (100.64.193.18)
 - virbr0 (192.168.122.1)
 - ham0 (25.53.234.86)
 - lo (::1)
 - wlp0s20f3 (fe80::492c:417c:d58:5ec5)
 - ham0 (2620:9b::1935:ea56)
 - ham0 (fe80::7879:19ff:fe35:ea56)
```

#### Scan multiple TCP and UDP ports
```bash
sudo ./ipk-l4-scan -i lo --pt 22,80,443 --pu 53,67 localhost
```
**Output:**
```
127.0.0.1 22 tcp closed
127.0.0.1 80 tcp open
127.0.0.1 443 tcp closed
127.0.0.1 53 udp closed
127.0.0.1 67 udp closed
```

---

#### NOTE – Required for Filtered Port Testing

To simulate a filtered port (no response), run:
```bash
sudo iptables -A INPUT -p tcp --dport 65533 -j DROP
```

---

#### Automated Testing

Testing is automated via `test_scanner.py`, which:
- Launches mock TCP and UDP servers  
- Runs the scanner via `subprocess`  
- Verifies output using regular expressions

Simulated Scenarios:
- Open (port listener running)  
- Closed (no listener)  
- Filtered (iptables rule set)

#### To run the tests:

```
sudo python3 test_scanner.py
```

---

### Wireshark Visualization – TCP Port Closed

![Wireshark Packet Flow](picture/diagram.png)

This Wireshark diagram shows a TCP scan on a **closed port**:

1.  The scanner sends a **TCP SYN** packet from port `31910` to port `65533` on `127.0.0.1`
    
2.  The target immediately replies with a **RST + ACK** packet, rejecting the connection
    
3.  This is a clear sign that port `65533` is **closed**

---

### Testing Environment

- **OS**: Ubuntu 22.04  
- **Compiler**: GCC 11.4.0  
- **Python**: 3.11  
- **Tested Interfaces**: `lo`  

---

## Bibliography

- RFC 793: Transmission Control Protocol, 1981. Online. Request for Comments. Internet Engineering Task Force. [Accessed 17 February 2025].  
- RFC 791: Internet Protocol, 1981. Online. Request for Comments. Internet Engineering Task Force. [Accessed 17 February 2025].  
- RFC 768: User Datagram Protocol, 1980. Online. Request for Comments. Internet Engineering Task Force. [Accessed 17 February 2025].  
- RFC 8200: Internet Protocol Version 6 (IPv6), 2017. Online. Request for Comments. Internet Engineering Task Force. [Accessed 17 February 2025].  
- RFC 792: Internet Control Message Protocol, 1981. Online. Request for Comments. Internet Engineering Task Force. [Accessed 17 February 2025].  
- Nmap Documentation – SYN Scan. Online. Nmap Project. Available at: https://nmap.org/book/synscan.html [Accessed 17 February 2025].  
- Wikipedia contributors. *Port Scanner*. Wikipedia. Online Encyclopedia. Available at: https://en.wikipedia.org/wiki/Port_scanner [Accessed 17 February 2025].  
- `getifaddrs(3)` – Online. Linux Man Pages. Available at: https://man7.org/linux/man-pages/man3/getifaddrs.3.html [Accessed 17 February 2025].  
- `getaddrinfo(3)` – Online. Linux Man Pages. Available at: https://man7.org/linux/man-pages/man3/getaddrinfo.3.html [Accessed 17 February 2025].  
- `getopt_long` – GNU C Library Manual. Online. Available at: https://www.gnu.org/software/libc/manual/html_node/Getopt-Long-Option-Example.html [Accessed 17 February 2025].   
