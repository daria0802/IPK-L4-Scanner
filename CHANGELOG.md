# CHANGELOG

### Description

The scanner supports both TCP and UDP port scanning over IPv4. It also includes basic support for scanning over IPv6. For TCP, it sends manually crafted SYN packets using raw sockets and analyzes the response (SYN-ACK, RST, or no reply) to determine if a port is open, closed, or filtered. For UDP, it sends datagrams and listens for ICMP "port unreachable" messages. The program allows users to choose the network interface, set a timeout, and scan individual ports, lists, or ranges. Scanning is done in parallel using threads.

---

### Known Limitations

- IPv6 support is incomplete and not well tested
- The short option -i does not work when used as `./ipk-l4-scan -i` .Use --i or --interface instead to print the list of active interfaces.
- No support for scanning multiple targets at once


