/**
 * Author: Daria Kinash (xkinas00)
 * Description: Implements TCP port scanning using raw sockets. 
 */
#include "tcp_scan.h"

// Pseudo header used for checksum calculation (IPv4)
struct pseudo_header {
    uint32_t source_address;
    uint32_t dest_address;
    uint8_t placeholder;
    uint8_t protocol;
    uint16_t tcp_length;
};

// Structure used for passing parameters to the response thread
typedef struct {
    char *target;
    union {
        struct sockaddr_in dest4;
        struct sockaddr_in6 dest6;
    } dest;
    int *ports;
    const char *interface;
    int port_count;
    int timeout;
    sa_family_t family;
} ResponseTask;

// Global sockets for sending and receiving
int send_sock;
int recv_sock;

/**
 * Creates a raw socket for the given address family.
 *
 * @param family AF_INET or AF_INET6.
 * @return socket descriptor or -1 on error.
 */
int create_raw_socket(sa_family_t family) {
    int sock = socket(family, SOCK_RAW, IPPROTO_TCP);
    if (sock < 0) {
        perror("ERROR: Error creating socket");
        return -1;
    }
    if (family == AF_INET) {
        int optval = 1;
        if (setsockopt(sock, IPPROTO_IP, IP_HDRINCL, &optval, sizeof(optval)) < 0) {
            perror("ERROR: Error setting IP_HDRINCL");
            close(sock);
            return -1;
        }
    } 
    return sock;
}

/**
 * Calculates a checksum for a given buffer (used in TCP header).
 *
 * @param b Pointer to the buffer
 * @param len Length of the buffer
 * @return 16-bit checksum value
 */
uint16_t checksum(void *b, int len) {
    uint16_t *buf = b;
    uint32_t sum = 0;
    for (sum = 0; len > 1; len -= 2)
        sum += *buf++;
    if (len == 1)
        sum += *(uint8_t *)buf;
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (uint16_t)(~sum);
}

/**
 * Sends a TCP SYN packet to an IPv4 destination.
 *
 * @param dest Destination IPv4 socket address
 * @param port Destination port
 * @param interface Name of the network interface to use
 * @return 0 on success, -1 on failure
 */
int send_syn_packet_ipv4(struct sockaddr_in dest, int port, const char *interface) {
    char packet[sizeof(struct iphdr) + sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct iphdr *ip_header = (struct iphdr *)packet;
    struct tcphdr *tcp_header = (struct tcphdr *)(packet + sizeof(struct iphdr));

    char *source_ip = get_interface_ip(interface, AF_INET);
    if (!source_ip) {
        fprintf(stderr, "ERROR: Failed to get source IP from interface: %s\n", interface);
        return -1;
    }

    ip_header->ihl = 5;
    ip_header->version = 4;
    ip_header->tos = 0;
    ip_header->tot_len = htons(sizeof(struct iphdr) + sizeof(struct tcphdr));
    ip_header->id = htons(rand() % 65535);
    ip_header->frag_off = 0;
    ip_header->ttl = 64;
    ip_header->protocol = IPPROTO_TCP;
    ip_header->saddr = inet_addr(source_ip);
    ip_header->daddr = dest.sin_addr.s_addr;
    ip_header->check = 0;

    int source_port = rand() % 50000 + 1024;
    tcp_header->source = htons(source_port);
    tcp_header->dest = htons(port);
    tcp_header->seq = htonl(rand());
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;
    tcp_header->syn = 1;
    tcp_header->window = htons(64240);
    tcp_header->check = 0;

    struct pseudo_header psh;
    psh.source_address = inet_addr(source_ip);
    psh.dest_address = dest.sin_addr.s_addr;
    psh.placeholder = 0;
    psh.protocol = IPPROTO_TCP;
    psh.tcp_length = htons(sizeof(struct tcphdr));

    char pseudo_packet[sizeof(struct pseudo_header) + sizeof(struct tcphdr)];
    memcpy(pseudo_packet, &psh, sizeof(struct pseudo_header));
    memcpy(pseudo_packet + sizeof(struct pseudo_header), tcp_header, sizeof(struct tcphdr));

    tcp_header->check = checksum(pseudo_packet, sizeof(pseudo_packet));

    if (sendto(send_sock, packet, sizeof(packet), 0, (struct sockaddr *)&dest, sizeof(dest)) < 0) {
        perror("ERROR: Failed to send SYN packet (IPv4)");
        return -1;
    }

    return 0;
}

/**
 * Sends a TCP SYN packet to an IPv6 destination.
 *
 * @param dest6 Destination IPv6 socket address
 * @param port Destination port
 * @param interface Name of the network interface to use
 * @return 0 on success, -1 on failure
 */
int send_syn_packet_ipv6(struct sockaddr_in6 dest6, int port, const char *interface) {
    char packet[sizeof(struct tcphdr)];
    memset(packet, 0, sizeof(packet));

    struct tcphdr *tcp_header = (struct tcphdr *)packet;
    int source_port = rand() % 50000 + 1024;
    tcp_header->source = htons(source_port);
    tcp_header->dest = htons(port);
    tcp_header->seq = htonl(rand());
    tcp_header->ack_seq = 0;
    tcp_header->doff = 5;
    tcp_header->syn = 1;
    tcp_header->window = htons(64240);
    tcp_header->check = 0;

    char *source_ip = get_interface_ip(interface, AF_INET6);
    if (!source_ip) {
        fprintf(stderr, "ERROR: Failed to get source IP from interface: %s\n", interface);
        return -1;
    }

    struct in6_addr src_addr, dst_addr;
    int ret = inet_pton(AF_INET6, source_ip, &src_addr);
    if (ret != 1) {
        fprintf(stderr, "ERROR: Failed to convert source IPv6 address\n");
        return -1;
    }
    
    dst_addr = dest6.sin6_addr;

    struct {
        struct in6_addr src;
        struct in6_addr dst;
        uint32_t tcp_len;
        uint8_t zeros[3];
        uint8_t next_hdr;
        struct tcphdr tcp;
    } pseudo_packet;

    memset(&pseudo_packet, 0, sizeof(pseudo_packet));
    pseudo_packet.src = src_addr;
    pseudo_packet.dst = dst_addr;
    pseudo_packet.tcp_len = htonl(sizeof(struct tcphdr));
    pseudo_packet.next_hdr = IPPROTO_TCP;
    memcpy(&pseudo_packet.tcp, tcp_header, sizeof(struct tcphdr));

    tcp_header->check = checksum(&pseudo_packet, sizeof(pseudo_packet));

    
    if (sendto(send_sock, tcp_header, sizeof(struct tcphdr), 0, (struct sockaddr *)&dest6, sizeof(dest6)) < 0) {
        perror("ERROR: Failed to send SYN packet (IPv6)");
        return -1;
    }
    return 0;
}

/**
 * Thread function that receives TCP responses and prints port status.
 *
 * @param arg Pointer to ResponseTask structure
 * @return NULL
 */
void *receive_responses(void *arg) {
    ResponseTask *task = (ResponseTask *)arg;
    char buffer[2048];

    for (int i = 0; i < task->port_count; i++) {
        int retries = 0, received = 0;
        struct sockaddr_storage src;
        socklen_t src_len = sizeof(src);

        while (retries < 2 && !received) {
            fd_set read_fds;
            struct timeval tv = {
                .tv_sec = task->timeout / 1000,
                .tv_usec = (task->timeout % 1000) * 1000
            };
            FD_ZERO(&read_fds);
            FD_SET(recv_sock, &read_fds);

            int activity = select(recv_sock + 1, &read_fds, NULL, NULL, &tv);
            if (activity < 0) {
                perror("ERROR: select() failed");
                break;
            } else if (activity > 0) {
                int bytes_received = recvfrom(recv_sock, buffer, sizeof(buffer), 0, (struct sockaddr *)&src, &src_len);
                if (bytes_received < 0) {
                    perror("ERROR: recvfrom() failed");
                    break;
                }

                struct tcphdr *tcp_header = NULL;
                if (task->family == AF_INET) {
                    struct iphdr *ip_header = (struct iphdr *)buffer;
                    int ip_header_len = ip_header->ihl * 4;
                    tcp_header = (struct tcphdr *)(buffer + ip_header_len);
                } else {
                    struct ip6_hdr *ip6_header = (struct ip6_hdr *)buffer;
                    if (ip6_header->ip6_nxt != IPPROTO_TCP) continue;
                    tcp_header = (struct tcphdr *)(buffer + 40);
                }

                int source_port = ntohs(tcp_header->source);
                if (source_port == task->ports[i]) {
                    if (tcp_header->rst) {
                        printf("%s %d tcp closed\n", task->target, task->ports[i]);
                        received = 1;
                    } else if (tcp_header->syn && tcp_header->ack) {
                        printf("%s %d tcp open\n", task->target, task->ports[i]);
                        received = 1;
                    }
                }
            } else {
                if (retries == 0) {
                    int ret = (task->family == AF_INET) ? send_syn_packet_ipv4(task->dest.dest4, task->ports[i], task->interface) : send_syn_packet_ipv6(task->dest.dest6, task->ports[i], task->interface);
                    if (ret < 0) {
                        fprintf(stderr, "ERROR: Failed to resend SYN packet to port %d\n", task->ports[i]);
                    }
                }
                retries++;
            }
        }

        if (!received) {
            printf("%s %d tcp filtered\n", task->target, task->ports[i]);
        }
    }

    return NULL;
}

/**
 * Starts TCP port scanning on the specified target using IPv4 or IPv6.
 *
 * @param target Target IP address 
 * @param interface Network interface to use
 * @param ports Array of port numbers to scan
 * @param port_count Number of ports 
 * @param timeout Timeout for each scan 
 * @param family Address family 
 */
void scan_tcp_ports(char *target, char *interface, int *ports, int port_count, int timeout, sa_family_t family) {
    send_sock = create_raw_socket(family);
    recv_sock = create_raw_socket(family);
    if (send_sock < 0 || recv_sock < 0) {
        fprintf(stderr, "ERROR: Error creating raw sockets\n");
        close(send_sock);
        close(recv_sock);
        return;
    }

    pthread_t response_thread;
    ResponseTask task;
    memset(&task, 0, sizeof(task));
    task.target = target;
    task.ports = ports;
    task.interface = interface;
    task.port_count = port_count;
    task.timeout = timeout;
    task.family = family;

    if (family == AF_INET) {
        task.dest.dest4.sin_family = AF_INET;
        inet_pton(AF_INET, target, &task.dest.dest4.sin_addr);
    } else {
        task.dest.dest6.sin6_family = AF_INET6;
        inet_pton(AF_INET6, target, &task.dest.dest6.sin6_addr);
    }

    if (pthread_create(&response_thread, NULL, receive_responses, &task) != 0) {
        perror("ERROR: Failed to create response thread");
        close(send_sock);
        close(recv_sock);
        return;
    }

    for (int i = 0; i < port_count; i++) {
        if (family == AF_INET){
            if (send_syn_packet_ipv4(task.dest.dest4, ports[i], interface) < 0){
                fprintf(stderr, "WARNING: Failed to send SYN packet to port %d\n", ports[i]);
            }
        } else { 
            if (send_syn_packet_ipv6(task.dest.dest6, ports[i], interface) < 0){
                fprintf(stderr, "WARNING: Failed to send SYN packet to port %d\n", ports[i]);
            }
        }
    }

    if (pthread_join(response_thread, NULL) != 0) {
        perror("ERROR: Failed to join response thread");
    }
    close(send_sock);
    close(recv_sock);
}
