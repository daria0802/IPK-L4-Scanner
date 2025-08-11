/**
 * Author: Daria Kinash (xkinas00)
 * Description: Implements UDP port scanning for IPv4 and IPv6. 
 */
#include "udp_scan.h"

// Structure used for passing parameters to the response thread
typedef struct {
    int recv_sock;
    char *target;
    int *ports;
    int port_count;
    int timeout;
    sa_family_t family;
} UDPResponseTask;

/**
 * Creates a UDP socket for sending packets.
 *
 * @param family Address family 
 * @return File descriptor of the socket or -1 on error
 */
int create_udp_send_socket(sa_family_t family) {
    int sock = socket(family, SOCK_DGRAM, IPPROTO_UDP);
    if (sock < 0) {
        perror("EROOR: Failed to create UDP socket");
    }
    return sock;
}

/**
 * Creates a raw socket for receiving ICMP/ICMPv6 responses.
 *
 * @param family Address family 
 * @return File descriptor of the socket or -1 on error
 */
int create_icmp_recv_socket(sa_family_t family) {
    int proto = (family == AF_INET6) ? IPPROTO_ICMPV6 : IPPROTO_ICMP;
    int sock = socket(family, SOCK_RAW, proto);
    if (sock < 0) {
        perror("ERROR: Failed to create ICMP socket");
    }
    return sock;
}

/**
 * Sends a UDP packet to the specified target and port.
 *
 * @param sock UDP socket used for sending
 * @param target IP address 
 * @param port Destination port
 * @param family Address family 
 * @return 0 on success, -1 on failure
 */
int send_udp_packet(int sock, const char *target, int port, sa_family_t family) {
    if (family == AF_INET) {
        struct sockaddr_in dest;
        memset(&dest, 0, sizeof(dest));
        dest.sin_family = AF_INET;
        dest.sin_port = htons(port);
        if (inet_pton(AF_INET, target, &dest.sin_addr) != 1) {
            fprintf(stderr, "ERROR: Invalid IPv4 address: %s\n", target);
            return -1;
        }

        char payload[1] = {0};
        if (sendto(sock, payload, sizeof(payload), 0, (struct sockaddr *)&dest, sizeof(dest)) < 0) {
            perror("ERROR: Failed to send UDP packet (IPv4)");
            return -1;
        }
    } else if (family == AF_INET6) {
        struct sockaddr_in6 dest6;
        memset(&dest6, 0, sizeof(dest6));
        dest6.sin6_family = AF_INET6;
        dest6.sin6_port = htons(port);
        if (inet_pton(AF_INET6, target, &dest6.sin6_addr) != 1) {
            fprintf(stderr, "ERROR: Invalid IPv6 address: %s\n", target);
            return -1;
        }

        char payload[1] = {0};
        if (sendto(sock, payload, sizeof(payload), 0, (struct sockaddr *)&dest6, sizeof(dest6)) < 0) {
            perror("ERROR: Failed to send UDP packet (IPv6)");
            return -1;
        }
    }
    return 0;
}

/**
 * Thread function for receiving ICMP responses to UDP packets.
 * Determines whether each port is open or closed.
 *
 * @param arg Pointer to UDPResponseTask structure
 * @return NULL
 */
void *receive_udp_responses(void *arg) {
    UDPResponseTask *task = (UDPResponseTask *)arg;

    for (int i = 0; i < task->port_count; i++) {
        int expected_port = task->ports[i];
        int result = -1;

        char buffer[1500];
        struct sockaddr_storage src;
        socklen_t src_len = sizeof(src);

        fd_set read_fds;
        struct timeval tv = {
            .tv_sec = task->timeout / 1000,
            .tv_usec = (task->timeout % 1000) * 1000
        };

        FD_ZERO(&read_fds);
        FD_SET(task->recv_sock, &read_fds);

        int activity = select(task->recv_sock + 1, &read_fds, NULL, NULL, &tv);
        if (activity > 0) {
            int bytes_received = recvfrom(task->recv_sock, buffer, sizeof(buffer), 0, (struct sockaddr *)&src, &src_len);
            if (bytes_received < 0) {
                perror("recvfrom() failed");
                //return -1;
                continue;
            }

            if (task->family == AF_INET) {
                struct iphdr *ip_header = (struct iphdr *)buffer;
                int ip_header_length = ip_header->ihl * 4;
                struct icmphdr *icmp_header = (struct icmphdr *)(buffer + ip_header_length);

                if (icmp_header->type == 3) { 
                    struct iphdr *inner_ip = (struct iphdr *)(buffer + ip_header_length + sizeof(struct icmphdr));
                    int inner_ip_len = inner_ip->ihl * 4;
                    struct udphdr *inner_udp = (struct udphdr *)((char *)inner_ip + inner_ip_len);
                    int dest_port = ntohs(inner_udp->dest);

                    if (dest_port == expected_port && icmp_header->code == 3) {
                        result = 0; 
                    }
                } 
            } else if (task->family == AF_INET6) {
                struct ip6_hdr *outer_ip6 = (struct ip6_hdr *)buffer;
                struct icmp6_hdr *icmp6 = (struct icmp6_hdr *)(buffer + sizeof(struct ip6_hdr));
                struct ip6_hdr *inner_ip6 = (struct ip6_hdr *)(buffer + sizeof(struct ip6_hdr) + sizeof(struct icmp6_hdr));
                struct udphdr *inner_udp = (struct udphdr *)(inner_ip6 + 1);
                int dest_port = ntohs(inner_udp->dest);

                if (dest_port == expected_port && icmp6->icmp6_type == 1 && icmp6->icmp6_code == 4) {
                    result = 0; 
                } 
            }
        }

        if (result == 0) {
            printf("%s %d udp closed\n", task->target, expected_port);
        } else {
            printf("%s %d udp open\n", task->target, expected_port);
        } 
    }

    return NULL;
}

/**
 * Starts UDP port scanning on the given target.
 * Sends UDP packets and listens for ICMP responses.
 *
 * @param target Target IP address 
 * @param interface Network interface to use 
 * @param ports Array of UDP ports to scan
 * @param port_count Number of ports in the array
 * @param timeout Timeout for each port in milliseconds
 * @param family Address family 
 */
void scan_udp_ports(char *target, char *interface, int *ports, int port_count, int timeout, sa_family_t family) {

    int send_sock = create_udp_send_socket(family);
    int recv_sock = create_icmp_recv_socket(family);

    if (send_sock < 0 || recv_sock < 0) {
        close(send_sock);
        close(recv_sock);
        fprintf(stderr, "ERROR: Could not create sockets\n");
        return;
    }

    pthread_t response_thread;
    UDPResponseTask task = {recv_sock, target, ports, port_count, timeout, family};
    if (pthread_create(&response_thread, NULL, receive_udp_responses, &task) != 0) {
        perror("ERROR: Failed to create response thread");
        close(send_sock);
        close(recv_sock);
        return;
    }

    for (int i = 0; i < port_count; i++) {
        if (send_udp_packet(send_sock, target, ports[i], family) < 0) {
            fprintf(stderr, "WARNING: Failed to send UDP packet to port %d\n", ports[i]);
        }
    }

    if (pthread_join(response_thread, NULL) != 0) {
        perror("ERROR: Failed to join response thread");
    }

    close(send_sock);
    close(recv_sock);
}

