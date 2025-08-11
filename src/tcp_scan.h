/**
 * Author: Daria Kinash (xkinas00)
 * Description: Header file for TCP port scanning functions.
 */
#ifndef TCP_SCAN_H
#define TCP_SCAN_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <sys/socket.h>
#include <pthread.h>
#include <ifaddrs.h>
#include <netinet/ip6.h>
#include <errno.h>
#include "network_utils.h"

void scan_tcp_ports(char *target, char *interface, int *ports, int port_count, int timeout, sa_family_t family);
int send_syn_packet_ipv4( struct sockaddr_in dest, int port, const char *interface);
void *receive_responses(void *arg);

#endif
