/**
 * Author: Daria Kinash (xkinas00)
 * Description: Header file for UDP port scanning functions.
 */
#ifndef UDP_SCAN_H
#define UDP_SCAN_H

#include <stdint.h>
#include <netinet/ip.h>   
#include <netinet/udp.h>  
#include <netinet/ip6.h>
#include <netinet/icmp6.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
#include <unistd.h>      
#include <arpa/inet.h>    
#include <sys/socket.h>   
#include <netinet/in.h>    
#include <netinet/ip_icmp.h> 
#include <sys/time.h> 

void scan_udp_ports(char *target, char *interface, int *ports, int port_count, int timeout, sa_family_t family);
int send_udp_packet(int sock, const char *target, int port, sa_family_t family);
void *receive_udp_responses(void *arg);

#endif
