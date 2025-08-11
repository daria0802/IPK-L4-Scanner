/**
 * Author: Daria Kinash (xkinas00)
 * Description: Header file for argument parsing.
 */
#ifndef ARGS_PARSER_H
#define ARGS_PARSER_H

#include <stdbool.h>
#include <sys/socket.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <ctype.h>
#include <getopt.h>

#define MAX_PORTS 65535

/**
 * Structure holding configuration for the scan.
 */
typedef struct {
    char *interface;            // Network interface name 
    int timeout;                // Timeout 
    int tcp_ports[MAX_PORTS];   // TCP ports 
    int udp_ports[MAX_PORTS];   // UDP ports 
    int tcp_count;              // Number of TCP ports
    int udp_count;              // Number of UDP ports
    char *target;               // Target IP or domain name
    bool list_interfaces;       // Flag to list interfaces
    sa_family_t af_family;      // Address family
} ScanConfig;

bool parse_args(int argc, char *argv[], ScanConfig *config);
void print_usage();

#endif
