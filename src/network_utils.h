/**
 * Author: Daria Kinash (xkinas00)
 * Description: Header file for network utility functions.
 */
#ifndef NETWORK_UTILS_H
#define NETWORK_UTILS_H

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <netdb.h>

void list_network_interfaces();
int resolve_hostname(const char *hostname, char *ip_str, size_t ip_str_size, sa_family_t *family);
char *get_interface_ip(const char *interface, sa_family_t family);
char *get_default_interface();

#endif