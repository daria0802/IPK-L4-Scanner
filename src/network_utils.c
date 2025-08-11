/**
 * Author: Daria Kinash (xkinas00)
 * Description: Implements helper functions for network operations.
 */

 #include "network_utils.h"

 /**
  * Resolves a hostname into an IP address.
  * Also sets the address family (IPv4 or IPv6).
  *
  * @param target      Hostname or IP to resolve.
  * @param ip_str      Output buffer to store the resolved IP.
  * @param ip_str_size Size of the output buffer.
  * @param family      Pointer to store the detected address family.
  * @return 0 on success, -1 on failure.
  */
int resolve_hostname(const char *target, char *ip_str, size_t ip_str_size, sa_family_t *family) {
    struct sockaddr_in sa;
    struct sockaddr_in6 sa6;

    // If the target is already a valid IPv4 address
    if (inet_pton(AF_INET, target, &(sa.sin_addr)) == 1) {
        strncpy(ip_str, target, ip_str_size);
        *family = AF_INET;
        ip_str[ip_str_size - 1] = '\0';
        return 0; 
    }

    // If the target is already a valid IPv6 address
    if (inet_pton(AF_INET6, target, &(sa6.sin6_addr)) == 1) {
        strncpy(ip_str, target, ip_str_size);
        *family = AF_INET6;
        ip_str[ip_str_size - 1] = '\0';
        return 0; 
    }

    // Otherwise, try to resolve the hostname
    struct addrinfo hints, *res;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC; 
    hints.ai_socktype = SOCK_STREAM;
    
    if (getaddrinfo(target, NULL, &hints, &res) != 0) {
        fprintf(stderr, "ERROR: Failed to resolve hostname: %s\n", target);
        return -1;
    }

    *family = res->ai_family;

    if (res->ai_family == AF_INET) {
        struct sockaddr_in *addr = (struct sockaddr_in *)res->ai_addr;
        inet_ntop(AF_INET, &addr->sin_addr, ip_str, ip_str_size);
    } else if (res->ai_family == AF_INET6) {
        struct sockaddr_in6 *addr6 = (struct sockaddr_in6 *)res->ai_addr;
        inet_ntop(AF_INET6, &addr6->sin6_addr, ip_str, ip_str_size);
    } else {
        fprintf(stderr, "ERROR: Unknown address family.\n");
        freeaddrinfo(res);
        return -1;
    }

    freeaddrinfo(res);
    //printf("DEBUG: Resolved hostname %s to %s\n", target, ip_str);
    return 0;
}

/**
 * Gets the IP address of a specific network interface.
 *
 * @param interface Name of the interface .
 * @param family    Address family.
 * @return Pointer to a buffer containing the IP address, or NULL if not found.
 */
char *get_interface_ip(const char *interface, sa_family_t family) {
    struct ifaddrs *ifaddr, *ifa;
    static char ip[INET6_ADDRSTRLEN];

    if (getifaddrs(&ifaddr) == -1) {
        perror("getifaddrs");
        return NULL;
    }

    for (ifa = ifaddr; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;
        if (ifa->ifa_addr->sa_family != family) continue;
        if (strcmp(ifa->ifa_name, interface) != 0) continue;

        void *addr_ptr = (family == AF_INET)
            ? (void *)&((struct sockaddr_in *)ifa->ifa_addr)->sin_addr
            : (void *)&((struct sockaddr_in6 *)ifa->ifa_addr)->sin6_addr;

        inet_ntop(family, addr_ptr, ip, sizeof(ip));
        freeifaddrs(ifaddr);
        return ip;
    }

    freeifaddrs(ifaddr);
    return NULL;
}

/**
 * Finds the name of the first available IPv4 network interface.
 *
 * @return A string with the default interface name, or NULL on failure.
 */
char *get_default_interface() {
    struct ifaddrs *ifap, *ifa;
    if (getifaddrs(&ifap) == -1) {
        perror("getifaddrs");
        return NULL;
    }

    for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr && ifa->ifa_addr->sa_family == AF_INET) {
            char *default_interface = strdup(ifa->ifa_name);
            freeifaddrs(ifap);
            return default_interface; 
        }
    }

    freeifaddrs(ifap);
    return NULL;
}

/**
 * Prints all active network interfaces along with their IP addresses.
 */
void list_network_interfaces() {
    struct ifaddrs *ifap, *ifa;
    char addr[INET6_ADDRSTRLEN];

    if (getifaddrs(&ifap) == -1) {
        perror("getifaddrs");
        return;
    }

    printf("Active network interfaces:\n");

    for (ifa = ifap; ifa != NULL; ifa = ifa->ifa_next) {
        if (ifa->ifa_addr == NULL) continue;

        int family = ifa->ifa_addr->sa_family;

        if (family == AF_INET || family == AF_INET6) {
            void *addr_ptr;
            if (family == AF_INET) {
                struct sockaddr_in *ipv4 = (struct sockaddr_in *)ifa->ifa_addr;
                addr_ptr = &ipv4->sin_addr;
            } else {
                struct sockaddr_in6 *ipv6 = (struct sockaddr_in6 *)ifa->ifa_addr;
                addr_ptr = &ipv6->sin6_addr;
            }

            inet_ntop(family, addr_ptr, addr, sizeof(addr));
            printf(" - %s (%s)\n", ifa->ifa_name, addr);
        }
    }

    freeifaddrs(ifap);
}