/**
 * Author: Daria Kinash (xkinas00)
 * Description: Starts TCP and UDP scanning based on user configuration.
 */
#include "scanner.h"

/**
 * Runs TCP and/or UDP scans using the given configuration.
 *
 * @param config Pointer to ScanConfig with scan settings.
 * @return true if scanning ends successfully.
 */
bool start_scanning(ScanConfig *config) {

    char resolved_ip[INET6_ADDRSTRLEN];
    sa_family_t resolved_family;
    if (resolve_hostname(config->target, resolved_ip, sizeof(resolved_ip), &resolved_family) == 0) {
        config->target = strdup(resolved_ip);  
        config->af_family = resolved_family;
    } else {
        fprintf(stderr, "ERROR: Invalid target: %s\n", config->target);
        exit(EXIT_FAILURE); 
    }

    if (config->tcp_count > 0) {
        scan_tcp_ports(config->target, config->interface, config->tcp_ports, config->tcp_count, config->timeout, config->af_family);
    }

    if (config->udp_count > 0) {
        scan_udp_ports(config->target, config->interface, config->udp_ports, config->udp_count, config->timeout, config->af_family);
    }

    return true;
}
