/**
 * Author: Daria Kinash (xkinas00)
 * Description: Entry point of the L4 port scanner.
 */
#include <stdio.h>
#include <stdlib.h>
#include "args_parser.h"
#include "scanner.h"
#include "network_utils.h"

int main(int argc, char *argv[]) {
    ScanConfig config;

    // Parse command-line arguments
    if (!parse_args(argc, argv, &config)) {
        return EXIT_FAILURE;
    }

    // If only the list of interface is requested
    if (config.list_interfaces) {
        list_network_interfaces();
        return EXIT_SUCCESS;
    }

    // Start scanning TCP and UDP ports
    if (!start_scanning(&config)) {
        return EXIT_FAILURE;
    }

    if (config.interface) {
        free(config.interface);
    }
    if (config.target) {
        free(config.target);
    }

    return EXIT_SUCCESS;
}
