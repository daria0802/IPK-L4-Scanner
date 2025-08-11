/**
 * Author: Daria Kinash (xkinas00)
 * Description: This file handles parsing of command-line arguments.
 */
#include "args_parser.h"
#include "network_utils.h"

#define DEFAULT_TIMEOUT 5000  

/**
 * Parses a string of port numbers and ranges into an array.
 *
 * @param arg Port string.
 * @param ports Array to store the parsed ports.
 * @param count Pointer to port count.
 * @return 0 on success, -1 on invalid input.
 */
int parse_ports(char *arg, int *ports, int *count) {
    char *token = strtok(arg, ",");
    while (token != NULL) {
        if (strchr(token, '-')) {  
            int start, end;
            if (sscanf(token, "%d-%d", &start, &end) == 2 && start > 0 && end <= MAX_PORTS && start <= end) {
                for (int i = start; i <= end; i++) {
                    ports[(*count)++] = i;
                }
            } else {
                return -1;  
            }
        } else {  
            int port = atoi(token);
            if (port > 0 && port <= MAX_PORTS) {
                ports[(*count)++] = port;
            } else {
                return -1; 
            }
        }
        token = strtok(NULL, ",");
    }
    return 0;
}

/**
 * Parses command-line arguments and fills the ScanConfig structure.
 *
 * @param argc Argument count.
 * @param argv Argument vector.
 * @param config Pointer to ScanConfig struct to be populated.
 * @return true if parsing is successful, false if an error occurred.
 */
bool parse_args(int argc, char *argv[], ScanConfig *config) {
    int opt;
    bool interface_specified = false;

    memset(config, 0, sizeof(ScanConfig));  
    config->timeout = DEFAULT_TIMEOUT; 

    // Define long options for argument parsing
    static struct option long_options[] = {
        {"help", no_argument, 0, 'h'}, 
        {"interface", optional_argument, 0, 'i'}, 
        {"pt", required_argument, 0, 't'},
        {"pu", required_argument, 0, 'u'},
        {"wait", required_argument, 0, 'w'},
        {0, 0, 0, 0}
    };

    while ((opt = getopt_long(argc, argv, "hi:t:u:w:", long_options, NULL)) != -1) {
        switch (opt) {
            case 'h':
                print_usage();
                exit(EXIT_SUCCESS);
            case 'i':  
                interface_specified = true;
                if (optarg) {
                    config->interface = strdup(optarg);
                } 
                break;
            case 'w':  
                config->timeout = atoi(optarg);
                break;
            case 't':  
                if (parse_ports(optarg, config->tcp_ports, &config->tcp_count) < 0) {
                    fprintf(stderr, "ERROR: Invalid TCP ports.\n");
                    return false;
                }
                break;
            case 'u':  
                if (parse_ports(optarg, config->udp_ports, &config->udp_count) < 0) {
                    fprintf(stderr, "ERROR: Invalid UDP ports.\n");
                    return false;
                }
                break;
            default:
                fprintf(stderr, "ERROR: Unexpected parameter %d.\n", opt);
                return false;
        }
    }

    if (argc == 1 || (interface_specified && !config->interface && optind >= argc)) {
        config->list_interfaces = true;
        return true;
    }

    if (interface_specified && !config->interface && optind < argc) {
        fprintf(stderr, "ERROR: -i requires an argument if other parameters are specified.\n");
        return false;
    }

    if (!config->interface) {
        config->interface = get_default_interface();
        if (!config->interface) {
            fprintf(stderr, "ERROR: No active network interfaces found.\n");
            return false;
        }
    } 

    if (optind < argc) {
        config->target = argv[optind];
    } else {
        fprintf(stderr, "ERROR: No target specified.\n");
        return false;
    }

    return true;
}

/**
 * Prints usage instructions for the program.
 */
void print_usage() {
    printf("Usage: ./ipk-l4-scan [-i <interface> | --interface <interface>] [--pu <port-ranges> | --pt <port-ranges> | -u <port-ranges> | -t <port-ranges>] {-w timeout} [domain-name | ip-address]\n");
}
