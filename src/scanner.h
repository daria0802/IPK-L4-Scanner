/**
 * Author: Daria Kinash (xkinas00)
 * Description: Header file for scanner.c.
 */
#ifndef SCANNER_H
#define SCANNER_H

#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include "args_parser.h"
#include "tcp_scan.h"
#include "udp_scan.h"
#include "network_utils.h"

bool start_scanning(ScanConfig *config);

#endif
