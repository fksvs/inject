#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "eth.h"
#include "arp.h"
#include "ip.h"
#include "icmp.h"
#include "tcp.h"
#include "udp.h"
#include "sniff.h"
#include "usage.h"
#include "helpers.h"

void parser(int argc, char *argv[])
{
	int opt;

	if (argc < 2) {
		main_usage();
		exit(EXIT_FAILURE);
	}

	if (!strcmp(argv[1], "sniff"))
		sniff_network(argc, argv);
	else if (!strcmp(argv[1], "eth"))
		inject_eth(argc, argv);
	else if (!strcmp(argv[1], "arp"))
		inject_arp(argc, argv);
	else if (!strcmp(argv[1], "ip"))
		inject_ip(argc, argv);
	else if (!strcmp(argv[1], "icmp"))
		inject_icmp(argc, argv);
	else if (!strcmp(argv[1], "tcp"))
		inject_tcp(argc, argv);
	else if (!strcmp(argv[1], "udp"))
		inject_udp(argc, argv);
	else if (argv[1][0] != '-')
		err_exit("unknown protocol or mode: %s", argv[1]);

	while ((opt = getopt(argc, argv, "gh")) != -1) {
		switch (opt) {
		case 'g':
			if (list_interfaces() == -1) {
				exit(EXIT_FAILURE);
			}
			break;
		case 'h':
			main_usage();
			exit(EXIT_SUCCESS);
		case '?':
			exit(EXIT_FAILURE);
		}
	}
}

int main(int argc, char *argv[])
{
	parser(argc, argv);

	return 0;
}
