#define _GNU_SOURCE

#include <stdio.h>
#include <stdarg.h>
#include <ctype.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <netdb.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/ethernet.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include "helpers.h"

unsigned short checksum(unsigned short *ptr, int nbytes)
{
        unsigned short oddbyte = 0;
        register long sum = 0;
        register short answer = 0;

        while (nbytes > 1) {
                sum += *ptr++;
                nbytes -= 2;
        }
        if (nbytes == 1) {
                *((unsigned char *)&oddbyte) = *(unsigned char *)ptr;
                sum += oddbyte;
        }
        sum = (sum >> 16) + (sum & 0xffff);
        sum += (sum >> 16);
        answer = (unsigned short)~sum;

        return answer;
}

void err_msg(char *file_name, char *func, int line, int err)
{
        fprintf(stderr, "[ERROR] [%s/%s/%d] : %s\n", file_name, func, line,
                strerror(err));
}

void err_exit(const char *format, ...)
{
	va_list args;

	fprintf(stderr, "[ERROR] ");
	va_start(args, format);
	vfprintf(stderr, format, args);
	va_end(args);
	fprintf(stderr, "\n");

	exit(EXIT_FAILURE);
}

void fill_device(struct sockaddr_ll *device, char *iface, unsigned char *mac)
{
        if ((device->sll_ifindex = if_nametoindex(iface)) == 0) {
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}

        device->sll_family = AF_PACKET;
        memcpy(device->sll_addr, mac, ETHER_ADDR_LEN);
        device->sll_halen = ETHER_ADDR_LEN;
}

unsigned int get_address()
{
        struct ifaddrs *addr, *temp;
        struct sockaddr_in *ip_addr;
        unsigned int ip;

        if (getifaddrs(&addr) == -1) {
                err_msg("helpers.c", "get_address", __LINE__, errno);
                return -1;
        }

        for (temp = addr; temp != NULL; temp = temp->ifa_next) {
                if (temp->ifa_addr == NULL) {
                        continue;
		}

                if (temp->ifa_addr->sa_family == AF_INET &&
                    strcmp(temp->ifa_name, "lo")) {
                        ip_addr = (struct sockaddr_in *)temp->ifa_addr;
                        ip = ip_addr->sin_addr.s_addr;

                        break;
                }
        }

        freeifaddrs(addr);

        return ip;
}

int list_interfaces()
{
        struct ifaddrs *addr, *temp;
        struct sockaddr_in *ip_addr;
        int ind = 0;

        if (getifaddrs(&addr) == -1) {
                err_msg("helpers.c", "list_interfaces", __LINE__, errno);
                return -1;
        }

        for (temp = addr; temp != NULL; temp = temp->ifa_next) {
                if (temp->ifa_addr == NULL) {
                        continue;
		}

                ip_addr = (struct sockaddr_in *)temp->ifa_addr;

                if (temp->ifa_addr->sa_family == AF_INET) {
                        printf("[%d] [%s] -> [%s]\n", ind, temp->ifa_name,
                               inet_ntoa(ip_addr->sin_addr));
		}
                ind += 1;
        }

        freeifaddrs(addr);

        return 0;
}

/* argv[1] is the protocol name, getopt moves it behind the options */
void check_extra_args(int argc, char *argv[], int optind)
{
	if (argc - optind > 1) {
		err_exit("unexpected argument: %s", argv[argc - 1]);
	}
}

/* decimal, or hexadecimal with a 0x prefix */
unsigned long parse_number(const char *text, const char *name,
			   unsigned long min, unsigned long max)
{
	int base = (text[0] == '0' && (text[1] == 'x' || text[1] == 'X')) ?
			   16 : 10;
	unsigned long value;
	char *end;

	value = strtoul(text, &end, base);
	if (!isdigit((unsigned char)text[0]) || *end != '\0' || value < min ||
	    value > max) {
		err_exit("invalid %s: '%s' (must be %lu-%lu)", name, text, min,
			 max);
	}

	return value;
}

struct in_addr parse_ip_address(const char *text)
{
	struct in_addr addr;

	if (inet_pton(AF_INET, text, &addr) != 1) {
		err_exit("invalid ip address: '%s'", text);
	}

	return addr;
}

void parse_mac_address(const char *text, unsigned char *mac)
{
	const char *ptr = text;
	int ind;

	for (ind = 0; ind < ETHER_ADDR_LEN; ind += 1) {
		char end = (ind == ETHER_ADDR_LEN - 1) ? '\0' : ':';

		if (!isxdigit((unsigned char)ptr[0]) ||
		    !isxdigit((unsigned char)ptr[1]) || ptr[2] != end) {
			err_exit("invalid mac address: '%s'", text);
		}
		mac[ind] = (unsigned char)strtoul(ptr, NULL, 16);
		ptr += 3;
	}
}

unsigned int rand_addr()
{
        return rand();
}

unsigned short rand_port()
{
        return rand() % 65535;
}
