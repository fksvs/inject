#ifndef HELPERS_H
#define HELPERS_H

#include <sys/socket.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/in.h>

unsigned short checksum(unsigned short *ptr, int nbytes);
void err_msg(char *file_name, char *func, int line, int err);
void err_exit(const char *format, ...)
	__attribute__((format(printf, 1, 2), noreturn));
void fill_device(struct sockaddr_ll *device, char *iface, unsigned char *mac);
unsigned int get_address();
int list_interfaces();
void check_extra_args(int argc, char *argv[], int optind);
unsigned long parse_number(const char *text, const char *name,
			   unsigned long min, unsigned long max);
struct in_addr parse_ip_address(const char *text);
void parse_mac_address(const char *text, unsigned char *mac);
unsigned int rand_addr();
unsigned short rand_port();

#endif
