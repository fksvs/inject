#include <errno.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include "error.h"
#include "interface.h"

void list_interfaces(void)
{
	struct ifaddrs *addrs, *ptr;
	int ind = 0;

	if (getifaddrs(&addrs) == -1) {
		err_exit("cannot list interfaces: %s", strerror(errno));
	}

	for (ptr = addrs; ptr != NULL; ptr = ptr->ifa_next) {
		if (ptr->ifa_addr == NULL) {
			continue;
		}
		if (ptr->ifa_addr->sa_family == AF_INET) {
			struct sockaddr_in *addr =
				(struct sockaddr_in *)ptr->ifa_addr;

			printf("[%d] [%s] -> [%s]\n", ind, ptr->ifa_name,
			       inet_ntoa(addr->sin_addr));
		}
		ind += 1;
	}

	freeifaddrs(addrs);
}

unsigned int get_iface_index(const char *iface)
{
	unsigned int index = if_nametoindex(iface);

	if (index == 0) {
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}

	return index;
}

void bind_iface(int sockfd, const char *iface)
{
	/* the kernel shortens names that are too long instead of failing */
	get_iface_index(iface);

	if (setsockopt(sockfd, SOL_SOCKET, SO_BINDTODEVICE, iface,
		       strlen(iface)) == -1) {
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}
}

static int open_query_socket(void)
{
	int sockfd = socket(AF_INET, SOCK_DGRAM, 0);

	if (sockfd == -1) {
		err_exit("cannot open socket: %s", strerror(errno));
	}

	return sockfd;
}

static void query_iface(const char *iface, unsigned long request,
			struct ifreq *ifr)
{
	int sockfd = open_query_socket();

	get_iface_index(iface);

	/* the interface exists, so its name fits */
	memset(ifr, 0, sizeof(*ifr));
	strncpy(ifr->ifr_name, iface, IFNAMSIZ - 1);
	if (ioctl(sockfd, request, ifr) == -1) {
		if (request == SIOCGIFADDR && errno == EADDRNOTAVAIL) {
			err_exit("network interface '%s' has no ip address, "
				 "specify the source with -S", iface);
		}
		err_exit("network interface '%s': %s", iface, strerror(errno));
	}

	close(sockfd);
}

void get_iface_mac(const char *iface, uint8_t *mac)
{
	struct ifreq ifr;

	query_iface(iface, SIOCGIFHWADDR, &ifr);
	memcpy(mac, ifr.ifr_hwaddr.sa_data, ETHER_ADDR_LEN);
}

struct in_addr get_iface_address(const char *iface)
{
	struct ifreq ifr;
	struct sockaddr_in addr;

	query_iface(iface, SIOCGIFADDR, &ifr);
	memcpy(&addr, &ifr.ifr_addr, sizeof(addr));

	return addr.sin_addr;
}

struct in_addr get_route_source(const char *iface, struct in_addr dst)
{
	struct sockaddr_in addr;
	socklen_t len = sizeof(addr);
	int sockfd = open_query_socket(), enable = 1;

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = dst;
	addr.sin_port = htons(9);

	if (iface) {
		bind_iface(sockfd, iface);
	}

	/* connecting a UDP socket only looks up the route, it sends nothing */
	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &enable,
		       sizeof(enable)) == -1 ||
	    connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == -1 ||
	    getsockname(sockfd, (struct sockaddr *)&addr, &len) == -1) {
		err_exit("cannot find a source address, specify it with -S: %s",
			 strerror(errno));
	}

	close(sockfd);

	return addr.sin_addr;
}

int is_group_address(const char *iface, struct in_addr dst)
{
	struct sockaddr_in addr;
	int sockfd, group;

	if (IN_MULTICAST(ntohl(dst.s_addr))) {
		return 1;
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = dst;
	addr.sin_port = htons(9);

	sockfd = open_query_socket();
	if (iface) {
		bind_iface(sockfd, iface);
	}

	/* without SO_BROADCAST the kernel refuses broadcast addresses */
	group = connect(sockfd, (struct sockaddr *)&addr, sizeof(addr)) == -1 &&
		errno == EACCES;
	close(sockfd);

	return group;
}
