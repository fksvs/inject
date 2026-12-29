#define _GNU_SOURCE

#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/time.h>
#include "error.h"
#include "interface.h"
#include "reply.h"
#include "socket.h"

/* Packets sent with one system call */
#define BATCH_SIZE 64

static int open_socket(int domain, int type, int protocol)
{
	int sockfd = socket(domain, type, protocol);

	if (sockfd == -1) {
		err_exit("cannot open raw socket: %s%s", strerror(errno),
			 (errno == EPERM) ? " (root required)" : "");
	}

	return sockfd;
}

int open_packet_socket(int type)
{
	return open_socket(AF_PACKET, type, 0);
}

static void send_copies(int sockfd, void *data, size_t len, void *addr,
			socklen_t addrlen, int count)
{
	struct mmsghdr messages[BATCH_SIZE];
	struct iovec iov = { data, len };
	int ind, ret, sent = 0;

	/* every message of the batch is the same packet */
	memset(messages, 0, sizeof(messages));
	for (ind = 0; ind < BATCH_SIZE; ind += 1) {
		messages[ind].msg_hdr.msg_name = addr;
		messages[ind].msg_hdr.msg_namelen = addrlen;
		messages[ind].msg_hdr.msg_iov = &iov;
		messages[ind].msg_hdr.msg_iovlen = 1;
	}

	while (sent < count) {
		ret = sendmmsg(sockfd, messages,
			       (count - sent < BATCH_SIZE) ? count - sent :
							     BATCH_SIZE, 0);
		if (ret == -1) {
			err_exit("sent %d of %d packets: %s", sent, count,
				 strerror(errno));
		}
		sent += ret;
	}
}

/* network is the packet without its ethernet header */
static void send_and_listen(const struct options *opts, int sockfd, void *data,
			    size_t len, void *addr, socklen_t addrlen,
			    int protocol, const void *network)
{
	struct timeval sent_time;
	int reply_sockfd = -1;

	if (opts->reply_ms) {
		reply_sockfd = open_replies(protocol, network);
	}

	gettimeofday(&sent_time, NULL);
	send_copies(sockfd, data, len, addr, addrlen, opts->count);

	if (opts->reply_ms) {
		show_replies(reply_sockfd, opts, protocol, network, &sent_time);
		close(reply_sockfd);
	}
}

void send_frame(const struct options *opts, void *frame, size_t len)
{
	struct sockaddr_ll addr;
	int sockfd = open_packet_socket(SOCK_RAW);
	const eth_hdr *eth = frame;

	memset(&addr, 0, sizeof(addr));
	addr.sll_family = AF_PACKET;
	addr.sll_ifindex = get_iface_index(opts->iface);

	send_and_listen(opts, sockfd, frame, len, &addr, sizeof(addr),
			ntohs(eth->protocol), eth + 1);
	close(sockfd);
}

void send_ip(const struct options *opts, ip_hdr *packet)
{
	struct sockaddr_in addr;
	int enable = 1;
	/* IPPROTO_RAW: the packet includes its IP header */
	int sockfd = open_socket(AF_INET, SOCK_RAW, IPPROTO_RAW);

	if (setsockopt(sockfd, SOL_SOCKET, SO_BROADCAST, &enable,
		       sizeof(enable)) == -1) {
		err_exit("cannot allow broadcast: %s", strerror(errno));
	}
	if (opts->iface) {
		bind_iface(sockfd, opts->iface);
	}

	memset(&addr, 0, sizeof(addr));
	addr.sin_family = AF_INET;
	addr.sin_addr = opts->dst_ip;

	send_and_listen(opts, sockfd, packet, ntohs(packet->length), &addr,
			sizeof(addr), ETH_P_IP, packet);
	close(sockfd);
}
