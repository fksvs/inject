#ifndef REPLY_H
#define REPLY_H

#include <stdint.h>
#include <sys/time.h>
#include "options.h"

/* Start to capture replies, call this before sending. protocol is ETH_P_ARP
 * or ETH_P_IP and sent is the ARP or IP packet. */
int open_replies(int protocol, const void *sent);

/* Print the replies that arrive until the time given with -R is over.
 * Exits with a failure status if there are none. */
void show_replies(int sockfd, const struct options *opts, int protocol,
		  const void *sent, const struct timeval *sent_time);

#endif
