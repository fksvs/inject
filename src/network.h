#ifndef NETWORK_H
#define NETWORK_H

#include <sys/socket.h>
#include <sys/types.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <netinet/in.h>

int init_socket();
int init_packet_socket();
void bind_iface(int sockfd, char *iface);
void get_iface_mac(int sockfd, char *iface, unsigned char *mac);
void get_iface_address(int sockfd, char *iface, unsigned char *addr);
struct in_addr get_source_address(char *iface, struct in_addr dst);
void close_sock(int sockfd);
void send_raw(int sockfd, char *buffer, size_t len,
              struct sockaddr_in *dest_addr, int count);
void send_packet(int sockfd, char *buffer, size_t len,
                 struct sockaddr_ll *dest_addr, int count);


#endif
