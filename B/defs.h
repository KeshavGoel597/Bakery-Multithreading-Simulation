#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/if_ether.h>
#include <arpa/inet.h>
//############## LLM Generated Code Begins ##############
// --- Global Variables & Constants ---
char* dev_name = NULL;
pcap_t *handle = NULL;
int packet_id = 1;
int session_has_run = 0;
int link_layer_type; // Handles different interface types (e.g., Ethernet, Loopback)

#define SIZE_ETHERNET 14
#define EOF_FLAG -99
#define MAX_PACKETS 1000

typedef struct {
    struct pcap_pkthdr header;
    u_char *packet_data;
    int id;
} stored_packet;
stored_packet session_packets[MAX_PACKETS];
int packets_stored_count = 0;

// --- Forward Declarations ---
void stop_capture(int signo);
void clear_stored_packets();
void analyze_packet_in_depth(const stored_packet *sp);

// --- Helper Functions ---
void print_mac_address(const u_int8_t *addr) { for (int i = 0; i < ETH_ALEN; i++) printf("%02X%s", addr[i], (i < ETH_ALEN - 1) ? ":" : ""); }
void print_port_service(u_int16_t port) { switch(port){ case 80:printf("%d(HTTP)",port);break; case 443:printf("%d(HTTPS)",port);break; case 53:printf("%d(DNS)",port);break; case 21:printf("%d(FTP)",port);break; case 22:printf("%d(SSH)",port);break; default:printf("%d",port);break; } }
void print_hex_bytes(const u_char* data, int len) { for (int i = 0; i < len; i++) printf("%02X ", data[i]); }
void print_tcp_flags_decoded(u_int8_t flags) { printf("["); if(flags&TH_SYN)printf("SYN "); if(flags&TH_FIN)printf("FIN "); if(flags&TH_RST)printf("RST "); if(flags&TH_PUSH)printf("PSH "); if(flags&TH_ACK)printf("ACK "); if(flags&TH_URG)printf("URG "); printf("\b]"); }

// ############## LLM Generated Code ends ##############