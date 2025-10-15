#include "defs.h"

// ############## LLM Generated Code Begins ##############
// --- Summary Parsers (For Live Sniffing - Phase 2 Spec) ---
void print_payload_summary(const u_char *payload, int len, u_int16_t dport) {
    if (len <= 0) return;

    // ADD THIS BLOCK to identify the protocol based on the destination port
    printf("L7 (Payload): Identified as ");
    switch(dport) {
        case 80: printf("HTTP"); break;
        case 443: printf("HTTPS/TLS"); break;
        case 53: printf("DNS"); break;
        default: printf("Unknown Protocol"); break;
    }
    printf(" on port %d - %d bytes\n", dport, len);
    // END of new block

    printf("  Data (first 64 bytes):\n");
    for (int i = 0; i < len && i < 64; i++) {
        if (i % 16 == 0) printf("    ");
        printf("%02x ", payload[i]);
        if (i % 16 == 15 || i == len - 1) {
            for (int j = 0; j < 15 - (i % 16); j++) printf("   ");
            printf("| ");
            for (int j = i - (i % 16); j <= i; j++) printf("%c", (payload[j]>=32&&payload[j]<=126)?payload[j]:'.');
            printf("\n");
        }
    }
}

void print_udp_summary(const u_char *packet, int l3_header_len) {
    const struct udphdr *udp = (struct udphdr*)(packet + l3_header_len);
    printf("L4 (UDP): Src Port: "); print_port_service(ntohs(udp->uh_sport));
    printf(" | Dst Port: "); print_port_service(ntohs(udp->uh_dport));
    printf(" | Length: %d | Checksum: 0x%04x\n", ntohs(udp->uh_ulen), ntohs(udp->uh_sum));
    int payload_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr);
    
    // UPDATE THIS LINE to pass the destination port
    print_payload_summary(packet + l3_header_len + sizeof(struct udphdr), payload_len, ntohs(udp->uh_dport));
}

void print_tcp_summary(const u_char *packet, int l3_header_len, int total_len) {
    const struct tcphdr *tcp = (struct tcphdr*)(packet + l3_header_len);
    int tcp_header_len = tcp->th_off * 4;
    printf("L4 (TCP): Src Port: "); print_port_service(ntohs(tcp->th_sport));
    printf(" | Dst Port: "); print_port_service(ntohs(tcp->th_dport));
    printf(" | Flags: "); print_tcp_flags_decoded(tcp->th_flags);
    printf("\n  Seq: %u | Ack: %u | Win: %u | Hdr Len: %d bytes\n", ntohl(tcp->th_seq), ntohl(tcp->th_ack), ntohs(tcp->th_win), tcp_header_len);
    int payload_len = total_len - (l3_header_len + tcp_header_len);

    // UPDATE THIS LINE to pass the destination port
    print_payload_summary(packet + l3_header_len + tcp_header_len, payload_len, ntohs(tcp->th_dport));
}

void print_arp_summary(const u_char *packet) {
    const struct ether_arp *arp = (struct ether_arp*)packet;
    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, arp->arp_spa, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, arp->arp_tpa, target_ip, sizeof(target_ip));
    printf("L3 (ARP): Operation: %s (%d) | Sender IP: %s | Target IP: %s\n", (ntohs(arp->ea_hdr.ar_op)==ARPOP_REQUEST)?"Request":"Reply", ntohs(arp->ea_hdr.ar_op), sender_ip, target_ip);
    printf("  Sender MAC: "); print_mac_address(arp->arp_sha);
    printf(" | Target MAC: "); print_mac_address(arp->arp_tha);
    printf("\n  HW Type: %d | Proto Type: 0x%04x | HW Len: %d | Proto Len: %d\n", ntohs(arp->ea_hdr.ar_hrd), ntohs(arp->ea_hdr.ar_pro), arp->ea_hdr.ar_hln, arp->ea_hdr.ar_pln);
}

void print_ipv6_summary(const u_char *packet) {
    const struct ip6_hdr *ip6 = (struct ip6_hdr*)packet;
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(ip6->ip6_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET6, &(ip6->ip6_dst), dst_ip, sizeof(dst_ip));


    uint32_t flow_val = ntohl(ip6->ip6_flow);
    uint8_t traffic_class = (flow_val >> 20) & 0xFF;
    uint32_t flow_label = flow_val & 0xFFFFF;


    printf("L3 (IPv6): Src IP: %s\n  Dst IP: %s\n", src_ip, dst_ip);
    printf("  Next Header: ");
    switch(ip6->ip6_nxt){case IPPROTO_TCP:printf("TCP (%d)", ip6->ip6_nxt);break; case IPPROTO_UDP:printf("UDP (%d)", ip6->ip6_nxt);break; default:printf("Other (%d)", ip6->ip6_nxt);break;}
    printf(" | Hop Limit: %d | Traffic Class: 0x%x | Flow Label: 0x%x | Payload Length: %d\n", ip6->ip6_hlim,traffic_class, flow_label, ntohs(ip6->ip6_plen));

    int l3_header_len = sizeof(struct ip6_hdr);
    switch(ip6->ip6_nxt) {
        case IPPROTO_TCP: print_tcp_summary(packet, l3_header_len, ntohs(ip6->ip6_plen) + l3_header_len); break;
        case IPPROTO_UDP: print_udp_summary(packet, l3_header_len); break;
    }
}

void print_ipv4_summary(const u_char *packet) {
    const struct ip *ip = (struct ip*)packet;
    int ip_header_len = ip->ip_hl * 4;
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip->ip_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip->ip_dst), dst_ip, sizeof(dst_ip));
    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: ", src_ip, dst_ip);
    switch(ip->ip_p){case IPPROTO_TCP:printf("TCP (%d)",ip->ip_p);break; case IPPROTO_UDP:printf("UDP (%d)",ip->ip_p);break; default:printf("Other (%d)",ip->ip_p);break;}
    printf(" | TTL: %d\n", ip->ip_ttl);
    printf("  ID: 0x%x | Total Length: %d | Header Length: %d bytes\n", ntohs(ip->ip_id), ntohs(ip->ip_len), ip_header_len);

    switch(ip->ip_p) {
        case IPPROTO_TCP: print_tcp_summary(packet, ip_header_len, ntohs(ip->ip_len)); break;
        case IPPROTO_UDP: print_udp_summary(packet, ip_header_len); break;
    }
}


// --- Main Packet Dispatcher (for live view) ---
void packet_handler(u_char *args, const struct pcap_pkthdr *header, const u_char *packet) {
    if (packets_stored_count < MAX_PACKETS) {
        stored_packet *sp = &session_packets[packets_stored_count];
        sp->id = packet_id; sp->header = *header;
        sp->packet_data = malloc(header->caplen);
        if (sp->packet_data) { memcpy(sp->packet_data, packet, header->caplen); packets_stored_count++; }
    }
    printf("------------------------------------------------------------------\n");
    printf("Packet #%d | Timestamp: %ld.%06ld | Length: %d bytes\n", packet_id++, header->ts.tv_sec, header->ts.tv_usec, header->len);
    
    int l3_offset = 0;
    u_int16_t ether_type = 0;

    switch (link_layer_type) {
        case DLT_EN10MB:
            if (header->caplen < SIZE_ETHERNET) { printf("Incomplete Ethernet header\n"); return; }
            const struct ether_header *eth = (struct ether_header*) packet;
            ether_type = ntohs(eth->ether_type);
            l3_offset = SIZE_ETHERNET;
            printf("L2 (Ethernet): Dst MAC: "); print_mac_address(eth->ether_dhost);
            printf(" | Src MAC: "); print_mac_address(eth->ether_shost);
            printf(" | EtherType: 0x%04x", ether_type);
            break;
        case DLT_NULL:
            l3_offset = 4;
            if (header->caplen < 4) { printf("Incomplete Loopback header\n"); return; }
            if (*(u_int32_t*)packet == PF_INET) ether_type = ETHERTYPE_IP;
            else if (*(u_int32_t*)packet == PF_INET6) ether_type = ETHERTYPE_IPV6;
            printf("L2 (Loopback):");
            break;
        default: printf("L2 (Unsupported): Datalink type %d\n", link_layer_type); return;
    }

    switch (ether_type) {
        case ETHERTYPE_IP: printf(" (IPv4)\n"); print_ipv4_summary(packet + l3_offset); break;
        case ETHERTYPE_ARP: printf(" (ARP)\n"); print_arp_summary(packet + l3_offset); break;
        case ETHERTYPE_IPV6: printf(" (IPv6)\n"); print_ipv6_summary(packet + l3_offset); break;
        default: printf(" (Unknown)\nL3: Protocol not supported for summary.\n"); break;
    }
}


// --- Core Application Logic ---
void apply_filter(pcap_t* pcap_handle, const char* filter_exp) {
    struct bpf_program fp;
    if (pcap_compile(pcap_handle, &fp, filter_exp, 0, PCAP_NETMASK_UNKNOWN) == -1) { fprintf(stderr, "Filter error: %s\n", pcap_geterr(pcap_handle)); return; }
    if (pcap_setfilter(pcap_handle, &fp) == -1) { fprintf(stderr, "Filter error: %s\n", pcap_geterr(pcap_handle)); return; }
    pcap_freecode(&fp);
    printf("\n[C-Shark] Filter '%s' applied.", filter_exp);
}

void start_sniffing(char *dev, const char *filter_exp) {
    char errbuf[PCAP_ERRBUF_SIZE];
    clear_stored_packets(); 

    handle = pcap_open_live(dev, BUFSIZ, 1, 1000, errbuf);
    if (handle == NULL) { fprintf(stderr, "Device error: %s\n", errbuf); return; }
    
    link_layer_type = pcap_datalink(handle);

    if (filter_exp) apply_filter(handle, filter_exp);
    printf("\n[C-Shark] Sniffing on %s... (Press Ctrl+C to stop)\n\n", dev);

    packet_id = 1;
    pcap_loop(handle, -1, packet_handler, NULL);
    pcap_close(handle);
    handle = NULL;
    session_has_run = 1;
}

char* find_devices() {
    pcap_if_t *alldevs, *dev; char errbuf[PCAP_ERRBUF_SIZE]; int i = 0, choice;
    if (pcap_findalldevs(&alldevs, errbuf) == -1) { fprintf(stderr, "Error: %s\n", errbuf); return NULL; }
    printf("[C-Shark] Available interfaces:\n");
    for (dev = alldevs; dev; dev = dev->next) printf("%d. %s\n", ++i, dev->name);
    if (i==0) { printf("No interfaces found. Run with sudo.\n"); pcap_freealldevs(alldevs); return NULL; }
    while (1) {
        printf("Select an interface (1-%d): ", i);
        if (scanf("%d", &choice) != 1) { pcap_freealldevs(alldevs); return NULL; }
        if (choice >= 1 && choice <= i) break;
        printf("Invalid selection.\n");
    }
    i = 1;
    for (dev = alldevs; dev; dev = dev->next) {
        if (i++ == choice) { char* name = strdup(dev->name); pcap_freealldevs(alldevs); return name; }
    }
    return NULL;
}

int show_main_menu() {
    int option;
    printf("\n[C-Shark] Interface '%s'. What's next?\n", dev_name);
    printf("1. Start Sniffing (All Packets)\n2. Start Sniffing (With Filters)\n3. Inspect Last Session\n4. Exit C-Shark\n");
    printf("Enter choice: ");
    if (scanf("%d", &option) != 1) return EOF_FLAG;
    return option;
}

void clear_stored_packets() { if(packets_stored_count == 0) return; for(int i=0; i<packets_stored_count; i++){free(session_packets[i].packet_data); session_packets[i].packet_data=NULL;} packets_stored_count=0; }
void stop_capture(int signo) { if (handle != NULL) { printf("\n[C-Shark] Stopping capture...\n"); pcap_breakloop(handle); } }

// --- In-Depth Inspection Logic (Phase 5 Spec) ---
void print_full_hex_dump(const u_char *data, int len) {
    printf("\n--- COMPLETE FRAME HEX DUMP (%d bytes) ---\n", len);
    for (int i = 0; i < len; i++) {
        if (i % 16 == 0) printf("  0x%04x: ", i);
        printf("%02x ", data[i]);
        if (i % 16 == 15 || i == len - 1) {
            for (int j = 0; j < 15 - (i % 16); j++) printf("   ");
            printf("| ");
            for (int j = i - (i % 16); j <= i; j++) printf("%c", (data[j]>=32&&data[j]<=126)?data[j]:'.');
            printf("\n");
        }
    }
}

void print_udp_detailed(const u_char *packet, int offset) {
    const struct udphdr *udp = (struct udphdr*)(packet);
    printf("\n\n--- UDP HEADER (Layer 4) ---\n");
    printf("  Source Port: %u (Bytes %d-%d)\n    Hex: ", ntohs(udp->uh_sport), offset, offset+1); print_hex_bytes((const u_char*)udp, 2);
    printf("\n  Destination Port: %u (Bytes %d-%d)\n    Hex: ", ntohs(udp->uh_dport), offset+2, offset+3); print_hex_bytes((const u_char*)udp+2, 2);
    printf("\n  Length: %u (Bytes %d-%d)\n    Hex: ", ntohs(udp->uh_ulen), offset+4, offset+5); print_hex_bytes((const u_char*)udp+4, 2);
    printf("\n  Checksum: 0x%04x (Bytes %d-%d)\n    Hex: ", ntohs(udp->uh_sum), offset+6, offset+7); print_hex_bytes((const u_char*)udp+6, 2);
    
    int payload_len = ntohs(udp->uh_ulen) - sizeof(struct udphdr);
    if(payload_len > 0) {
        printf("\n\n--- APPLICATION DATA (Layer 7) ---\n");
        printf("  Payload Length: %d bytes\n", payload_len);
        // Correct call inside print_udp_summary
        // print_payload_summary(packet + l3_header_len + sizeof(struct udphdr), payload_len, ntohs(udp->uh_dport));
        print_payload_summary(packet + sizeof(struct udphdr), payload_len,ntohs(udp->uh_dport));
    }
}


void print_tcp_detailed(const u_char *packet, int offset, int l3_header_len, int total_len) {
    const struct tcphdr *tcp = (struct tcphdr*)(packet);
    int tcp_header_len = tcp->th_off * 4;

    // --- New variables for detailed fields ---
    uint8_t flag_urg = (tcp->th_flags >> 5) & 1;
    uint8_t flag_ack = (tcp->th_flags >> 4) & 1;
    uint8_t flag_psh = (tcp->th_flags >> 3) & 1;
    uint8_t flag_rst = (tcp->th_flags >> 2) & 1;
    uint8_t flag_syn = (tcp->th_flags >> 1) & 1;
    uint8_t flag_fin = tcp->th_flags & 1;

    printf("\n\n--- TCP HEADER (Layer 4) ---\n");
    printf("  Source Port: %u (Bytes %d-%d)\n    Hex: ", ntohs(tcp->th_sport), offset, offset+1); print_hex_bytes((const u_char*)tcp+0, 2);
    printf("\n  Destination Port: %u (Bytes %d-%d)\n    Hex: ", ntohs(tcp->th_dport), offset+2, offset+3); print_hex_bytes((const u_char*)tcp+2, 2);
    printf("\n  Sequence Number: %u (Bytes %d-%d)\n    Hex: ", ntohl(tcp->th_seq), offset+4, offset+7); print_hex_bytes((const u_char*)tcp+4, 4);
    printf("\n  Acknowledgment: %u (Bytes %d-%d)\n    Hex: ", ntohl(tcp->th_ack), offset+8, offset+11); print_hex_bytes((const u_char*)tcp+8, 4);
    printf("\n  Header Length: %d bytes (Byte %d)\n    Hex: ", tcp_header_len, offset+12); print_hex_bytes((const u_char*)tcp+12, 1);
    printf("\n  Flags: 0x%02x (Byte %d)\n", tcp->th_flags, offset+13);
    printf("    URG:%d ACK:%d PSH:%d RST:%d SYN:%d FIN:%d\n", flag_urg, flag_ack, flag_psh, flag_rst, flag_syn, flag_fin);
    printf("  Window Size: %u (Bytes %d-%d)\n    Hex: ", ntohs(tcp->th_win), offset+14, offset+15); print_hex_bytes((const u_char*)tcp+14, 2);
    printf("\n  Checksum: 0x%04x (Bytes %d-%d)\n    Hex: ", ntohs(tcp->th_sum), offset+16, offset+17); print_hex_bytes((const u_char*)tcp+16, 2);
    printf("\n  Urgent Pointer: %u (Bytes %d-%d)\n    Hex: ", ntohs(tcp->th_urp), offset+18, offset+19); print_hex_bytes((const u_char*)tcp+18, 2);

    if (tcp_header_len > 20) {
        int options_len = tcp_header_len - 20;
        printf("\n  TCP Options: %d bytes (Bytes %d-%d)\n    Hex: ", options_len, offset+20, offset+19+options_len);
        print_hex_bytes((const u_char*)tcp+20, options_len);
    }

    const u_char *payload = packet + tcp_header_len;
    int payload_len = total_len - (l3_header_len + tcp_header_len);
    if (payload_len > 0) {
        printf("\n\n--- APPLICATION DATA (Layer 7) ---\n");
        printf("  Payload Length: %d bytes\n", payload_len);
        printf("  Protocol: ");
        u_int16_t dport = ntohs(tcp->th_dport);
        switch(dport) {
            case 80: printf("HTTP"); break;
            case 443: printf("HTTPS/TLS"); break;
            case 53: printf("DNS"); break;
            default: printf("Unknown/Custom"); break;
        }
        printf(" (Port %u)\n", dport);

        print_payload_summary(payload, payload_len, dport); // Re-use the hex dump part of the summary function
    }
}

void print_arp_detailed(const u_char *packet, int offset) {
    const struct ether_arp *arp = (struct ether_arp*)packet;
    char sender_ip[INET_ADDRSTRLEN], target_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, arp->arp_spa, sender_ip, sizeof(sender_ip));
    inet_ntop(AF_INET, arp->arp_tpa, target_ip, sizeof(target_ip));
    printf("\n\n--- ARP HEADER (Layer 3) ---\n");
    printf("  Hardware Type: %s (%u) (Bytes %d-%d)\n", (ntohs(arp->ea_hdr.ar_hrd) == ARPHRD_ETHER) ? "Ethernet" : "Unknown", ntohs(arp->ea_hdr.ar_hrd), offset, offset+1);
    printf("  Protocol Type: 0x%04x (IPv4) (Bytes %d-%d)\n", ntohs(arp->ea_hdr.ar_pro), offset+2, offset+3);
    printf("  Hardware Addr Len: %u (Byte %d)\n", arp->ea_hdr.ar_hln, offset+4);
    printf("  Protocol Addr Len: %u (Byte %d)\n", arp->ea_hdr.ar_pln, offset+5);
    printf("  Operation: %s (%d) (Bytes %d-%d)\n", (ntohs(arp->ea_hdr.ar_op)==ARPOP_REQUEST)?"Request":"Reply", ntohs(arp->ea_hdr.ar_op), offset+6, offset+7);
    printf("  Sender MAC: "); print_mac_address(arp->arp_sha); printf(" (Bytes %d-%d)\n", offset+8, offset+13);
    printf("  Sender IP: %s (Bytes %d-%d)\n", sender_ip, offset+14, offset+17);
    printf("  Target MAC: "); print_mac_address(arp->arp_tha); printf(" (Bytes %d-%d)\n", offset+18, offset+23);
    printf("  Target IP: %s (Bytes %d-%d)\n", target_ip, offset+24, offset+27);
}

void print_ipv6_detailed(const u_char *packet, int offset) {
    const struct ip6_hdr *ip6 = (struct ip6_hdr*)packet;
    char src_ip[INET6_ADDRSTRLEN], dst_ip[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, &(ip6->ip6_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET6, &(ip6->ip6_dst), dst_ip, sizeof(dst_ip));
    printf("\n\n--- IPV6 HEADER (Layer 3) ---\n");
    printf("  Source IP: %s\n", src_ip);
    printf("  Destination IP: %s\n", dst_ip);
    printf("  Payload Length: %u\n", ntohs(ip6->ip6_plen));
    printf("  Next Header: %u ", ip6->ip6_nxt);
    switch(ip6->ip6_nxt){case IPPROTO_TCP:printf("(TCP)");break; case IPPROTO_UDP:printf("(UDP)");break; default:printf("(Other)");break;}
    printf("\n  Hop Limit: %u\n", ip6->ip6_hlim);

    int l3_header_len = sizeof(struct ip6_hdr);
    switch(ip6->ip6_nxt) {
        case IPPROTO_TCP: print_tcp_detailed(packet + l3_header_len, offset + l3_header_len, l3_header_len, ntohs(ip6->ip6_plen) + l3_header_len); break;
        case IPPROTO_UDP: print_udp_detailed(packet + l3_header_len, offset + l3_header_len); break;
    }
}


void print_ipv4_detailed(const u_char *packet, int offset) {
    const struct ip *ip = (struct ip*)packet;
    int ip_header_len = ip->ip_hl * 4;
    char src_ip[INET_ADDRSTRLEN], dst_ip[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip->ip_src), src_ip, sizeof(src_ip));
    inet_ntop(AF_INET, &(ip->ip_dst), dst_ip, sizeof(dst_ip));

    uint16_t flags_and_offset = ntohs(ip->ip_off);
    uint8_t flag_rf = (flags_and_offset >> 15) & 1;
    uint8_t flag_df = (flags_and_offset >> 14) & 1;
    uint8_t flag_mf = (flags_and_offset >> 13) & 1;
    // ADDED: Fragment Offset calculation
    uint16_t fragment_offset = flags_and_offset & 0x1FFF;

    printf("\n\n--- IPV4 HEADER (Layer 3) ---\n");
    printf("  Version: %d (4-bit field in byte %d)\n", ip->ip_v, offset);
    printf("  Header Length: %d bytes (%d * 4) (4-bit field in byte %d)\n", ip_header_len, ip->ip_hl, offset);
    // ADDED: Hex for the Version/IHL byte
    printf("    Hex: %02X\n", *((const u_char*)ip));
    printf("  Type of Service: 0x%02x (Byte %d)\n", ip->ip_tos, offset+1);
    printf("  Total Length: %d bytes (Bytes %d-%d)\n    Hex: ", ntohs(ip->ip_len), offset+2, offset+3); print_hex_bytes((const u_char*)ip+2, 2);
    printf("\n  Identification: 0x%04x (Bytes %d-%d)\n    Hex: ", ntohs(ip->ip_id), offset+4, offset+5); print_hex_bytes((const u_char*)ip+4, 2);
    printf("\n  Flags: 0x%04x (Bytes %d-%d)\n", flags_and_offset, offset+6, offset+7);
    printf("    Reserved: %d, Don't Fragment: %d, More Fragments: %d\n", flag_rf, flag_df, flag_mf);
    // ADDED: Fragment Offset display
    printf("  Fragment Offset: %u\n", fragment_offset);
    printf("  Time to Live: %d (Byte %d)\n", ip->ip_ttl, offset+8);
    printf("  Protocol: %d ", ip->ip_p); switch(ip->ip_p){case IPPROTO_TCP:printf("(TCP)");break; case IPPROTO_UDP:printf("(UDP)");break; default:printf("(Other)");break;} printf(" (Byte %d)\n", offset+9);
    printf("  Header Checksum: 0x%04x (Bytes %d-%d)\n    Hex: ", ntohs(ip->ip_sum), offset+10, offset+11); print_hex_bytes((const u_char*)ip+10, 2);
    printf("\n  Source IP: %s (Bytes %d-%d)\n    Hex: ", src_ip, offset+12, offset+15); print_hex_bytes((const u_char*)ip+12, 4);
    printf("\n  Destination IP: %s (Bytes %d-%d)\n    Hex: ", dst_ip, offset+16, offset+19); print_hex_bytes((const u_char*)ip+16, 4);

    switch(ip->ip_p) {
        case IPPROTO_TCP: print_tcp_detailed(packet + ip_header_len, offset + ip_header_len, ip_header_len, ntohs(ip->ip_len)); break;
        case IPPROTO_UDP: print_udp_detailed(packet + ip_header_len, offset + ip_header_len); break;
    }
}

void analyze_packet_in_depth(const stored_packet *sp) {
    printf("\n\n\n--- C-SHARK DETAILED PACKET ANALYSIS ---\n");
    printf("\n--- PACKET SUMMARY ---\n");
    printf("  Packet ID: %d\n  Timestamp: %ld.%06ld\n  Frame Length: %d bytes\n  Captured: %d bytes\n", sp->id, sp->header.ts.tv_sec, sp->header.ts.tv_usec, sp->header.len, sp->header.caplen);

    const struct ether_header *eth = (struct ether_header*)sp->packet_data;
    u_int16_t ether_type = ntohs(eth->ether_type);

    printf("\n\n--- ETHERNET II FRAME (Layer 2) ---\n");
    printf("  Destination MAC: "); print_mac_address(eth->ether_dhost); printf(" (Bytes 0-5)\n    Hex: "); print_hex_bytes(eth->ether_dhost, 6);
    printf("\n  Source MAC: "); print_mac_address(eth->ether_shost); printf(" (Bytes 6-11)\n    Hex: "); print_hex_bytes(eth->ether_shost, 6);
    printf("\n  EtherType: 0x%04x ", ether_type);

    // ADDED: Explicit Hex for EtherType
    printf("\n    Hex: "); print_hex_bytes((const u_char*)eth + 12, 2);

    switch(ether_type){
        case ETHERTYPE_IP: printf("(IPv4) (Bytes 12-13)\n"); print_ipv4_detailed(sp->packet_data+SIZE_ETHERNET, SIZE_ETHERNET); break;
        case ETHERTYPE_IPV6: printf("(IPv6) (Bytes 12-13)\n"); print_ipv6_detailed(sp->packet_data+SIZE_ETHERNET, SIZE_ETHERNET); break;
        case ETHERTYPE_ARP: printf("(ARP) (Bytes 12-13)\n"); print_arp_detailed(sp->packet_data+SIZE_ETHERNET, SIZE_ETHERNET); break;
        default: printf("(Unknown) (Bytes 12-13)\n"); break;
    }

    print_full_hex_dump(sp->packet_data, sp->header.caplen);
    printf("\n--- END OF PACKET ANALYSIS ---\n");
}

void inspect_session() {
    if (!session_has_run) { printf("\nNo session has been run yet. Please start sniffing first.\n"); return; }
    if (packets_stored_count == 0) { printf("\nNo packets were captured in the last session.\n"); return; }
    printf("\n--- Summary of Last Session (%d packets) ---\n", packets_stored_count);
    for (int i=0; i < packets_stored_count; i++) {
        const stored_packet *sp = &session_packets[i];
        printf("ID: %-4d | Len: %-5d | ", sp->id, sp->header.len);
        // Note: Summary assumes Ethernet for protocol identification. A more robust summary
        // would need to check the link layer type for each packet if it could vary mid-session.
        const struct ether_header *eth = (struct ether_header*)sp->packet_data;
        if(ntohs(eth->ether_type) == ETHERTYPE_IP) {
            const struct ip *ip = (struct ip*)(sp->packet_data + SIZE_ETHERNET);
            char s[INET_ADDRSTRLEN], d[INET_ADDRSTRLEN];
            inet_ntop(AF_INET,&(ip->ip_src),s,sizeof(s)); inet_ntop(AF_INET,&(ip->ip_dst),d,sizeof(d));
            printf("IPv4 | %s -> %s", s, d);
        } else if (ntohs(eth->ether_type) == ETHERTYPE_ARP) {
            printf("ARP");
        } else if (ntohs(eth->ether_type) == ETHERTYPE_IPV6) {
            printf("IPv6");
        } else { printf("Other"); }
        printf("\n");
    }
    
    int choice;
    while(1) {
        printf("\nEnter Packet ID to inspect (or 0 to return): ");
        if(scanf("%d", &choice) != 1) { printf("\nExiting C-Shark.\n"); clear_stored_packets(); free(dev_name); exit(0); }
        if(choice == 0) return;
        int found = 0;
        for(int i=0; i<packets_stored_count; i++) {
            if(session_packets[i].id == choice) { analyze_packet_in_depth(&session_packets[i]); found = 1; break; }
        }
        if(!found) printf("Packet ID %d not found.", choice);
    }
}

// --- Main Function ---
int main(int argc, char *argv[]) {
    signal(SIGINT, stop_capture);
    printf("[C-Shark] The Command-Line Packet Predator\n========================================\n");
    
    dev_name = find_devices();
    if (dev_name == NULL) { printf("\nExiting C-Shark.\n"); return 1; }

    while (1) {
        int choice = show_main_menu();
        if (choice == EOF_FLAG || choice == 4) break;

        switch(choice) {
            case 1: start_sniffing(dev_name, NULL); break;
            case 2: {
                int f_choice;
                printf("\n--- Apply Filter ---\n1. HTTP\n2. HTTPS\n3. DNS\n4. ARP\n5. TCP\n6. UDP\nChoose a filter: ");
                if(scanf("%d", &f_choice) == 1) {
                    const char *filters[] = {"tcp port 80", "tcp port 443", "udp port 53", "arp", "tcp", "udp"};
                    if(f_choice >= 1 && f_choice <= 6) start_sniffing(dev_name, filters[f_choice-1]);
                    else printf("Invalid filter.\n");
                } else { while(getchar()!='\n'); }
                break;
            }
            case 3: inspect_session(); break;
            default: printf("Invalid option.\n"); while(getchar()!='\n'); break;
        }
    }

    printf("\nExiting C-Shark.\n");
    clear_stored_packets();
    free(dev_name);
    return 0;
}

// ############## LLM Generated Code ends ##############