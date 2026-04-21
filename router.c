#include "protocols.h"
#include "queue.h"
#include "lib.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>

#define IPV4_TYPE 0x0800
#define ARP_TYPE  0x0806

struct pending_packet {
	char buf[MAX_PACKET_LEN];
	size_t len;
	struct route_table_entry route;
};

queue packet_queue;

struct route_table_entry *rtable;
int rtable_len;

struct arp_table_entry *arp_table;
int arp_table_len;

struct route_table_entry *get_best_route(uint32_t ip_dest) {
    int left = 0;
    int right = rtable_len - 1;
    struct route_table_entry *best_route = NULL;

	// Finding the lpm using bsearch
    while (left <= right) {
        int mid = (left + right) / 2;

		// Presented in the lab: https://gitlab.cs.pub.ro/pcom/labs/-/blob/main/src/lab4/lpm.md?ref_type=heads
        if (ntohl(ip_dest & rtable[mid].mask) == ntohl(rtable[mid].prefix)) {
            if (best_route == NULL || ntohl(rtable[mid].mask) > ntohl(best_route->mask)) {
                best_route = &rtable[mid];
                left = mid + 1;
            }
        } else {
            if (ntohl(ip_dest) < ntohl(rtable[mid].prefix))
                right = mid - 1;
            else
                left = mid + 1;
        }
    }

    return best_route;
}

struct arp_table_entry *get_mac_entry(uint32_t given_ip) {
    for (int i = 0; i < arp_table_len; i++)
        if (arp_table[i].ip == given_ip)
            return &arp_table[i];

    return NULL;
}

int cmp(struct route_table_entry a, struct route_table_entry b) {
    uint32_t pref_a = ntohl(a.prefix);
    uint32_t pref_b = ntohl(b.prefix);

	// Sort ascending by prefix
    if (pref_a < pref_b)
        return 1;

    if (pref_a > pref_b)
        return 0;

    uint32_t mask_a = ntohl(a.mask);
    uint32_t mask_b = ntohl(b.mask);

	// Sort descending by mask
    if (mask_a <= mask_b)
        return 1;
    else
        return 0;
}

// https://www.geeksforgeeks.org/c/c-program-for-merge-sort/
void merge(struct route_table_entry arr[], int left, int mid, int right) {
    int n1 = mid - left + 1;
    int n2 = right - mid;

    struct route_table_entry *L = malloc(n1 * sizeof(struct route_table_entry));
    struct route_table_entry *R = malloc(n2 * sizeof(struct route_table_entry));

    for (int i = 0; i < n1; i++)
        L[i] = arr[left + i];

    for (int j = 0; j < n2; j++)
        R[j] = arr[mid + j + 1];

    int i = 0, j = 0, k = left;

    while (i < n1 && j < n2)
        if (cmp(L[i], R[j]))
            arr[k++] = L[i++];
        else
            arr[k++] = R[j++];

    while (i < n1)
        arr[k++] = L[i++];

    while (j < n2)
        arr[k++] = R[j++];

    free(L);
    free(R);
}

void merge_sort(struct route_table_entry arr[], int left, int right) {
    if (left < right) {
        int mid = left + (right - left) / 2;
        merge_sort(arr, left, mid);
        merge_sort(arr, mid + 1, right);
        merge(arr, left, mid, right);
    }
}

void send_icmp_error(uint8_t type, uint8_t code, char *old_buff, int interface, uint32_t router_ip) {
    char buf[MAX_PACKET_LEN];

    memset(buf, 0, MAX_PACKET_LEN);

    // Old data
    struct ether_hdr *old_eth_hdr = (struct ether_hdr *) old_buff;
    struct ip_hdr *old_ip_hdr = (struct ip_hdr *) (old_buff + sizeof(struct ether_hdr));

    // New packet
    struct ether_hdr *new_eth_hdr = (struct ether_hdr *) buf;
    struct ip_hdr *new_ip_hdr = (struct ip_hdr *) (buf + sizeof(struct ether_hdr));
    struct icmp_hdr *new_icmp_hdr = (struct icmp_hdr *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));

    // Reverse mac
    new_eth_hdr->ethr_type = htons(IPV4_TYPE);
    memcpy(new_eth_hdr->ethr_shost, old_eth_hdr->ethr_dhost, 6);
    memcpy(new_eth_hdr->ethr_dhost, old_eth_hdr->ethr_shost, 6);

    // New ip header (tos, frag etc are 0 from memset)
    new_ip_hdr->ver = 4;
	new_ip_hdr->ihl = 5;
	new_ip_hdr->tot_len = htons(sizeof(struct ip_hdr) + sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8);
    new_ip_hdr->id = htons(4);
	new_ip_hdr->ttl = 64;
    new_ip_hdr->proto = 1;
	new_ip_hdr->source_addr = router_ip;
    new_ip_hdr->dest_addr = old_ip_hdr->source_addr;
	new_ip_hdr->checksum = htons(checksum((uint16_t *)new_ip_hdr, sizeof(struct ip_hdr)));

    // New icmp header
    new_icmp_hdr->mcode = code;
    new_icmp_hdr->mtype = type;

    // Copy old_ip + first 8 bytes of payload
    void *payload_ptr = (void *) (buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr) + sizeof(struct icmp_hdr));
    memcpy(payload_ptr, old_ip_hdr, sizeof(struct ip_hdr) + 8);

    int icmp_total_len = sizeof(struct icmp_hdr) + sizeof(struct ip_hdr) + 8;
    new_icmp_hdr->check = htons(checksum((uint16_t *)new_icmp_hdr, icmp_total_len));

    size_t send_len = sizeof(struct ether_hdr) + ntohs(new_ip_hdr->tot_len);
    send_to_link(send_len, buf, interface);
}

int main(int argc, char *argv[]) {
    char buf[MAX_PACKET_LEN];

    // Do not modify this line
    init(argv + 2, argc - 2);

    rtable = malloc(sizeof(struct route_table_entry) * 80001);
    DIE(rtable == NULL, "rtable memory");

    arp_table = malloc(sizeof(struct arp_table_entry) * 101);
    DIE(arp_table == NULL, "arp_table memory");

    rtable_len = read_rtable(argv[1], rtable);
    packet_queue = create_queue();
    arp_table_len = 0;

    merge_sort(rtable, 0, rtable_len - 1);

    while (1) {
        size_t interface;
        size_t len;

        interface = recv_from_any_link(buf, &len);
        DIE(interface < 0, "recv_from_any_links");

        struct ether_hdr *eth_hdr = (struct ether_hdr *) buf;

        // Check if ether_type is ipv4
        if (eth_hdr->ethr_type == htons(IPV4_TYPE)) {
            struct ip_hdr *ip_hdr = (struct ip_hdr *)(buf + sizeof(struct ether_hdr));
            uint32_t router_ip = inet_addr(get_interface_ip(interface));

            // Icmp echo reply
            if (ip_hdr->dest_addr == router_ip) {
                if (ip_hdr->proto == 1) {
                    struct icmp_hdr *icmp_hdr = (struct icmp_hdr *)(buf + sizeof(struct ether_hdr) + sizeof(struct ip_hdr));
                    // If echo req (type 8) -> echo reply (type 0)
                    if (icmp_hdr->mtype == 8) {
                        icmp_hdr->mtype = 0;
                        icmp_hdr->check = 0;
                        size_t icmp_len = ntohs(ip_hdr->tot_len) - sizeof(struct ip_hdr);
                        icmp_hdr->check = htons(checksum((uint16_t *)icmp_hdr, icmp_len));

                        // Reverse ip
                        uint32_t aux_ip = ip_hdr->source_addr;
                        ip_hdr->source_addr = ip_hdr->dest_addr;
                        ip_hdr->dest_addr = aux_ip;

                        ip_hdr->ttl = 64;
                        ip_hdr->checksum = 0;
                        ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));

                        // Reverse mac
                        uint8_t aux_mac[6];
                        memcpy(aux_mac, eth_hdr->ethr_shost, 6);
                        memcpy(eth_hdr->ethr_shost, eth_hdr->ethr_dhost, 6);
                        memcpy(eth_hdr->ethr_dhost, aux_mac, 6);

                        send_to_link(len, buf, interface);
                    }
                }
                continue;
            }

            uint16_t received_csum = ip_hdr->checksum;
            ip_hdr->checksum = 0;
            if (htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr))) != received_csum)
                continue;

            // Icmp time exceeded
            if (ip_hdr->ttl <= 1) {
                send_icmp_error(11, 0, buf, interface, router_ip);
                continue;
            }

            ip_hdr->ttl = ip_hdr->ttl - 1;
            ip_hdr->checksum = htons(checksum((uint16_t *)ip_hdr, sizeof(struct ip_hdr)));

            struct route_table_entry *route = get_best_route(ip_hdr->dest_addr);

            // Icmp dest unreachable
            if (route == NULL) {
                send_icmp_error(3, 0, buf, interface, router_ip);
                continue;
            }

            struct arp_table_entry *arp_entry = get_mac_entry(route->next_hop);

            if (arp_entry == NULL) {
                // Mac unknown, enqueue the packet for later
                struct pending_packet *pkt = malloc(sizeof(struct pending_packet));
                memcpy(pkt->buf, buf, len);
                pkt->len = len;
                pkt->route = *route;
                queue_enq(packet_queue, pkt);

                // Broadcast an arp request to find the target MAC
                char arp_req_buf[MAX_PACKET_LEN];
                memset(arp_req_buf, 0, MAX_PACKET_LEN);

                struct ether_hdr *req_eth = (struct ether_hdr *) arp_req_buf;
                struct arp_hdr *req_arp = (struct arp_hdr *) (arp_req_buf + sizeof(struct ether_hdr));

                uint8_t src_mac[6];
                get_interface_mac(route->interface, src_mac);
                uint32_t src_ip = inet_addr(get_interface_ip(route->interface));

                req_eth->ethr_type = htons(ARP_TYPE);
                memcpy(req_eth->ethr_shost, src_mac, 6);
                memset(req_eth->ethr_dhost, 0xff, 6);

                req_arp->tprotoa = route->next_hop;
                memset(req_arp->thwa, 0, 6);
                req_arp->sprotoa = src_ip;
                memcpy(req_arp->shwa, src_mac, 6);
                req_arp->opcode = htons(1);
                req_arp->proto_len = 4;
                req_arp->hw_len = 6;
                req_arp->proto_type = htons(IPV4_TYPE);
                req_arp->hw_type = htons(1);

                send_to_link(sizeof(struct ether_hdr) + sizeof(struct arp_hdr), arp_req_buf, route->interface);
                continue;
            }

            memcpy(eth_hdr->ethr_dhost, arp_entry->mac, 6);
            get_interface_mac(route->interface, eth_hdr->ethr_shost);
            send_to_link(len, buf, route->interface);

        } else if (eth_hdr->ethr_type == htons(ARP_TYPE)) {
            struct arp_hdr *arp_hdr = (struct arp_hdr *)(buf + sizeof(struct ether_hdr));
            uint32_t router_ip = inet_addr(get_interface_ip(interface));

            if (arp_hdr->tprotoa != router_ip)
                continue;

            if (ntohs(arp_hdr->opcode) == 1) {
                // Reply to the arp request with my mac
                uint8_t src_mac[6];
                get_interface_mac(interface, src_mac);

                memcpy(eth_hdr->ethr_dhost, eth_hdr->ethr_shost, 6);
                memcpy(eth_hdr->ethr_shost, src_mac, 6);

                uint32_t target_ip = arp_hdr->sprotoa;
                arp_hdr->sprotoa = router_ip;
                arp_hdr->tprotoa = target_ip;

                memcpy(arp_hdr->thwa, arp_hdr->shwa, 6);
                memcpy(arp_hdr->shwa, src_mac, 6);
                arp_hdr->opcode = htons(2);

                send_to_link(len, buf, interface);

            } else if (ntohs(arp_hdr->opcode) == 2) {
				// Save the new mac adress
                arp_table[arp_table_len].ip = arp_hdr->sprotoa;
				memcpy(arp_table[arp_table_len].mac, arp_hdr->shwa, 6);
				arp_table_len++;

				int total = 0;
				struct pending_packet *waiting[512];

				// Extract all waiting packets
				while (queue_empty(packet_queue) == 0)
					waiting[total++] = queue_deq(packet_queue);

				// Check which packets can be sent now
				for (int i = 0; i < total; i++) {
					struct pending_packet *p = waiting[i];

					if (p->route.next_hop != arp_hdr->sprotoa) {
						queue_enq(packet_queue, p); // Put it back
						continue;
					}

					// Mac matches, update header and send
					struct ether_hdr *peth = (struct ether_hdr *)p->buf;
					memcpy(peth->ethr_dhost, arp_hdr->shwa, 6);
					get_interface_mac(p->route.interface, peth->ethr_shost);

					send_to_link(p->len, p->buf, p->route.interface);

					free(p);
				}
			}
    	}
	}

    free(rtable);
    free(arp_table);

    return 0;
}
