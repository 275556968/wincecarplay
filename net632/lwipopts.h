#define NO_SYS 1
#define LWIP_SOCKET 0
#define LWIP_NETCONN 0
#define LWIP_IPV4 0
#define LWIP_IPV6 1
#define LWIP_ETHERNET 1
#define LWIP_ARP 0
#define LWIP_ICMP 0
#define LWIP_UDP 1
#define LWIP_RAW 0
#define LWIP_DHCP 0
#define LWIP_IPV6_FRAG 0
#define LWIP_IPV6_REASS 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_STATS 0
#define LWIP_TCP 1
#define MEM_ALIGNMENT 4
#ifdef NET690
#undef LWIP_IPV6_FRAG
#undef LWIP_IPV6_REASS
#define LWIP_IPV6_FRAG 1
#define LWIP_IPV6_REASS 1
#define MEM_SIZE 262144
#define PBUF_POOL_SIZE 96
#define TCP_MSS 1440
#define TCP_WND 32768
#elif defined(NET689)
#undef LWIP_IPV6_FRAG
#undef LWIP_IPV6_REASS
#define LWIP_IPV6_FRAG 1
#define LWIP_IPV6_REASS 1
#define MEM_SIZE 262144
#define PBUF_POOL_SIZE 96
#define TCP_MSS 1440
#define TCP_WND 24576
#elif defined(NET680)
#undef LWIP_IPV6_FRAG
#undef LWIP_IPV6_REASS
#define LWIP_IPV6_FRAG 1
#define LWIP_IPV6_REASS 1
#define MEM_SIZE 262144
#define PBUF_POOL_SIZE 96
#define TCP_MSS 1440
#define TCP_WND 49152
#elif defined(NET673)
#undef LWIP_IPV6_FRAG
#undef LWIP_IPV6_REASS
#define LWIP_IPV6_FRAG 1
#define LWIP_IPV6_REASS 1
#define MEM_SIZE 131072
#define PBUF_POOL_SIZE 32
#define TCP_MSS 1440
#define TCP_WND 16384
#else
#define MEM_SIZE 65536
#define TCP_MSS 1220
#define TCP_WND 4880
#endif
#define LWIP_SINGLE_NETIF 1
#define LWIP_NETIF_HOSTNAME 0
#define SYS_LIGHTWEIGHT_PROT 0
#ifdef NET642
/* 6.41's 8-probe cache still retired before the phone's 34.9 s NA. Keep one
   link-local INCOMPLETE/DELAY/PROBE entry alive through the 45 s window. */
#define LWIP_ND6_MAX_MULTICAST_SOLICIT 32
#define LWIP_ND6_MAX_UNICAST_SOLICIT 32
#elif defined(NET641)
#define LWIP_ND6_MAX_MULTICAST_SOLICIT 8
#define LWIP_ND6_MAX_UNICAST_SOLICIT 12
#endif
#ifdef NET673
#define TCP_SND_BUF 32768
#define TCP_SND_QUEUELEN 64
#define MEMP_NUM_TCP_SEG 64
#elif defined(NET669)
#define TCP_SND_BUF (8 * TCP_MSS)
#define TCP_SND_QUEUELEN 32
#define MEMP_NUM_TCP_SEG 32
#endif
#ifdef NET680
#define MEMP_NUM_TCP_PCB 12
#define MEMP_NUM_TCP_PCB_LISTEN 8
#elif defined(NET670)
#define MEMP_NUM_TCP_PCB 8
#define MEMP_NUM_TCP_PCB_LISTEN 8
#endif
#ifdef NET683
/* NTP 7002 + audio 100 data/ctrl (7004/7005) + audio 101 data/ctrl (7006/7007) = 5 PCBs. */
#define MEMP_NUM_UDP_PCB 8
#endif
