#ifndef TXW_P2P_LINK_H
#define TXW_P2P_LINK_H

#include <stddef.h>
#include <stdint.h>

struct p2p_link;
struct p2p_config {
    const char *server;
    uint16_t port;
    uint8_t registration[32];
    uint8_t psk[32];
};

int p2p_run(const struct p2p_config *config);
int p2p_send_nal(struct p2p_link *link, const uint8_t *data, size_t size);
int p2p_video_open(void);
int p2p_video_step(struct p2p_link *link);
void p2p_video_close(void);

#endif
