// One UDP socket for registration, NAT traversal and the entire DTLS session.
#ifndef P2P_HOST
#include "sys_config.h"
#endif
#if defined(P2P_HOST) || TXW_DIRECT_P2P
#include "p2p_link.h"
#include <string.h>
#ifdef P2P_HOST
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/select.h>
#include <mbedtls/entropy.h>
#define log_status(msg) fprintf(stderr, "P2P: %s\n", msg)
#else
#include "basic_include.h"
#include "osal/time.h"
#include "lwip/sockets.h"
#include "lwip/inet.h"
#define log_status(msg) os_printf("P2P: %s\r\n", msg)
#endif
#include <mbedtls/ssl.h>
#include <mbedtls/md.h>
#include <mbedtls/constant_time.h>
#include <mbedtls/ctr_drbg.h>
#ifdef P2P_VIEWER
#include <mbedtls/ssl_cookie.h>
extern int receive_fragment(const uint8_t *packet, size_t length);
#define ENDPOINT MBEDTLS_SSL_IS_SERVER
#define ROLE 'V'
#else
#define ENDPOINT MBEDTLS_SSL_IS_CLIENT
#define ROLE 'C'
#endif

#define PAYLOAD 1100
#define HEADER 5
#define SESSION_TIMEOUT 8000

struct p2p_link {
    int fd;
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config conf;
    mbedtls_ctr_drbg_context rng;
#ifdef P2P_HOST
    mbedtls_entropy_context entropy;
#endif
#ifdef P2P_VIEWER
    mbedtls_ssl_cookie_ctx cookies;
#endif
    uint32_t started, intermediate, final;
    uint32_t sequence;
    uint8_t packet[HEADER + PAYLOAD];
};

static uint32_t now_ms(void)
{
#ifdef P2P_HOST
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint32_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#else
    return (uint32_t)os_mseconds();
#endif
}

#ifndef P2P_HOST
// Feed the DRBG directly from the TXW82x TRNG.
static int chip_entropy(void *ctx, unsigned char *out, size_t len)
{
    uint32_t previous = sysctrl_get_trng();
    (void)ctx;
    while (len) {
        os_sleep_ms(1);
        uint32_t word = sysctrl_get_trng();
        if (word == previous)
            return -1;
        size_t count = len < sizeof(word) ? len : sizeof(word);
        memcpy(out, &word, count);
        previous = word;
        out += count;
        len -= count;
    }
    return 0;
}
#endif

static void timer_set(void *ctx, uint32_t intermediate, uint32_t final)
{
    struct p2p_link *link = ctx;
    link->started = now_ms();
    link->intermediate = intermediate;
    link->final = final;
}

static int timer_get(void *ctx)
{
    struct p2p_link *link = ctx;
    uint32_t elapsed = now_ms() - link->started;
    if (!link->final)
        return -1;
    if (elapsed >= link->final)
        return 2;
    return elapsed >= link->intermediate;
}

static int readable(int fd, unsigned ms)
{
    fd_set set;
    FD_ZERO(&set);
    FD_SET(fd, &set);
    struct timeval timeout = { ms / 1000, (ms % 1000) * 1000 };
    return select(fd + 1, &set, NULL, NULL, &timeout);
}

static int udp_send(void *ctx, const unsigned char *data, size_t length)
{
    struct p2p_link *link = ctx;
    int sent = send(link->fd, data, length, 0);
    return sent < 0 ? MBEDTLS_ERR_SSL_INTERNAL_ERROR : sent;
}

static int udp_recv(void *ctx, unsigned char *data, size_t capacity)
{
    struct p2p_link *link = ctx;
    int ready = readable(link->fd, 0);
    if (ready == 0)
        return MBEDTLS_ERR_SSL_WANT_READ;
    if (ready < 0)
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    int n = recv(link->fd, data, capacity, 0);
    if (n < 0)
        return MBEDTLS_ERR_SSL_INTERNAL_ERROR;
    // Ignore short NAT-opening probes before the first DTLS flight.
    return n < 13 ? MBEDTLS_ERR_SSL_WANT_READ : n;
}

static int sign_message(const struct p2p_config *config, const uint8_t *msg,
                        size_t length, uint8_t digest[32])
{
    return mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA256),
                           config->registration, 32, msg, length, digest);
}

// The coordinator observes the UDP mapping and signs the peer address
// together with the requesting endpoint's fresh nonce.
static int rendezvous(struct p2p_link *link, const struct p2p_config *config,
                      struct sockaddr_in *peer)
{
    struct sockaddr_in server = {0};
    server.sin_family = AF_INET;
    server.sin_port = htons(config->port);
    server.sin_addr.s_addr = inet_addr(config->server);
    uint8_t request[49] = { ROLE };
    if (mbedtls_ctr_drbg_random(&link->rng, request + 1, 16) ||
        sign_message(config, request, 17, request + 17))
        return -1;

    uint32_t start = now_ms();
    uint32_t last = start - 1000;
    while (now_ms() - start < 30000) {
        if (now_ms() - last >= 1000) {
            last = now_ms();
            if (sendto(link->fd, request, sizeof(request), 0,
                       (struct sockaddr *)&server, sizeof(server)) != sizeof(request))
                return -1;
        }
        int ready = readable(link->fd, 250);
        if (ready < 0)
            return -1;
        if (!ready)
            continue;
        uint8_t reply[56], digest[32];
        struct sockaddr_in source;
        socklen_t size = sizeof(source);
        int n = recvfrom(link->fd, reply, sizeof(reply), 0, (struct sockaddr *)&source, &size);
        if (n != 55 || source.sin_addr.s_addr != server.sin_addr.s_addr ||
            source.sin_port != server.sin_port || memcmp(request, reply, 17) ||
            sign_message(config, reply, 23, digest) || mbedtls_ct_memcmp(digest, reply + 23, 32))
            continue;

        peer->sin_family = AF_INET;
        memcpy(&peer->sin_addr.s_addr, reply + 17, 4);
        memcpy(&peer->sin_port, reply + 21, 2);
        return connect(link->fd, (struct sockaddr *)peer, sizeof(*peer));
    }
    return -1;
}

static int negotiate(struct p2p_link *link, const struct p2p_config *config)
{
    static const int suites[] = { MBEDTLS_TLS_PSK_WITH_AES_128_GCM_SHA256, 0 };
    static const unsigned char identity[] = "txw-camera";
    struct sockaddr_in peer = {0};
    if (rendezvous(link, config, &peer))
        return -1;
    log_status("peer found, opening UDP path");
    if (mbedtls_ssl_config_defaults(&link->conf, ENDPOINT, MBEDTLS_SSL_TRANSPORT_DATAGRAM,
                                    MBEDTLS_SSL_PRESET_DEFAULT))
        return -1;
    mbedtls_ssl_conf_rng(&link->conf, mbedtls_ctr_drbg_random, &link->rng);
    mbedtls_ssl_conf_ciphersuites(&link->conf, suites);
    mbedtls_ssl_conf_handshake_timeout(&link->conf, 500, 4000);
    if (mbedtls_ssl_conf_psk(&link->conf, config->psk, sizeof(config->psk),
                             identity, sizeof(identity) - 1))
        return -1;
#ifdef P2P_VIEWER
    if (mbedtls_ssl_cookie_setup(&link->cookies, mbedtls_ctr_drbg_random, &link->rng))
        return -1;
    mbedtls_ssl_conf_dtls_cookies(&link->conf, mbedtls_ssl_cookie_write,
                                 mbedtls_ssl_cookie_check, &link->cookies);
#endif
    if (mbedtls_ssl_setup(&link->ssl, &link->conf))
        return -1;
    mbedtls_ssl_set_timer_cb(&link->ssl, link, timer_set, timer_get);
    mbedtls_ssl_set_bio(&link->ssl, link, udp_send, udp_recv, NULL);
    mbedtls_ssl_set_mtu(&link->ssl, 1200);
    uint32_t start = now_ms();
    uint32_t last_probe = start - 250;
    int result;
    do {
#ifdef P2P_VIEWER
        if (mbedtls_ssl_set_client_transport_id(&link->ssl, (const unsigned char *)&peer, sizeof(peer)))
            return -1;
#endif
        for (;;) {
            if (now_ms() - last_probe >= 250) {
                send(link->fd, "P", 1, 0);
                last_probe = now_ms();
            }
            result = mbedtls_ssl_handshake(&link->ssl);
            if (now_ms() - start >= 15000)
                return -1;
            if (result != MBEDTLS_ERR_SSL_WANT_READ && result != MBEDTLS_ERR_SSL_WANT_WRITE)
                break;
            if (readable(link->fd, 100) < 0)
                return -1;
        }
#ifdef P2P_VIEWER
        if (result == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED &&
            mbedtls_ssl_session_reset(&link->ssl))
            return -1;
#endif
    } while (result == MBEDTLS_ERR_SSL_HELLO_VERIFY_REQUIRED);
    return result;
}

#ifndef P2P_VIEWER
// Network-order packet sequence followed by start/end flags and NAL bytes.
int p2p_send_nal(struct p2p_link *link, const uint8_t *data, size_t size)
{
    int first = 1;
    while (size) {
        size_t chunk = size > PAYLOAD ? PAYLOAD : size;
        uint32_t seq = htonl(link->sequence++);
        memcpy(link->packet, &seq, 4);
        link->packet[4] = first | (chunk == size ? 2 : 0);
        memcpy(link->packet + HEADER, data, chunk);
        int sent = mbedtls_ssl_write(&link->ssl, link->packet, HEADER + chunk);
        if (sent != (int)(HEADER + chunk))
            return -1;
        first = 0;
        size -= chunk;
        data += chunk;
    }
    return 0;
}
#endif

static int stream_video(struct p2p_link *link)
{
    uint32_t last_rx = now_ms();
    uint32_t last_tx = last_rx - 1000;
    while (now_ms() - last_rx < SESSION_TIMEOUT) {
        if (now_ms() - last_tx >= 1000) {
            if (mbedtls_ssl_write(&link->ssl, (const unsigned char *)"K", 1) != 1)
                return -1;
            last_tx = now_ms();
        }
        int n = mbedtls_ssl_read(&link->ssl, link->packet, sizeof(link->packet));
        if (n > 0) {
            last_rx = now_ms();
#ifdef P2P_VIEWER
            if (n > HEADER && receive_fragment(link->packet, n))
                return -1;
#endif
        } else if (n == MBEDTLS_ERR_SSL_PEER_CLOSE_NOTIFY) {
            return 0;
        } else if (n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE) {
            return n;
        }
#ifdef P2P_VIEWER
        if (n < 0 && readable(link->fd, 50) < 0)
            return -1;
#else
        if (p2p_video_step(link))
            return -1;
#endif
    }
    return -1;
}

int p2p_run(const struct p2p_config *config)
{
    // One viewer per camera. Keep TLS buffers off the LiteOS task stack.
    static struct p2p_link link;
    memset(&link, 0, sizeof(link));
    link.fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (link.fd < 0)
        return -1;
    mbedtls_ssl_init(&link.ssl);
    mbedtls_ssl_config_init(&link.conf);
    mbedtls_ctr_drbg_init(&link.rng);
#ifdef P2P_VIEWER
    mbedtls_ssl_cookie_init(&link.cookies);
#endif
#ifdef P2P_HOST
    mbedtls_entropy_init(&link.entropy);
    int result = mbedtls_ctr_drbg_seed(&link.rng, mbedtls_entropy_func, &link.entropy, NULL, 0);
#else
    int result = mbedtls_ctr_drbg_seed(&link.rng, chip_entropy, NULL, NULL, 0);
#endif
    if (!result)
        result = negotiate(&link, config);
    if (!result) {
        log_status("DTLS connected");
#ifdef P2P_VIEWER
        result = stream_video(&link);
#else
        result = p2p_video_open();
        if (!result) {
            result = stream_video(&link);
            p2p_video_close();
        }
#endif
        mbedtls_ssl_close_notify(&link.ssl);
    }
    mbedtls_ssl_free(&link.ssl);
    mbedtls_ssl_config_free(&link.conf);
#ifdef P2P_VIEWER
    mbedtls_ssl_cookie_free(&link.cookies);
#endif
    mbedtls_ctr_drbg_free(&link.rng);
#ifdef P2P_HOST
    mbedtls_entropy_free(&link.entropy);
#endif
    close(link.fd);
    return result;
}
#endif
