// Write complete Annex B NAL units to stdout for a local decoder.
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "p2p_link.h"

static uint8_t nal[1024 * 1024];
static size_t used;
static uint32_t expected;
static int synchronized_video;

int receive_fragment(const uint8_t *packet, size_t length)
{
    uint32_t seq;
    memcpy(&seq, packet, 4);
    seq = ntohl(seq);
    int first = packet[4] & 1;
    int last = packet[4] & 2;
    if (seq != expected || (first && used)) {
        used = 0;
        synchronized_video = 0;
    }
    expected = seq + 1;
    if ((!first && !used) || length - 5 > sizeof(nal) - used) {
        used = 0;
        synchronized_video = 0;
        return 0;
    }
    memcpy(nal + used, packet + 5, length - 5);
    used += length - 5;
    if (last) {
        if ((nal[0] & 31) == 7) // SPS starts a fresh keyframe group.
            synchronized_video = 1;
        if (synchronized_video) {
            if (fwrite("\0\0\0\1", 1, 4, stdout) != 4 ||
                fwrite(nal, 1, used, stdout) != used || fflush(stdout))
                return -1;
        }
        used = 0;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: viewer SERVER_IPV4 PORT viewer.p2p-key\n");
        return 2;
    }
    struct in_addr address;
    char *end;
    long port = strtol(argv[2], &end, 10);
    if (*end || port < 1 || port > 65535 || inet_pton(AF_INET, argv[1], &address) != 1)
        return 2;
    struct p2p_config config = { .server = argv[1], .port = port };
    FILE *key = fopen(argv[3], "rb");
    if (!key || fread(config.registration, 1, 32, key) != 32 ||
        fread(config.psk, 1, 32, key) != 32 || fgetc(key) != EOF) {
        fprintf(stderr, "Invalid viewer pairing file\n");
        return 2;
    }
    fclose(key);
    int result = p2p_run(&config);
    if (result)
        fprintf(stderr, "P2P failed (%d). Check pairing, UDP reachability and NAT type.\n", result);
    return result != 0;
}
