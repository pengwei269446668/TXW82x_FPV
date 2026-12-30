#include "sys_config.h"
#if TXW_DIRECT_P2P
#include "basic_include.h"
#include "lib/multimedia/msi.h"
#include "stream_define.h"
#include "syscfg.h"
#include "p2p_link.h"
#include "p2p_local.h"

static const struct p2p_config config = P2P_CONFIG;
static struct msi *encoder;
static struct msi *sink;
static int synchronized_video;
static uint8_t next_count;

static int filter_video(struct msi *msi, uint32 cmd, uint32 arg, uint32 unused)
{
    if (cmd == MSI_CMD_TRANS_FB) {
        struct framebuff *fb = (struct framebuff *)arg;
        if (fb->mtype != F_H264 || fb->stype != FSTYPE_H264_GEN420_DATA)
            return RET_ERR;
    }
    return RET_OK;
}

void p2p_video_close(void)
{
    if (sink) {
        sink->enable = 0;
        msi_del_output(encoder, NULL, sink->name);
        msi_destroy(sink);
        sink = NULL;
    }
    if (encoder) {
        msi_put(encoder);
        encoder = NULL;
    }
}

int p2p_video_open(void)
{
    synchronized_video = 0;
    encoder = msi_find(AUTO_H264, 1);
    if (!encoder)
        return -1;
    sink = msi_new("p2p-h264", 3, NULL);
    if (sink) {
        sink->action = filter_video;
        sink->enable = 1;
        if (msi_add_output(encoder, NULL, sink->name) == RET_OK)
            return 0;
    }
    p2p_video_close();
    return -1;
}

static int transmit_frame(struct p2p_link *link, struct framebuff *fb)
{
    const struct fb_h264_s *meta = fb->priv;
    if (!meta || !fb->data || fb->len <= meta->start_len) {
        synchronized_video = 0;
        return 0;
    }
    if (meta->type == 1) {
        if (!meta->sps || !meta->pps || !meta->sps_len || !meta->pps_len) {
            synchronized_video = 0;
            return 0;
        }
        if (p2p_send_nal(link, meta->sps, meta->sps_len) ||
            p2p_send_nal(link, meta->pps, meta->pps_len))
            return -1;
        synchronized_video = 1;
    } else if (!synchronized_video || meta->count != next_count) {
        synchronized_video = 0;
        return 0;
    }
    next_count = meta->count + 1;
    return p2p_send_nal(link, (const uint8_t *)fb->data + meta->start_len,
                        fb->len - meta->start_len);
}

int p2p_video_step(struct p2p_link *link)
{
    struct framebuff *fb = msi_get_fb(sink, 10);
    if (!fb)
        return 0;
    int result = transmit_frame(link, fb);
    msi_delete_fb(NULL, fb);
    return result;
}

static void camera_task(void *arg)
{
    for (;;) {
        if (sys_status.dhcpc_done) {
            int result = p2p_run(&config);
            os_printf("P2P: session ended (%d), retrying\r\n", result);
        }
        os_sleep_ms(1000);
    }
}

void p2p_camera_start(void)
{
    if (!os_task_create("p2p", camera_task, NULL, OS_TASK_PRIORITY_NORMAL, 0, NULL, 12288))
        os_printf("P2P: task creation failed\r\n");
}
#endif
