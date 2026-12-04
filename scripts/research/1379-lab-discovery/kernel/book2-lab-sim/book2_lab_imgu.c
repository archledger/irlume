// SPDX-License-Identifier: GPL-2.0-only
/*
 * The behavioral ImgU of the Book 2 lab: the two pipes of the pinned
 * ipu3-imgu driver, each a subdevice with five video nodes, as that driver
 * publishes them and with the streaming rules of its ipu3-v4l2.c, without
 * firmware or hardware. One input buffer drives one frame, which a work item
 * writes into the user's output, viewfinder and statistics buffers through
 * their pages. The transform is fixed and synthetic: it is not image
 * processing, and its statistics are constants an IPA accepts. Instances are
 * never freed, like the simulator's.
 */

#include <asm/byteorder.h>
#include <linux/build_bug.h>
#include <linux/highmem.h>
#include <linux/list.h>
#include <linux/minmax.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/sprintf.h>
#include <linux/stdarg.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/timekeeping.h>
#include <linux/workqueue.h>
#include <media/media-entity.h>
#include <media/v4l2-ctrls.h>
#include <media/v4l2-dev.h>
#include <media/v4l2-device.h>
#include <media/v4l2-fh.h>
#include <media/v4l2-ioctl.h>
#include <media/v4l2-subdev.h>
#include <media/videobuf2-dma-sg.h>
#include <media/videobuf2-v4l2.h>

#include "intel-ipu3.h"

#include "book2_lab_hw.h"
#include "book2_lab_log.h"

/* The pinned driver asserts this size (ipu3-css.c:1873). */
static_assert(sizeof(struct ipu3_uapi_params) == 39328);

#define IMGU_PIPES 2
#define IMGU_NODES 5
#define IMGU_UV_WORD 0x8080808080808080ULL
/* The first 256 entries of af_raw_buffer.y_table, two bytes each (libcamera's y_table_item_t). */
#define IMGU_AF_ITEMS 256

/* A node's index is its pad's on the subdevice (the pinned IMGU_NODE_*). */
enum { IMGU_IN, IMGU_PARAMS, IMGU_OUT, IMGU_VF, IMGU_STAT };
enum imgu_start_fault { IMGU_START_NORMAL, IMGU_START_SUBDEV, IMGU_START_CSS };
/* The capture nodes a frame writes, from IMGU_OUT. */
#define IMGU_CAPTURES 3

static const u32 imgu_raw_formats[] = {
	V4L2_PIX_FMT_IPU3_SGRBG10, V4L2_PIX_FMT_IPU3_SGBRG10, V4L2_PIX_FMT_IPU3_SBGGR10,
	V4L2_PIX_FMT_IPU3_SRGGB10,
};
static const u32 imgu_yuv_formats[] = { V4L2_PIX_FMT_NV12 };
static const u32 imgu_params_formats[] = { V4L2_META_FMT_IPU3_PARAMS };
static const u32 imgu_stat_formats[] = { V4L2_META_FMT_IPU3_STAT_3A };

static const struct {
	const char *suffix;	/* of the node's name */
	const char *label;	/* in the model's records */
	u32 buf_type;
	u32 caps;
	const u32 *formats;
	unsigned int n_formats;
	u32 pad_flags;		/* of the subdevice's pad */
} imgu_node_descs[IMGU_NODES] = {
	[IMGU_IN] = { "input", "input", V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_CAP_VIDEO_OUTPUT_MPLANE,
		      imgu_raw_formats, ARRAY_SIZE(imgu_raw_formats), MEDIA_PAD_FL_SINK },
	[IMGU_PARAMS] = { "parameters", "parameters", V4L2_BUF_TYPE_META_OUTPUT, V4L2_CAP_META_OUTPUT,
			  imgu_params_formats, ARRAY_SIZE(imgu_params_formats), MEDIA_PAD_FL_SINK },
	[IMGU_OUT] = { "output", "output", V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_CAPTURE_MPLANE,
		       imgu_yuv_formats, ARRAY_SIZE(imgu_yuv_formats), MEDIA_PAD_FL_SOURCE },
	[IMGU_VF] = { "viewfinder", "viewfinder", V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE,
		      V4L2_CAP_VIDEO_CAPTURE_MPLANE, imgu_yuv_formats, ARRAY_SIZE(imgu_yuv_formats),
		      MEDIA_PAD_FL_SOURCE },
	[IMGU_STAT] = { "3a stat", "3a_stat", V4L2_BUF_TYPE_META_CAPTURE, V4L2_CAP_META_CAPTURE,
			imgu_stat_formats, ARRAY_SIZE(imgu_stat_formats), MEDIA_PAD_FL_SOURCE },
};

struct imgu_pipe;

/*
 * A buffer of any node. An input buffer carries its frame from submission to
 * the work item: the capture buffers it takes, NULL for an internal dummy or
 * for a node that is not enabled, which USED tells apart.
 */
struct imgu_buf {
	struct vb2_v4l2_buffer vb;	/* first: vb2 allocates buf_struct_size */
	struct list_head list;
	struct imgu_buf *to[IMGU_CAPTURES];
	bool used[IMGU_CAPTURES];
};

struct imgu_node {
	struct book2_lab_node lab;
	struct imgu_pipe *pipe;
	unsigned int id;
	struct video_device vdev;
	struct media_pad pad;
	struct vb2_queue q;
	struct mutex lock;	/* the queue's and the device node's */
	struct v4l2_format fmt;
	bool enabled;		/* its link's state */
	u32 sequence;		/* under the ImgU's lock; the input's numbers its frames' records only */
	struct list_head bufs;	/* held buffers, under the ImgU's lock */
};

struct imgu_pipe {
	struct book2_lab_imgu *imgu;
	unsigned int index;
	struct book2_lab_node lab;
	struct v4l2_subdev sd;
	struct media_pad pads[IMGU_NODES];
	struct v4l2_ctrl_handler ctrls;
	struct imgu_node nodes[IMGU_NODES];
	struct media_pipeline pipeline;
	bool enabled;		/* its input link's state: the pipe's */
	bool started;		/* under streaming_lock */
	unsigned int generation, active_nodes, stop_stages; /* under streaming_lock */
};

struct book2_lab_imgu {
	u32 instance;
	struct device *dev;
	struct v4l2_device *v4l2;
	/* The device-wide streaming flag both pipes share, as the pinned imgu->streaming. */
	struct mutex streaming_lock;
	bool streaming;
	unsigned int stop_fault;
	enum imgu_start_fault start_fault;
	bool no_binary;
	spinlock_t lock;		/* the nodes' held buffers and sequences, the frames */
	struct list_head frames;	/* input buffers submitted, not yet written */
	struct work_struct work;
	struct imgu_pipe pipes[IMGU_PIPES];
};

static struct imgu_buf *imgu_buf_of(struct vb2_buffer *vb)
{
	return container_of(to_vb2_v4l2_buffer(vb), struct imgu_buf, vb);
}

static struct imgu_node *imgu_node_of(struct vb2_queue *q)
{
	return container_of(q, struct imgu_node, q);
}

static bool imgu_is_meta(const struct imgu_node *n)
{
	return n->id == IMGU_PARAMS || n->id == IMGU_STAT;
}

static u32 imgu_size(const struct imgu_node *n)
{
	return imgu_is_meta(n) ? n->fmt.fmt.meta.buffersize : n->fmt.fmt.pix_mp.plane_fmt[0].sizeimage;
}

/* Records under the ImgU's instance: "imgu <pipe> <text>". */
static __printf(2, 3) void imgu_record(struct imgu_pipe *p, const char *fmt, ...)
{
	char text[96];
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vsnprintf(text, sizeof(text), fmt, ap);
	va_end(ap);
	if (len < 0 || len >= (int)sizeof(text))
		return;
	book2_lab_record_instance(p->imgu->instance, "imgu %u %s", p->index, text);
}

/* A stage contributes a bit only when the modeled path reaches it. */
static void imgu_stop_stage(struct imgu_pipe *p, unsigned int stage, bool failed, const char *event)
{
	p->stop_stages |= BIT(2 * stage + failed);
	book2_lab_record_instance(p->imgu->instance, "stage imgu %u %u %s",
				  p->index, p->generation, event);
}

static void imgu_stop_device(struct imgu_pipe *p, unsigned int fault)
{
	imgu_stop_stage(p, 0, false, "stop-event ok");
	imgu_stop_stage(p, 1, fault == 1, fault == 1 ? "sp0-idle timeout" : "sp0-idle ok");
	imgu_stop_stage(p, 2, fault == 2,
			fault == 2 ? "sp0-terminated not-terminated" : "sp0-terminated ok");
	imgu_stop_stage(p, 3, fault == 3, fault == 3 ? "isp-idle timeout" : "isp-idle ok");
	imgu_stop_stage(p, 4, fault == 4, fault == 4 ? "hw-cleanup timeout" : "hw-cleanup ok");
	imgu_stop_stage(p, 5, false, "powerdown");
	imgu_stop_stage(p, 6, false, "subdev-stop ok");
}

int book2_lab_imgu_arm(struct book2_lab_imgu *imgu, const char *name)
{
	static const char * const faults[] = {
		"imgu-sp0-idle-timeout", "imgu-sp0-not-terminated",
		"imgu-isp-idle-timeout", "imgu-cleanup-timeout",
	};
	unsigned int i;
	int ret = 0;

	if (!imgu)
		return -ENODEV;
	mutex_lock(&imgu->streaming_lock);
	if (!strcmp(name, "imgu-fw-no-binary")) {
		WRITE_ONCE(imgu->no_binary, true);
		goto out;
	}
	if (!strcmp(name, "imgu-fw-start-fail") || !strcmp(name, "imgu-subdev-fmt-fail")) {
		if (imgu->start_fault != IMGU_START_NORMAL)
			ret = -EBUSY;
		else
			imgu->start_fault = !strcmp(name, "imgu-fw-start-fail") ?
				IMGU_START_CSS : IMGU_START_SUBDEV;
		goto out;
	}
	for (i = 0; i < ARRAY_SIZE(faults); i++)
		if (!strcmp(name, faults[i]))
			break;
	if (i == ARRAY_SIZE(faults))
		ret = -EINVAL;
	else if (imgu->stop_fault)
		ret = -EBUSY;
	else
		imgu->stop_fault = i + 1;
out:
	mutex_unlock(&imgu->streaming_lock);
	return ret;
}

static void imgu_stop_terminal(struct imgu_pipe *p)
{
	book2_lab_record_instance(p->imgu->instance, "stage imgu %u %u terminal 0x%x",
				  p->index, p->generation, p->stop_stages);
}

/* Formats. */

/*
 * Every queue's size is clamped to 32..4224 by 32..3136 and made even upwards,
 * as the pinned imgu_css_queue_init does for each (ipu3-css.c:145-148). The
 * input: one of the packed Bayer formats, a packed line of 25 pixels in 32
 * bytes. Output and viewfinder: NV12, then rounded to 8 by 4 or 2 by 1.
 */
static void imgu_try_pix(const struct imgu_node *n, struct v4l2_pix_format_mplane *pix)
{
	u32 width = ALIGN(clamp(pix->width, 32U, 4224U), 2);
	u32 height = ALIGN(clamp(pix->height, 32U, 3136U), 2);
	unsigned int i;
	u32 bpl, size;

	if (n->id == IMGU_IN) {
		for (i = 0; i < ARRAY_SIZE(imgu_raw_formats); i++)
			if (pix->pixelformat == imgu_raw_formats[i])
				break;
		if (i == ARRAY_SIZE(imgu_raw_formats))
			pix->pixelformat = imgu_raw_formats[0];
		bpl = DIV_ROUND_UP(width, 50) * 64;
		size = height * bpl;
	} else {
		const u32 wa = n->id == IMGU_OUT ? 8 : 2, ha = n->id == IMGU_OUT ? 4 : 1;

		pix->pixelformat = V4L2_PIX_FMT_NV12;
		width = DIV_ROUND_CLOSEST(max(32U, width), wa) * wa;
		height = DIV_ROUND_CLOSEST(max(32U, height), ha) * ha;
		bpl = ALIGN(width, 64);
		size = 3 * height * bpl / 2;
	}
	pix->width = width;
	pix->height = height;
	pix->field = V4L2_FIELD_NONE;
	pix->num_planes = 1;
	pix->flags = 0;
	pix->colorspace = n->id == IMGU_IN ? V4L2_COLORSPACE_RAW : V4L2_COLORSPACE_SRGB;
	pix->ycbcr_enc = V4L2_YCBCR_ENC_DEFAULT;
	pix->quantization = V4L2_QUANTIZATION_DEFAULT;
	pix->xfer_func = V4L2_XFER_FUNC_DEFAULT;
	memset(pix->reserved, 0, sizeof(pix->reserved));
	memset(pix->plane_fmt, 0, sizeof(pix->plane_fmt));
	pix->plane_fmt[0].bytesperline = bpl;
	pix->plane_fmt[0].sizeimage = size;
}

static void imgu_default_fmt(struct imgu_node *n)
{
	n->fmt.type = imgu_node_descs[n->id].buf_type;
	if (n->id == IMGU_PARAMS) {
		n->fmt.fmt.meta.dataformat = V4L2_META_FMT_IPU3_PARAMS;
		n->fmt.fmt.meta.buffersize = sizeof(struct ipu3_uapi_params);
		return;
	}
	if (n->id == IMGU_STAT) {
		n->fmt.fmt.meta.dataformat = V4L2_META_FMT_IPU3_STAT_3A;
		n->fmt.fmt.meta.buffersize = sizeof(struct ipu3_uapi_stats_3a);
		return;
	}
	n->fmt.fmt.pix_mp.width = n->id == IMGU_IN ? 1936 : 1920;
	n->fmt.fmt.pix_mp.height = n->id == IMGU_IN ? 1096 : 1080;
	n->fmt.fmt.pix_mp.pixelformat = imgu_node_descs[n->id].formats[0];
	imgu_try_pix(n, &n->fmt.fmt.pix_mp);
}

/* The subdevice. */

static int imgu_try_ctrl(struct v4l2_ctrl *ctrl)
{
	struct imgu_pipe *p = container_of(ctrl->handler, struct imgu_pipe, ctrls);

	book2_lab_node_record(&p->lab, "ctrl", "0x%x=%d", ctrl->id, ctrl->val);
	return 0;
}

static const struct v4l2_ctrl_ops imgu_ctrl_ops = { .try_ctrl = imgu_try_ctrl };

static const char *const imgu_modes[] = { "Video mode", "Still mode" };

static int imgu_sd_open(struct v4l2_subdev *sd, struct v4l2_subdev_fh *fh)
{
	struct imgu_pipe *p = v4l2_get_subdevdata(sd);

	atomic_inc(&p->lab.opens);
	book2_lab_node_record(&p->lab, "open", "%s", "");
	return 0;
}

static int imgu_sd_close(struct v4l2_subdev *sd, struct v4l2_subdev_fh *fh)
{
	struct imgu_pipe *p = v4l2_get_subdevdata(sd);

	book2_lab_node_record(&p->lab, "release", "%s", "");
	atomic_dec(&p->lab.opens);
	return 0;
}

static int imgu_sd_init_state(struct v4l2_subdev *sd, struct v4l2_subdev_state *state)
{
	unsigned int pad;

	for (pad = 0; pad < IMGU_NODES; pad++) {
		struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, pad);

		fmt->code = MEDIA_BUS_FMT_FIXED;
		fmt->width = 1920;
		fmt->height = 1080;
		fmt->field = V4L2_FIELD_NONE;
		fmt->colorspace = V4L2_COLORSPACE_RAW;
	}
	return 0;
}

/* The code is forced and the size clamped, as the pinned imgu_subdev_set_fmt does. */
static int imgu_sd_set_fmt(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
			   struct v4l2_subdev_format *format)
{
	struct imgu_pipe *p = v4l2_get_subdevdata(sd);
	struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, format->pad);

	format->format.code = MEDIA_BUS_FMT_FIXED;
	if (p->pads[format->pad].flags & MEDIA_PAD_FL_SOURCE) {
		format->format.width = clamp(format->format.width, 2U, 4480U);
		format->format.height = clamp(format->format.height, 2U, 34004U);
	} else {
		format->format.width = min(format->format.width, 5120U);
		format->format.height = min(format->format.height, 38404U);
	}
	*fmt = format->format;
	book2_lab_node_record(&p->lab, "fmt", "%u %s 0x%x %ux%u", format->pad,
			      format->which == V4L2_SUBDEV_FORMAT_ACTIVE ? "active" : "try",
			      fmt->code, fmt->width, fmt->height);
	return 0;
}

static struct v4l2_rect *imgu_sd_rect(struct v4l2_subdev_state *state, struct v4l2_subdev_selection *sel)
{
	if (sel->pad != IMGU_IN)
		return NULL;
	switch (sel->target) {
	case V4L2_SEL_TGT_CROP:
		return v4l2_subdev_state_get_crop(state, sel->pad);
	case V4L2_SEL_TGT_COMPOSE:
		return v4l2_subdev_state_get_compose(state, sel->pad);
	default:
		return NULL;
	}
}

static int imgu_sd_get_selection(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				 struct v4l2_subdev_selection *sel)
{
	struct v4l2_rect *rect = imgu_sd_rect(state, sel);

	if (!rect)
		return -EINVAL;
	sel->r = *rect;
	return 0;
}

/* Crop and compose of the input pad, stored verbatim. */
static int imgu_sd_set_selection(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				 struct v4l2_subdev_selection *sel)
{
	struct imgu_pipe *p = v4l2_get_subdevdata(sd);
	struct v4l2_rect *rect = imgu_sd_rect(state, sel);

	if (!rect)
		return -EINVAL;
	*rect = sel->r;
	book2_lab_node_record(&p->lab, "sel", "%u 0x%x %d,%d,%ux%u", sel->pad, sel->target,
			      sel->r.left, sel->r.top, sel->r.width, sel->r.height);
	return 0;
}

static const struct v4l2_subdev_pad_ops imgu_sd_pad_ops = {
	.get_fmt = v4l2_subdev_get_fmt,
	.set_fmt = imgu_sd_set_fmt,
	.get_selection = imgu_sd_get_selection,
	.set_selection = imgu_sd_set_selection,
};

static const struct v4l2_subdev_ops imgu_sd_ops = { .pad = &imgu_sd_pad_ops };

static const struct v4l2_subdev_internal_ops imgu_sd_internal_ops = {
	.init_state = imgu_sd_init_state,
	.open = imgu_sd_open,
	.close = imgu_sd_close,
};

/* A link's state is its node's; the input link's is the pipe's (the pinned imgu_link_setup). */
static int imgu_link_setup(struct media_entity *entity, const struct media_pad *local,
			   const struct media_pad *remote, u32 flags)
{
	struct imgu_pipe *p = v4l2_get_subdevdata(media_entity_to_v4l2_subdev(entity));
	const bool on = flags & MEDIA_LNK_FL_ENABLED;

	if (local->index >= IMGU_NODES)
		return -EINVAL;
	p->nodes[local->index].enabled = on;
	if (local->index == IMGU_IN)
		p->enabled = on;
	imgu_record(p, "enable %s %u", imgu_node_descs[local->index].label, on);
	return 0;
}

static const struct media_entity_operations imgu_entity_ops = { .link_setup = imgu_link_setup };

/* Frames. */

/* The pages of the first SIZE bytes of SGT, or NULL when the table does not name them all. */
static struct page **imgu_pages(struct sg_table *sgt, size_t size)
{
	const unsigned int n = DIV_ROUND_UP(size, PAGE_SIZE);
	struct sg_page_iter it;
	struct page **pages;
	unsigned int i = 0;

	if (!sgt || !n)
		return NULL;
	pages = kvmalloc_array(n, sizeof(*pages), GFP_KERNEL);
	if (!pages)
		return NULL;
	for_each_sgtable_page(sgt, &it, 0) {
		if (i == n)
			break;
		pages[i] = sg_page_iter_page(&it);
		if (!pages[i])
			break;
		i++;
	}
	if (i < n) {
		kvfree(pages);
		return NULL;
	}
	return pages;
}

/*
 * An output or viewfinder frame: each little-endian word at offset o of the Y
 * plane is the input's word at o when o is inside the input, else 0, xor o >> 3;
 * every word of the UV plane is 0x8080808080808080.
 */
static bool imgu_write_frame(struct imgu_buf *out, struct page **in, size_t in_size)
{
	const struct imgu_node *n = imgu_node_of(out->vb.vb2_buf.vb2_queue);
	const size_t size = imgu_size(n);
	const size_t y_size = (size_t)n->fmt.fmt.pix_mp.plane_fmt[0].bytesperline * n->fmt.fmt.pix_mp.height;
	struct page **pages = imgu_pages(vb2_dma_sg_plane_desc(&out->vb.vb2_buf, 0), size);
	unsigned int i, w;

	if (!pages)
		return false;
	for (i = 0; i < DIV_ROUND_UP(size, PAGE_SIZE); i++) {
		const size_t base = (size_t)i * PAGE_SIZE;
		__le64 *dst = kmap_local_page(pages[i]);
		const __le64 *src = base < in_size ? kmap_local_page(in[i]) : NULL;

		for (w = 0; w < PAGE_SIZE / 8 && base + 8 * w < size; w++) {
			const size_t o = base + 8 * w;
			u64 v = IMGU_UV_WORD;

			if (o < y_size)
				v = (src && o + 8 <= in_size ? le64_to_cpu(src[w]) : 0) ^ (o >> 3);
			dst[w] = cpu_to_le64(v);
		}
		if (src)
			kunmap_local(src);
		kunmap_local(dst);
	}
	kvfree(pages);
	return true;
}

/*
 * The statistics: awb_en set, every AWB cell Gr = R = B = Gb = 64 with a zero
 * sat_ratio, and 100, 100 in the first 256 AF y_table entries; zero elsewhere.
 */
static u8 imgu_stat_byte(size_t o)
{
	const size_t af = offsetof(struct ipu3_uapi_stats_3a, af_raw_buffer.y_table);

	if (o < sizeof(struct ipu3_uapi_awb_raw_buffer))
		return o % sizeof(struct ipu3_uapi_awb_set_item) < 4 ? 64 : 0;
	if (o >= af && o < af + 2 * IMGU_AF_ITEMS)
		return 100;
	/* awb_en is a little-endian u32 of value 1. */
	return o == offsetof(struct ipu3_uapi_stats_3a, stats_3a_status.awb_en) ? 1 : 0;
}

static bool imgu_write_stats(struct imgu_buf *stat)
{
	const size_t size = imgu_size(imgu_node_of(stat->vb.vb2_buf.vb2_queue));
	struct page **pages = imgu_pages(vb2_dma_sg_plane_desc(&stat->vb.vb2_buf, 0), size);
	unsigned int i, j;

	if (!pages)
		return false;
	for (i = 0; i < DIV_ROUND_UP(size, PAGE_SIZE); i++) {
		const size_t base = (size_t)i * PAGE_SIZE;
		u8 *dst = kmap_local_page(pages[i]);

		for (j = 0; j < PAGE_SIZE && base + j < size; j++)
			dst[j] = imgu_stat_byte(base + j);
		kunmap_local(dst);
	}
	kvfree(pages);
	return true;
}

static void imgu_done(struct imgu_buf *b, bool ok)
{
	vb2_buffer_done(&b->vb.vb2_buf, ok ? VB2_BUF_STATE_DONE : VB2_BUF_STATE_ERROR);
}

/* Only a capture buffer is stamped, as the pinned driver does (ipu3.c:555-563). */
static void imgu_capture_done(struct imgu_buf *b, u64 timestamp, u32 sequence, bool ok)
{
	b->vb.vb2_buf.timestamp = timestamp;
	b->vb.sequence = sequence;
	b->vb.field = V4L2_FIELD_NONE;
	imgu_done(b, ok);
}

/* One frame, in the work item: the input's pages are read and the capture buffers' written. */
static void imgu_frame(struct book2_lab_imgu *imgu, struct imgu_buf *in)
{
	struct imgu_node *in_node = imgu_node_of(in->vb.vb2_buf.vb2_queue);
	struct imgu_pipe *p = in_node->pipe;
	const size_t in_size = vb2_get_plane_payload(&in->vb.vb2_buf, 0);
	struct page **in_pages = imgu_pages(vb2_dma_sg_plane_desc(&in->vb.vb2_buf, 0), in_size);
	char seq[IMGU_CAPTURES][12];
	u32 sequence[IMGU_CAPTURES] = { 0 }, in_seq;
	bool ok = in_pages;
	unsigned long flags;
	unsigned int k;
	u64 timestamp;

	for (k = 0; k < IMGU_CAPTURES; k++) {
		if (!ok || !in->to[k])
			continue;
		ok = k + IMGU_OUT == IMGU_STAT ? imgu_write_stats(in->to[k]) :
		     imgu_write_frame(in->to[k], in_pages, in_size);
	}
	kvfree(in_pages);
	timestamp = ktime_get_ns();
	spin_lock_irqsave(&imgu->lock, flags);
	in_seq = ++in_node->sequence;
	for (k = 0; k < IMGU_CAPTURES; k++)
		if (in->to[k])
			sequence[k] = ++p->nodes[IMGU_OUT + k].sequence;
	spin_unlock_irqrestore(&imgu->lock, flags);
	for (k = 0; k < IMGU_CAPTURES; k++) {
		if (in->to[k])
			snprintf(seq[k], sizeof(seq[k]), "%u", sequence[k]);
		else
			strscpy(seq[k], in->used[k] ? "dummy" : "none", sizeof(seq[k]));
	}
	if (ok)
		imgu_record(p, "frame %u out=%s vf=%s stat=%s", in_seq, seq[0], seq[1], seq[2]);
	else
		imgu_record(p, "frame %u error", in_seq);
	for (k = 0; k < IMGU_CAPTURES; k++)
		if (in->to[k])
			imgu_capture_done(in->to[k], timestamp, sequence[k], ok);
	imgu_done(in, ok);
}

static void imgu_work(struct work_struct *work)
{
	struct book2_lab_imgu *imgu = container_of(work, struct book2_lab_imgu, work);

	for (;;) {
		struct imgu_buf *in;
		unsigned long flags;

		spin_lock_irqsave(&imgu->lock, flags);
		in = list_first_entry_or_null(&imgu->frames, struct imgu_buf, list);
		if (in)
			list_del(&in->list);
		spin_unlock_irqrestore(&imgu->lock, flags);
		if (!in)
			return;
		imgu_frame(imgu, in);
	}
}

static struct imgu_buf *imgu_take(struct imgu_node *n)
{
	struct imgu_buf *b = list_first_entry_or_null(&n->bufs, struct imgu_buf, list);

	if (b)
		list_del(&b->list);
	return b;
}

/*
 * Submits a frame for each input buffer P holds: at most one parameters buffer,
 * done at once, and one buffer of each enabled capture node, the user's or a
 * dummy. Called under streaming_lock while P is started.
 */
static void imgu_submit(struct book2_lab_imgu *imgu, struct imgu_pipe *p)
{
	for (;;) {
		struct imgu_buf *in, *params;
		unsigned long flags;
		unsigned int k;

		spin_lock_irqsave(&imgu->lock, flags);
		in = imgu_take(&p->nodes[IMGU_IN]);
		if (!in) {
			spin_unlock_irqrestore(&imgu->lock, flags);
			return;
		}
		params = imgu_take(&p->nodes[IMGU_PARAMS]);
		for (k = 0; k < IMGU_CAPTURES; k++) {
			struct imgu_node *n = &p->nodes[IMGU_OUT + k];

			in->used[k] = n->enabled;
			in->to[k] = n->enabled ? imgu_take(n) : NULL;
		}
		list_add_tail(&in->list, &imgu->frames);
		spin_unlock_irqrestore(&imgu->lock, flags);
		if (params)
			imgu_done(params, true);
		queue_work(system_dfl_wq, &imgu->work);
	}
}

/* Returns every buffer N holds with STATE; the number returned. */
static unsigned int imgu_return(struct imgu_node *n, enum vb2_buffer_state state)
{
	struct book2_lab_imgu *imgu = n->pipe->imgu;
	struct imgu_buf *b, *next;
	unsigned int count = 0;
	unsigned long flags;
	LIST_HEAD(held);

	spin_lock_irqsave(&imgu->lock, flags);
	list_splice_init(&n->bufs, &held);
	spin_unlock_irqrestore(&imgu->lock, flags);
	list_for_each_entry_safe(b, next, &held, list) {
		list_del(&b->list);
		vb2_buffer_done(&b->vb.vb2_buf, state);
		count++;
	}
	return count;
}

/* Queues. */

static int imgu_queue_setup(struct vb2_queue *q, unsigned int *num_buffers, unsigned int *num_planes,
			    unsigned int sizes[], struct device *alloc_devs[])
{
	const u32 size = imgu_size(imgu_node_of(q));

	*num_buffers = clamp_val(*num_buffers, 1, VB2_MAX_FRAME);
	if (*num_planes) {
		if (sizes[0] < size)
			return -EINVAL;
		return 0;
	}
	*num_planes = 1;
	sizes[0] = size;
	return 0;
}

/*
 * The frame work reaches a buffer from its first page, so a user pointer that
 * does not start a page is refused rather than written from the page's start.
 */
static int imgu_buf_prepare(struct vb2_buffer *vb)
{
	struct sg_table *sgt = vb2_dma_sg_plane_desc(vb, 0);

	return sgt && sgt->sgl && sgt->sgl->offset ? -EINVAL : 0;
}

/* The plane's payload is forced to the format's size; a frame starts at each input while streaming. */
static void imgu_buf_queue(struct vb2_buffer *vb)
{
	struct imgu_node *n = imgu_node_of(vb->vb2_queue);
	struct book2_lab_imgu *imgu = n->pipe->imgu;
	const u32 size = imgu_size(n);
	const unsigned long payload = vb2_get_plane_payload(vb, 0);
	unsigned long flags;

	/* A parameters buffer with a payload short of the size is refused (ipu3-v4l2.c:363-367). */
	if (n->id == IMGU_PARAMS && payload && payload < size) {
		vb2_buffer_done(vb, VB2_BUF_STATE_ERROR);
		return;
	}
	if (size > vb2_plane_size(vb, 0)) {
		vb2_buffer_done(vb, VB2_BUF_STATE_ERROR);
		return;
	}
	vb2_set_plane_payload(vb, 0, size);
	spin_lock_irqsave(&imgu->lock, flags);
	list_add_tail(&imgu_buf_of(vb)->list, &n->bufs);
	spin_unlock_irqrestore(&imgu->lock, flags);
	mutex_lock(&imgu->streaming_lock);
	if (imgu->streaming && n->pipe->started)
		imgu_submit(imgu, n->pipe);
	mutex_unlock(&imgu->streaming_lock);
}

/*
 * The pinned imgu_vb2_start_streaming: EBUSY while the device streams, EINVAL
 * for a node that is not enabled; the pipes start when every enabled node of
 * every enabled pipe streams.
 */
static int imgu_start_streaming(struct vb2_queue *q, unsigned int count)
{
	struct imgu_node *n = imgu_node_of(q);
	struct imgu_pipe *p = n->pipe;
	struct book2_lab_imgu *imgu = p->imgu;
	const char *label = imgu_node_descs[n->id].label;
	unsigned int waiting = 0, i, j;
	int ret;

	mutex_lock(&imgu->streaming_lock);
	if (imgu->streaming) {
		imgu_record(p, "streamon %s busy", label);
		ret = -EBUSY;
		goto fail;
	}
	if (!n->enabled) {
		imgu_record(p, "streamon %s disabled", label);
		ret = -EINVAL;
		goto fail;
	}
	if (!p->active_nodes) {
		p->generation++;
		p->stop_stages = 0;
	}
	spin_lock_irq(&imgu->lock);
	n->sequence = 0;
	spin_unlock_irq(&imgu->lock);
	ret = video_device_pipeline_start(&n->vdev, &p->pipeline);
	if (ret) {
		book2_lab_record_instance(imgu->instance, "stage imgu %u %u node-start-failed %s %d",
					  p->index, p->generation, label, ret);
		if (!p->active_nodes)
			imgu_stop_terminal(p);
		goto fail;
	}
	p->active_nodes |= BIT(n->id);
	if (!p->enabled) {
		imgu_record(p, "streamon %s pipe-disabled", label);
		mutex_unlock(&imgu->streaming_lock);
		return 0;
	}
	for (i = 0; i < IMGU_PIPES; i++) {
		if (!imgu->pipes[i].enabled)
			continue;
		for (j = 0; j < IMGU_NODES; j++) {
			struct imgu_node *other = &imgu->pipes[i].nodes[j];

			if (other != n && other->enabled && !vb2_start_streaming_called(&other->q))
				waiting++;
		}
	}
	imgu_record(p, "streamon %s waiting %u", label, waiting);
	if (!waiting) {
		enum imgu_start_fault fault = imgu->start_fault;

		imgu->start_fault = IMGU_START_NORMAL;
		if (fault == IMGU_START_SUBDEV) {
			video_device_pipeline_stop(&n->vdev);
			p->active_nodes &= ~BIT(n->id);
			book2_lab_record_instance(imgu->instance, "stage imgu %u %u node-start-failed %s %d",
						  p->index, p->generation, label, -EINVAL);
			if (!p->active_nodes)
				imgu_stop_terminal(p);
			ret = -EINVAL;
			goto fail;
		}
		/* The pinned vb2 start returns success even if CSS did not start. */
		if (fault == IMGU_START_CSS) {
			book2_lab_record_instance(imgu->instance, "stage imgu %u %u start-fail css %d",
						  p->index, p->generation, -EINVAL);
			mutex_unlock(&imgu->streaming_lock);
			return 0;
		}
		imgu->streaming = true;
		for (i = 0; i < IMGU_PIPES; i++) {
			if (!imgu->pipes[i].enabled)
				continue;
			imgu->pipes[i].started = true;
			imgu_record(&imgu->pipes[i], "start");
		}
		for (i = 0; i < IMGU_PIPES; i++)
			if (imgu->pipes[i].started)
				imgu_submit(imgu, &imgu->pipes[i]);
	}
	mutex_unlock(&imgu->streaming_lock);
	return 0;

fail:
	mutex_unlock(&imgu->streaming_lock);
	imgu_return(n, VB2_BUF_STATE_QUEUED);
	return ret;
}

/* The first stop stops the whole device; each node's own returns only its held buffers. */
static void imgu_stop_streaming(struct vb2_queue *q)
{
	struct imgu_node *n = imgu_node_of(q);
	struct imgu_pipe *p = n->pipe;
	struct book2_lab_imgu *imgu = p->imgu;
	unsigned int i, returned;
	bool stop;

	mutex_lock(&imgu->streaming_lock);
	stop = imgu->streaming;
	imgu->streaming = false;
	for (i = 0; stop && i < IMGU_PIPES; i++) {
		struct imgu_pipe *pipe = &imgu->pipes[i];

		if (!pipe->started)
			continue;
		pipe->started = false;
		imgu_record(pipe, "stop");
		imgu_stop_device(pipe, imgu->stop_fault);
	}
	if (stop)
		imgu->stop_fault = 0;
	if (!stop && !p->stop_stages)
		book2_lab_record_instance(imgu->instance,
					  "stage imgu %u %u device-stop not-reached streaming=0",
					  p->index, p->generation);
	/*
	 * Every stop, not only the first: a frame still in flight holds buffers
	 * it took off this node's held list, and they must be done before the
	 * node returns the rest, or vb2 finds the queue still owning one. The
	 * lock is held until the node has returned them, so no restart of the
	 * device can submit a frame from this node's held list in between: vb2
	 * counts the node as started until this function returns. The work takes
	 * only the ImgU's spinlock, never this lock, so the flush cannot wait on
	 * it, and the pipeline stop takes the graph's mutex after this lock, as
	 * the start does.
	 */
	flush_work(&imgu->work);
	video_device_pipeline_stop(&n->vdev);
	returned = imgu_return(n, VB2_BUF_STATE_ERROR);
	imgu_record(p, "returned %s %u error", imgu_node_descs[n->id].label, returned);
	p->stop_stages |= BIT(2 * (7 + n->id));
	book2_lab_record_instance(imgu->instance, "stage imgu %u %u node-stop %s returned %u",
				  p->index, p->generation, imgu_node_descs[n->id].label, returned);
	p->active_nodes &= ~BIT(n->id);
	if (!p->active_nodes)
		imgu_stop_terminal(p);
	mutex_unlock(&imgu->streaming_lock);
}

static const struct vb2_ops imgu_vb2_ops = {
	.queue_setup = imgu_queue_setup,
	.buf_prepare = imgu_buf_prepare,
	.buf_queue = imgu_buf_queue,
	.start_streaming = imgu_start_streaming,
	.stop_streaming = imgu_stop_streaming,
};

/* Video nodes. */

static int imgu_open(struct file *file)
{
	struct imgu_node *n = video_drvdata(file);
	int ret = v4l2_fh_open(file);

	if (ret)
		return ret;
	atomic_inc(&n->lab.opens);
	book2_lab_node_record(&n->lab, "open", "%s", "");
	return 0;
}

static int imgu_release(struct file *file)
{
	struct imgu_node *n = video_drvdata(file);

	book2_lab_node_record(&n->lab, "release", "%s", "");
	atomic_dec(&n->lab.opens);
	return vb2_fop_release(file);
}

static const struct v4l2_file_operations imgu_fops = {
	.owner = THIS_MODULE,
	.open = imgu_open,
	.release = imgu_release,
	.unlocked_ioctl = video_ioctl2,
	.poll = vb2_fop_poll,
	.mmap = vb2_fop_mmap,
};

static int imgu_querycap(struct file *file, void *fh, struct v4l2_capability *cap)
{
	struct imgu_node *n = video_drvdata(file);

	strscpy(cap->driver, "ipu3-imgu", sizeof(cap->driver));
	strscpy(cap->card, "ipu3-imgu", sizeof(cap->card));
	snprintf(cap->bus_info, sizeof(cap->bus_info), "platform:book2-lab-sim.%u", n->pipe->imgu->instance);
	return 0;
}

static int imgu_enum_fmt(struct file *file, void *fh, struct v4l2_fmtdesc *f)
{
	struct imgu_node *n = video_drvdata(file);

	if (f->type != imgu_node_descs[n->id].buf_type || f->index >= imgu_node_descs[n->id].n_formats)
		return -EINVAL;
	f->pixelformat = imgu_node_descs[n->id].formats[f->index];
	/* The core has no names for the private IPU3 metadata formats. */
	if (f->pixelformat == V4L2_META_FMT_IPU3_PARAMS)
		strscpy(f->description, "IPU3 processing parameters", sizeof(f->description));
	else if (f->pixelformat == V4L2_META_FMT_IPU3_STAT_3A)
		strscpy(f->description, "IPU3 3A statistics", sizeof(f->description));
	return 0;
}

static int imgu_g_fmt(struct file *file, void *fh, struct v4l2_format *f)
{
	struct imgu_node *n = video_drvdata(file);

	f->fmt = n->fmt.fmt;
	return 0;
}

static int imgu_try_fmt(struct file *file, void *fh, struct v4l2_format *f)
{
	imgu_try_pix(video_drvdata(file), &f->fmt.pix_mp);
	return 0;
}

/*
 * As the pinned imgu_fmt: a node other than the output whose link is disabled
 * has no format to set (ipu3-v4l2.c:730-734, :770-773), and nothing is set
 * while the input link, the pipe's, is disabled (ipu3-css.c:1746-1750).
 */
static int imgu_s_fmt(struct file *file, void *fh, struct v4l2_format *f)
{
	struct imgu_node *n = video_drvdata(file);
	const struct v4l2_pix_format_mplane *pix = &f->fmt.pix_mp;

	imgu_try_pix(n, &f->fmt.pix_mp);
	if (READ_ONCE(n->pipe->imgu->no_binary) ||
	    (n->id != IMGU_OUT && !n->enabled) || !n->pipe->nodes[IMGU_IN].enabled) {
		imgu_record(n->pipe, "fmt %s refused", imgu_node_descs[n->id].label);
		return -EINVAL;
	}
	n->fmt.fmt.pix_mp = *pix;
	book2_lab_node_record(&n->lab, "fmt", "video 0x%x %ux%u %u %u", pix->pixelformat, pix->width,
			      pix->height, pix->plane_fmt[0].bytesperline, pix->plane_fmt[0].sizeimage);
	return 0;
}

static int imgu_reqbufs(struct file *file, void *fh, struct v4l2_requestbuffers *buffers)
{
	struct imgu_node *n = video_drvdata(file);
	int ret = vb2_ioctl_reqbufs(file, fh, buffers);

	imgu_record(n->pipe, "reqbufs %s %u %u %d", imgu_node_descs[n->id].label,
		    buffers->count, buffers->memory, ret);
	return ret;
}

static int imgu_streamon(struct file *file, void *fh, enum v4l2_buf_type type)
{
	struct imgu_node *n = video_drvdata(file);
	int ret = vb2_ioctl_streamon(file, fh, type);

	imgu_record(n->pipe, "streamon %s result %d", imgu_node_descs[n->id].label, ret);
	return ret;
}

static int imgu_streamoff(struct file *file, void *fh, enum v4l2_buf_type type)
{
	struct imgu_node *n = video_drvdata(file);
	int ret = vb2_ioctl_streamoff(file, fh, type);

	imgu_record(n->pipe, "streamoff %s result %d", imgu_node_descs[n->id].label, ret);
	return ret;
}

static const struct v4l2_ioctl_ops imgu_ioctl_ops = {
	.vidioc_querycap = imgu_querycap,
	.vidioc_enum_fmt_vid_cap = imgu_enum_fmt,
	.vidioc_enum_fmt_vid_out = imgu_enum_fmt,
	.vidioc_g_fmt_vid_cap_mplane = imgu_g_fmt,
	.vidioc_g_fmt_vid_out_mplane = imgu_g_fmt,
	.vidioc_try_fmt_vid_cap_mplane = imgu_try_fmt,
	.vidioc_try_fmt_vid_out_mplane = imgu_try_fmt,
	.vidioc_s_fmt_vid_cap_mplane = imgu_s_fmt,
	.vidioc_s_fmt_vid_out_mplane = imgu_s_fmt,
	/* Set and try return the stored format (the pinned imgu_vidioc_g_meta_fmt). */
	.vidioc_enum_fmt_meta_cap = imgu_enum_fmt,
	.vidioc_enum_fmt_meta_out = imgu_enum_fmt,
	.vidioc_g_fmt_meta_cap = imgu_g_fmt,
	.vidioc_g_fmt_meta_out = imgu_g_fmt,
	.vidioc_s_fmt_meta_cap = imgu_g_fmt,
	.vidioc_s_fmt_meta_out = imgu_g_fmt,
	.vidioc_try_fmt_meta_cap = imgu_g_fmt,
	.vidioc_try_fmt_meta_out = imgu_g_fmt,
	.vidioc_reqbufs = imgu_reqbufs,
	.vidioc_create_bufs = vb2_ioctl_create_bufs,
	.vidioc_prepare_buf = vb2_ioctl_prepare_buf,
	.vidioc_querybuf = vb2_ioctl_querybuf,
	.vidioc_qbuf = vb2_ioctl_qbuf,
	.vidioc_dqbuf = vb2_ioctl_dqbuf,
	.vidioc_streamon = imgu_streamon,
	.vidioc_streamoff = imgu_streamoff,
	.vidioc_expbuf = vb2_ioctl_expbuf,
};

/* Registration. */

static int imgu_node_register(struct imgu_pipe *p, unsigned int id)
{
	struct book2_lab_imgu *imgu = p->imgu;
	struct imgu_node *n = &p->nodes[id];
	const bool output = imgu_node_descs[id].buf_type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE ||
			    imgu_node_descs[id].buf_type == V4L2_BUF_TYPE_META_OUTPUT;
	char name[48];
	int ret;

	snprintf(name, sizeof(name), "ipu3-imgu %u %s", p->index, imgu_node_descs[id].suffix);
	book2_lab_node_init(&n->lab, imgu->instance, name);
	n->pipe = p;
	n->id = id;
	/* The output link is enabled and immutable (ipu3-v4l2.c:1257-1259). */
	n->enabled = id == IMGU_OUT;
	mutex_init(&n->lock);
	INIT_LIST_HEAD(&n->bufs);
	imgu_default_fmt(n);

	n->q.type = imgu_node_descs[id].buf_type;
	n->q.io_modes = VB2_USERPTR | VB2_MMAP | VB2_DMABUF;
	n->q.ops = &imgu_vb2_ops;
	n->q.mem_ops = &vb2_dma_sg_memops;
	n->q.buf_struct_size = sizeof(struct imgu_buf);
	n->q.timestamp_flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;
	n->q.min_queued_buffers = 0;
	n->q.drv_priv = n;
	n->q.lock = &n->lock;
	n->q.dev = imgu->dev;
	ret = vb2_queue_init(&n->q);
	if (ret)
		return ret;

	strscpy(n->vdev.name, name, sizeof(n->vdev.name));
	n->vdev.fops = &imgu_fops;
	n->vdev.ioctl_ops = &imgu_ioctl_ops;
	n->vdev.v4l2_dev = imgu->v4l2;
	n->vdev.release = video_device_release_empty;
	n->vdev.vfl_dir = output ? VFL_DIR_TX : VFL_DIR_RX;
	n->vdev.device_caps = imgu_node_descs[id].caps | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC;
	n->vdev.lock = &n->lock;
	n->vdev.queue = &n->q;
	n->pad.flags = output ? MEDIA_PAD_FL_SOURCE : MEDIA_PAD_FL_SINK;
	ret = media_entity_pads_init(&n->vdev.entity, 1, &n->pad);
	if (ret)
		return ret;
	video_set_drvdata(&n->vdev, n);
	return video_register_device(&n->vdev, VFL_TYPE_VIDEO, -1);
}

static int imgu_pipe_register(struct book2_lab_imgu *imgu, unsigned int index)
{
	const struct v4l2_ctrl_config mode = {
		.ops = &imgu_ctrl_ops, .id = V4L2_CID_INTEL_IPU3_MODE, .name = "IPU3 Pipe Mode",
		.type = V4L2_CTRL_TYPE_MENU, .max = ARRAY_SIZE(imgu_modes) - 1, .def = 0,
		.qmenu = imgu_modes,
	};
	struct imgu_pipe *p = &imgu->pipes[index];
	unsigned int i;
	char name[48];
	int ret;

	p->imgu = imgu;
	p->index = index;
	v4l2_ctrl_handler_init(&p->ctrls, 1);
	v4l2_ctrl_new_custom(&p->ctrls, &mode, NULL);
	if (p->ctrls.error)
		return p->ctrls.error;
	snprintf(name, sizeof(name), "ipu3-imgu %u", index);
	book2_lab_node_init(&p->lab, imgu->instance, name);
	v4l2_subdev_init(&p->sd, &imgu_sd_ops);
	strscpy(p->sd.name, name, sizeof(p->sd.name));
	p->sd.internal_ops = &imgu_sd_internal_ops;
	p->sd.flags |= V4L2_SUBDEV_FL_HAS_DEVNODE;
	p->sd.owner = THIS_MODULE;
	p->sd.dev = imgu->dev;
	p->sd.ctrl_handler = &p->ctrls;
	p->sd.entity.function = MEDIA_ENT_F_PROC_VIDEO_STATISTICS;
	p->sd.entity.ops = &imgu_entity_ops;
	v4l2_set_subdevdata(&p->sd, p);
	for (i = 0; i < IMGU_NODES; i++)
		p->pads[i].flags = imgu_node_descs[i].pad_flags;
	ret = media_entity_pads_init(&p->sd.entity, IMGU_NODES, p->pads);
	if (!ret)
		ret = v4l2_subdev_init_finalize(&p->sd);
	if (!ret)
		ret = v4l2_device_register_subdev(imgu->v4l2, &p->sd);
	for (i = 0; !ret && i < IMGU_NODES; i++)
		ret = imgu_node_register(p, i);
	return ret;
}

static int imgu_pipe_links(struct imgu_pipe *p)
{
	unsigned int i;
	int ret;

	for (i = 0; i < IMGU_NODES; i++) {
		struct media_entity *vdev = &p->nodes[i].vdev.entity;
		const u32 flags = i == IMGU_OUT ? MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE : 0;

		if (p->nodes[i].pad.flags & MEDIA_PAD_FL_SOURCE)
			ret = media_create_pad_link(vdev, 0, &p->sd.entity, i, flags);
		else
			ret = media_create_pad_link(&p->sd.entity, i, vdev, 0, flags);
		if (ret)
			return ret;
	}
	return 0;
}

struct book2_lab_imgu *book2_lab_imgu_register(struct v4l2_device *v4l2, u32 instance)
{
	struct book2_lab_imgu *imgu = kzalloc(sizeof(*imgu), GFP_KERNEL);
	unsigned int i;
	int ret = 0;

	if (!imgu)
		return ERR_PTR(-ENOMEM);
	imgu->instance = instance;
	imgu->dev = v4l2->dev;
	imgu->v4l2 = v4l2;
	mutex_init(&imgu->streaming_lock);
	spin_lock_init(&imgu->lock);
	INIT_LIST_HEAD(&imgu->frames);
	INIT_WORK(&imgu->work, imgu_work);
	for (i = 0; !ret && i < IMGU_PIPES; i++)
		ret = imgu_pipe_register(imgu, i);
	if (!ret)
		ret = v4l2_device_register_subdev_nodes(v4l2);
	for (i = 0; !ret && i < IMGU_PIPES; i++)
		ret = imgu_pipe_links(&imgu->pipes[i]);
	return ret ? ERR_PTR(ret) : imgu;
}

/*
 * Called before the media device is unregistered: vb2 stops every streaming
 * queue here, while its pipeline can still be stopped through the graph, so a
 * later close of a descriptor finds its queue stopped.
 */
void book2_lab_imgu_unregister(struct book2_lab_imgu *imgu)
{
	unsigned int i, j;

	for (i = 0; i < IMGU_PIPES; i++)
		for (j = 0; j < IMGU_NODES; j++)
			vb2_video_unregister_device(&imgu->pipes[i].nodes[j].vdev);
	flush_work(&imgu->work);
}
