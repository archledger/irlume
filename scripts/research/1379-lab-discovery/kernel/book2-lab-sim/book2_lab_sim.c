// SPDX-License-Identifier: GPL-2.0-only
/*
 * Guest-only simulated IPU3 media graph for the irlume Book 2 discovery lab.
 *
 * Built only into the disposable QEMU guest kernel; never for a host. The
 * CIO2 side is the pinned ipu3-cio2 driver, ported to a platform device
 * (cio2-port.patch), bound to a device this file registers with a firmware
 * graph of software nodes, as ipu-bridge builds one from ACPI. The sensors
 * and the ImgU mirror what the pinned ipu3-imgu, ov5693, ov8865 and ov7251
 * drivers publish (names, entity functions, pads, link flags, capabilities
 * and control ids) without hardware. The sensors stream through the sensor
 * model (book2_lab_sensor.c); the ImgU has no buffers. Sensor names,
 * port order, control ranges and sizes marked synthetic are not Book 2
 * facts. Every state change userspace causes is appended to a root-only
 * debugfs log. Instances are never freed: the guest powers off after one
 * case, and old instances must outlive descriptors that still point at them.
 */

#include <linux/atomic.h>
#include <linux/debugfs.h>
#include <linux/init.h>
#include <linux/kstrtox.h>
#include <linux/limits.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/wait.h>
#include <media/ipu-bridge.h>
#include <media/media-device.h>
#include <media/media-entity.h>
#include <media/v4l2-async.h>
#include <media/v4l2-ctrls.h>
#include <media/v4l2-dev.h>
#include <media/v4l2-device.h>
#include <media/v4l2-fh.h>
#include <media/v4l2-fwnode.h>
#include <media/v4l2-ioctl.h>
#include <media/v4l2-subdev.h>

#include "book2_lab_hw.h"
#include "book2_lab_log.h"

#define SIM_PIPES 2
#define SIM_IMGU_NODES 5
#define SIM_SENSORS 3

/* From the pinned staging uapi header intel-ipu3.h. */
#define SIM_CID_INTEL_IPU3_MODE (V4L2_CID_USER_BASE + 0x10c0 + 1)
#define SIM_META_FMT_IPU3_PARAMS v4l2_fourcc('i', 'p', '3', 'p')
#define SIM_META_FMT_IPU3_STAT_3A v4l2_fourcc('i', 'p', '3', 's')

static unsigned int front_port;
module_param(front_port, uint, 0444);
MODULE_PARM_DESC(front_port, "CSI-2 port of the simulated front sensor (0 or 3)");

struct sim_instance;

struct sim_node {
	struct book2_lab_node lab;
	struct sim_instance *inst;
};

struct sim_handler {
	struct v4l2_ctrl_handler hdl;
	struct sim_node *node;
	bool quiet;	/* under the handler's lock: a reset the driver makes, not a set to record */
};

struct sim_sensor_desc {
	const char *pdev_name;
	const char *name;
	u32 code;
	u32 width, height;
	unsigned int frame_sizes;
	struct v4l2_rect native, active;
	s64 pixel_rate, link_freq;
	s32 exp_min, exp_max, exp_def;
	u32 gain_id;
	s32 gain_min, gain_max, gain_step, gain_def;
	bool digital_gain, white_balance, fwnode_props;
	s32 hblank, vblank_min, vblank_max, vblank_def;
	const char *const *patterns;
	unsigned int n_patterns;
	s32 orientation;
	bool strobe;	/* the OV7251: the strobe output, and an active format resets controls */
};

/* A port@<p> node with its endpoint@0, as include/media/ipu-bridge.h:27-44 build them. */
struct sim_fw_port {
	char name[16];
	struct software_node port, endpoint;
	struct property_entry props[4];
	struct software_node_ref_args remote[1];
};

/*
 * A root software node with its ports. The nodes are kobjects of one kset, so
 * every root's name ends in the instance id: a duplicate prints a stack trace.
 * The nodes of a replaced instance stay registered, like the instance.
 */
struct sim_fw_root {
	char name[32];
	struct software_node root;
};

struct sim_sensor {
	struct sim_node node;
	const struct sim_sensor_desc *desc;
	struct sim_fw_root fw;
	struct sim_fw_port fw_port;
	const struct software_node *fw_group[4];
	struct platform_device *pdev;
	struct v4l2_subdev sd;
	struct media_pad pad;
	struct sim_handler ctrls;
	struct v4l2_ctrl *exposure, *gain, *hblank, *vblank, *pixel_rate;
	struct lab_sensor lab;
	bool front;
};

struct sim_subdev {
	struct sim_node node;
	struct v4l2_subdev sd;
	struct media_pad pads[SIM_IMGU_NODES];
	struct sim_handler ctrls;
};

struct sim_video {
	struct sim_node node;
	struct video_device vdev;
	struct media_pad pad;
	const u32 *formats;
	unsigned int n_formats;
	u32 buf_type;
};

struct sim_instance {
	u32 id;
	/* The CIO2 device; the pinned driver, ported, owns its media graph. */
	struct sim_fw_root cio2_fw;
	struct sim_fw_port cio2_fw_ports[SIM_SENSORS];
	const struct software_node *cio2_fw_group[2 + 2 * SIM_SENSORS];
	struct platform_device *cio2_pdev, *imgu_pdev;
	struct media_device imgu_mdev;
	struct v4l2_device imgu_v4l2;
	struct sim_sensor sensors[SIM_SENSORS];
	struct sim_subdev imgu[SIM_PIPES];
	struct sim_video imgu_video[SIM_PIPES][SIM_IMGU_NODES];
	struct media_entity extra;
	struct media_pad extra_pad;
	bool extra_registered;
};

static struct sim_instance *sim_current;
static DEFINE_MUTEX(sim_control_lock);
static atomic_t sim_bump_armed = ATOMIC_INIT(0);
static atomic_t sim_media_armed = ATOMIC_INIT(0);
/* Serializes the extra media device; taken under the control lock or a subdev state lock. */
static DEFINE_MUTEX(sim_extra_lock);
static struct platform_device *sim_extra_pdev;
static struct media_device sim_extra_mdev;

static int sim_add_media(void);

/* Test-only pause points: after the front link enable or the front format set. */
enum { SIM_PAUSE_NONE, SIM_PAUSE_FRONT_LINK, SIM_PAUSE_FRONT_FMT };
static atomic_t sim_pause_point = ATOMIC_INIT(SIM_PAUSE_NONE);
static DECLARE_WAIT_QUEUE_HEAD(sim_pause_wq);
static bool sim_paused;

/* Hold the calling worker, once per arming, until the supervisor writes resume or 20 s pass. */
static void sim_pause(u32 instance, int point)
{
	if (atomic_cmpxchg(&sim_pause_point, point, SIM_PAUSE_NONE) != point)
		return;
	WRITE_ONCE(sim_paused, true);
	book2_lab_record_instance(instance, "control paused");
	if (wait_event_timeout(sim_pause_wq, !READ_ONCE(sim_paused), 20 * HZ))
		book2_lab_record_instance(instance, "control resumed");
	else
		book2_lab_record_instance(instance, "control pause-timeout");
	WRITE_ONCE(sim_paused, false);
}

static void sim_node_init(struct sim_node *node, struct sim_instance *inst, const char *name)
{
	node->inst = inst;
	book2_lab_node_init(&node->lab, inst->id, name);
}

/* Sensors, mirroring the pinned drivers' control ids and read-only flags. */

static const char *const ov5693_patterns[] = {
	"Disabled", "Random Data", "Colour Bars", "Colour Bars with Rolling Bar",
};
static const char *const ov8865_patterns[] = {
	"Disabled", "Random data", "Color bars", "Color bars with rolling bar",
	"Color squares", "Color squares with rolling bar",
};
static const char *const ov7251_patterns[] = { "Disabled", "Vertical Pattern Bars" };

enum { SENSOR_FRONT, SENSOR_IR, SENSOR_REAR };

static const struct sim_sensor_desc sim_sensor_descs[SIM_SENSORS] = {
	[SENSOR_FRONT] = {
		.pdev_name = "book2-lab-ov5693", .name = "ov5693 2-0036",
		.code = MEDIA_BUS_FMT_SBGGR10_1X10, .width = 2592, .height = 1944,
		.frame_sizes = 2,
		.native = { 0, 0, 2624, 1956 }, .active = { 16, 6, 2592, 1944 },
		.pixel_rate = 167680000, .link_freq = 419200000,
		/* Synthetic default VTS 1984; the driver computes it per mode. */
		.exp_min = 1, .exp_max = 1976, .exp_def = 1976,
		.gain_id = V4L2_CID_ANALOGUE_GAIN,
		.gain_min = 1, .gain_max = 127, .gain_step = 1, .gain_def = 8,
		.digital_gain = true, .fwnode_props = true,
		.hblank = 96, .vblank_min = 4, .vblank_max = 0xffff - 1944, .vblank_def = 40,
		.patterns = ov5693_patterns, .n_patterns = ARRAY_SIZE(ov5693_patterns),
		.orientation = V4L2_CAMERA_ORIENTATION_FRONT,
	},
	[SENSOR_IR] = {
		.pdev_name = "book2-lab-ov7251", .name = "ov7251 4-0060",
		.code = MEDIA_BUS_FMT_Y10_1X10, .width = 640, .height = 480,
		.frame_sizes = 1,
		.native = { 0, 0, 656, 496 }, .active = { 4, 4, 648, 488 },
		.pixel_rate = 48000000, .link_freq = 240000000,
		.exp_min = 1, .exp_max = 32, .exp_def = 32,
		.gain_id = V4L2_CID_GAIN,
		.gain_min = 16, .gain_max = 1023, .gain_step = 1, .gain_def = 16,
		/* Synthetic blanking. */
		.hblank = 128, .vblank_min = 20, .vblank_max = 0xffff - 480, .vblank_def = 1244,
		.patterns = ov7251_patterns, .n_patterns = ARRAY_SIZE(ov7251_patterns),
		.orientation = V4L2_CAMERA_ORIENTATION_FRONT,
		.strobe = true,
	},
	[SENSOR_REAR] = {
		.pdev_name = "book2-lab-ov8865", .name = "ov8865 3-0010",
		.code = MEDIA_BUS_FMT_SBGGR10_1X10, .width = 3264, .height = 2448,
		.frame_sizes = 1,
		.native = { 0, 0, 3296, 2528 }, .active = { 16, 40, 3264, 2448 },
		/* Synthetic rates, exposure, gain and blanking. */
		.pixel_rate = 288000000, .link_freq = 360000000,
		.exp_min = 2, .exp_max = 2496, .exp_def = 2496,
		.gain_id = V4L2_CID_ANALOGUE_GAIN,
		.gain_min = 128, .gain_max = 2048, .gain_step = 128, .gain_def = 128,
		.white_balance = true, .fwnode_props = true,
		.hblank = 576, .vblank_min = 48, .vblank_max = 0xffff - 2448, .vblank_def = 48,
		.patterns = ov8865_patterns, .n_patterns = ARRAY_SIZE(ov8865_patterns),
		.orientation = V4L2_CAMERA_ORIENTATION_BACK,
	},
};

static int sim_try_ctrl(struct v4l2_ctrl *ctrl)
{
	struct sim_handler *h = container_of(ctrl->handler, struct sim_handler, hdl);

	if (!h->quiet)
		book2_lab_node_record(&h->node->lab, "ctrl", "0x%x=%d", ctrl->id, ctrl->val);
	return 0;
}

/* The core calls this for a changed value only (v4l2-ctrls-core.c:2708-2711). */
static int sim_s_ctrl(struct v4l2_ctrl *ctrl)
{
	struct sim_handler *lab_h = container_of(ctrl->handler, struct sim_handler, hdl);

	if (ctrl->id == V4L2_CID_FLASH_STROBE_OE)
		book2_lab_sensor_strobe(&container_of(lab_h, struct sim_sensor, ctrls)->lab, ctrl->val);
	return 0;
}

static const struct v4l2_ctrl_ops sim_ctrl_ops = {
	.try_ctrl = sim_try_ctrl,
	.s_ctrl = sim_s_ctrl,
};

static int sim_sd_open(struct v4l2_subdev *sd, struct v4l2_subdev_fh *fh)
{
	struct sim_node *node = v4l2_get_subdevdata(sd);

	atomic_inc(&node->lab.opens);
	book2_lab_node_record(&node->lab, "open", "%s", "");
	return 0;
}

static int sim_sd_close(struct v4l2_subdev *sd, struct v4l2_subdev_fh *fh)
{
	struct sim_node *node = v4l2_get_subdevdata(sd);

	book2_lab_node_record(&node->lab, "release", "%s", "");
	atomic_dec(&node->lab.opens);
	return 0;
}

static void sim_extra_register(struct sim_instance *inst);

static int sim_sensor_init_state(struct v4l2_subdev *sd, struct v4l2_subdev_state *state)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);
	struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, 0);

	fmt->code = s->desc->code;
	fmt->width = s->desc->width;
	fmt->height = s->desc->height;
	fmt->field = V4L2_FIELD_NONE;
	fmt->colorspace = V4L2_COLORSPACE_RAW;
	return 0;
}

static int sim_sensor_enum_mbus_code(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				     struct v4l2_subdev_mbus_code_enum *code)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);

	if (code->index)
		return -EINVAL;
	code->code = s->desc->code;
	return 0;
}

static int sim_sensor_enum_frame_size(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				      struct v4l2_subdev_frame_size_enum *fse)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);

	if (fse->code != s->desc->code || fse->index >= s->desc->frame_sizes)
		return -EINVAL;
	fse->min_width = s->desc->width / (fse->index + 1);
	fse->min_height = s->desc->height / (fse->index + 1);
	fse->max_width = fse->min_width;
	fse->max_height = fse->min_height;
	return 0;
}

/* Sets CTRL to its default without a ctrl record, as a driver's own write is not userspace's. */
static void sim_ctrl_reset(struct sim_sensor *s, struct v4l2_ctrl *ctrl)
{
	v4l2_ctrl_lock(ctrl);
	s->ctrls.quiet = true;
	__v4l2_ctrl_s_ctrl(ctrl, ctrl->default_value);
	s->ctrls.quiet = false;
	v4l2_ctrl_unlock(ctrl);
}

static int sim_sensor_set_fmt(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
			      struct v4l2_subdev_format *format)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);
	const struct sim_sensor_desc *d = s->desc;
	struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, format->pad);
	bool half = d->frame_sizes > 1 && format->format.width <= d->width / 2 &&
		    format->format.height <= d->height / 2 && format->format.width;

	fmt->code = d->code;
	fmt->width = half ? d->width / 2 : d->width;
	fmt->height = half ? d->height / 2 : d->height;
	fmt->field = V4L2_FIELD_NONE;
	fmt->colorspace = V4L2_COLORSPACE_RAW;
	format->format = *fmt;
	book2_lab_node_record(&s->node.lab, "fmt", "%u %s 0x%x %ux%u", format->pad,
			format->which == V4L2_SUBDEV_FORMAT_ACTIVE ? "active" : "try",
			fmt->code, fmt->width, fmt->height);
	if (format->which == V4L2_SUBDEV_FORMAT_ACTIVE && s->front &&
	    atomic_xchg(&sim_bump_armed, 0)) {
		book2_lab_record_instance(s->node.inst->id, "control bump-fired");
		sim_extra_register(s->node.inst);
	}
	if (format->which == V4L2_SUBDEV_FORMAT_ACTIVE && s->front &&
	    atomic_xchg(&sim_media_armed, 0))
		book2_lab_record_instance(s->node.inst->id, "control media-%s",
					  sim_add_media() ? "failed" : "fired");
	if (format->which == V4L2_SUBDEV_FORMAT_ACTIVE && s->front)
		sim_pause(s->node.inst->id, SIM_PAUSE_FRONT_FMT);
	/* As the OV7251 backport's set_fmt does (ov7251.c:1270-1296 at 0126416f); the others only re-range. */
	if (format->which == V4L2_SUBDEV_FORMAT_ACTIVE && d->strobe) {
		sim_ctrl_reset(s, s->exposure);
		sim_ctrl_reset(s, s->gain);
		sim_ctrl_reset(s, s->vblank);
	}
	return 0;
}

static int sim_sensor_get_selection(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				    struct v4l2_subdev_selection *sel)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);

	if (sel->pad)
		return -EINVAL;
	switch (sel->target) {
	case V4L2_SEL_TGT_NATIVE_SIZE:
	case V4L2_SEL_TGT_CROP_BOUNDS:
		sel->r = s->desc->native;
		return 0;
	case V4L2_SEL_TGT_CROP_DEFAULT:
	case V4L2_SEL_TGT_CROP:
		sel->r = s->desc->active;
		return 0;
	default:
		return -EINVAL;
	}
}

static const struct v4l2_subdev_pad_ops sim_sensor_pad_ops = {
	.enum_mbus_code = sim_sensor_enum_mbus_code,
	.enum_frame_size = sim_sensor_enum_frame_size,
	.get_fmt = v4l2_subdev_get_fmt,
	.set_fmt = sim_sensor_set_fmt,
	.get_selection = sim_sensor_get_selection,
};

/* The core calls this once per level (v4l2-subdev.c:484-485); the sensor model streams. */
static int sim_sensor_s_stream(struct v4l2_subdev *sd, int enable)
{
	struct sim_sensor *s = container_of(sd, struct sim_sensor, sd);
	struct v4l2_subdev_state *state;
	u32 width = 0, height = 0;

	if (enable) {
		const struct v4l2_mbus_framefmt *fmt;

		state = v4l2_subdev_lock_and_get_active_state(sd);
		fmt = v4l2_subdev_state_get_format(state, 0);
		width = fmt->width;
		height = fmt->height;
		v4l2_subdev_unlock_state(state);
	}
	return book2_lab_sensor_stream(&s->lab, enable, width, height, v4l2_ctrl_g_ctrl(s->hblank),
				       v4l2_ctrl_g_ctrl(s->vblank), v4l2_ctrl_g_ctrl_int64(s->pixel_rate));
}

static const struct v4l2_subdev_video_ops sim_sensor_video_ops = { .s_stream = sim_sensor_s_stream };

static const struct v4l2_subdev_ops sim_sensor_ops = {
	.video = &sim_sensor_video_ops,
	.pad = &sim_sensor_pad_ops,
};

static const struct v4l2_subdev_internal_ops sim_sensor_internal_ops = {
	.init_state = sim_sensor_init_state,
	.open = sim_sd_open,
	.close = sim_sd_close,
};

/* CSI-2 receivers and ImgU pipes: formats and selections are recorded only. */

static int sim_bridge_init_state(struct v4l2_subdev *sd, struct v4l2_subdev_state *state)
{
	unsigned int pad;

	for (pad = 0; pad < sd->entity.num_pads; pad++) {
		struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, pad);

		fmt->code = MEDIA_BUS_FMT_SGRBG10_1X10;
		fmt->width = 1936;
		fmt->height = 1096;
		fmt->field = V4L2_FIELD_NONE;
	}
	return 0;
}

static int sim_bridge_set_fmt(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
			      struct v4l2_subdev_format *format)
{
	struct sim_node *node = v4l2_get_subdevdata(sd);
	struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, format->pad);

	*fmt = format->format;
	book2_lab_node_record(&node->lab, "fmt", "%u %s 0x%x %ux%u", format->pad,
			format->which == V4L2_SUBDEV_FORMAT_ACTIVE ? "active" : "try",
			fmt->code, fmt->width, fmt->height);
	return 0;
}

static int sim_bridge_set_selection(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				    struct v4l2_subdev_selection *sel)
{
	struct sim_node *node = v4l2_get_subdevdata(sd);

	book2_lab_node_record(&node->lab, "sel", "%u 0x%x %d,%d,%ux%u", sel->pad, sel->target,
			sel->r.left, sel->r.top, sel->r.width, sel->r.height);
	return 0;
}

static int sim_bridge_get_selection(struct v4l2_subdev *sd, struct v4l2_subdev_state *state,
				    struct v4l2_subdev_selection *sel)
{
	struct v4l2_mbus_framefmt *fmt = v4l2_subdev_state_get_format(state, sel->pad);

	sel->r = (struct v4l2_rect){ 0, 0, fmt->width, fmt->height };
	return 0;
}

static const struct v4l2_subdev_pad_ops sim_bridge_pad_ops = {
	.get_fmt = v4l2_subdev_get_fmt,
	.set_fmt = sim_bridge_set_fmt,
	.get_selection = sim_bridge_get_selection,
	.set_selection = sim_bridge_set_selection,
};

static const struct v4l2_subdev_ops sim_bridge_ops = { .pad = &sim_bridge_pad_ops };

static const struct v4l2_subdev_internal_ops sim_bridge_internal_ops = {
	.init_state = sim_bridge_init_state,
	.open = sim_sd_open,
	.close = sim_sd_close,
};

/* Video nodes: query and enumeration only, no buffers. */

static const u32 imgu_raw_formats[] = {
	V4L2_PIX_FMT_IPU3_SGRBG10, V4L2_PIX_FMT_IPU3_SGBRG10, V4L2_PIX_FMT_IPU3_SBGGR10,
	V4L2_PIX_FMT_IPU3_SRGGB10,
};
static const u32 imgu_yuv_formats[] = { V4L2_PIX_FMT_NV12 };
static const u32 imgu_params_formats[] = { SIM_META_FMT_IPU3_PARAMS };
static const u32 imgu_stat_formats[] = { SIM_META_FMT_IPU3_STAT_3A };

static int sim_video_open(struct file *file)
{
	struct sim_node *node = video_drvdata(file);
	int ret = v4l2_fh_open(file);

	if (ret)
		return ret;
	atomic_inc(&node->lab.opens);
	book2_lab_node_record(&node->lab, "open", "%s", "");
	return 0;
}

static int sim_video_release(struct file *file)
{
	struct sim_node *node = video_drvdata(file);

	book2_lab_node_record(&node->lab, "release", "%s", "");
	atomic_dec(&node->lab.opens);
	return v4l2_fh_release(file);
}

static const struct v4l2_file_operations sim_video_fops = {
	.owner = THIS_MODULE,
	.open = sim_video_open,
	.release = sim_video_release,
	.unlocked_ioctl = video_ioctl2,
};

static int sim_querycap(struct file *file, void *fh, struct v4l2_capability *cap)
{
	struct sim_video *v = video_drvdata(file);

	strscpy(cap->driver, "ipu3-imgu", sizeof(cap->driver));
	strscpy(cap->card, "ipu3-imgu", sizeof(cap->card));
	snprintf(cap->bus_info, sizeof(cap->bus_info), "platform:book2-lab-sim.%u", v->node.inst->id);
	return 0;
}

static int sim_enum_fmt(struct file *file, void *fh, struct v4l2_fmtdesc *f)
{
	struct sim_video *v = video_drvdata(file);

	if (f->type != v->buf_type || f->index >= v->n_formats)
		return -EINVAL;
	f->pixelformat = v->formats[f->index];
	/* The core has no names for the private IPU3 metadata formats. */
	if (f->pixelformat == SIM_META_FMT_IPU3_PARAMS)
		strscpy(f->description, "IPU3 processing parameters", sizeof(f->description));
	else if (f->pixelformat == SIM_META_FMT_IPU3_STAT_3A)
		strscpy(f->description, "IPU3 3A statistics", sizeof(f->description));
	return 0;
}

static int sim_g_fmt_mplane(struct file *file, void *fh, struct v4l2_format *f)
{
	struct sim_video *v = video_drvdata(file);
	struct v4l2_pix_format_mplane *pix = &f->fmt.pix_mp;
	bool yuv = v->formats == imgu_yuv_formats;

	if (f->type != v->buf_type)
		return -EINVAL;
	memset(pix, 0, sizeof(*pix));
	pix->width = yuv ? 1920 : 1936;
	pix->height = yuv ? 1080 : 1096;
	pix->pixelformat = v->formats[0];
	pix->field = V4L2_FIELD_NONE;
	pix->num_planes = 1;
	pix->plane_fmt[0].bytesperline = yuv ? 1920 : DIV_ROUND_UP(1936, 50) * 64;
	pix->plane_fmt[0].sizeimage = pix->plane_fmt[0].bytesperline * pix->height * (yuv ? 3 : 2) / 2;
	return 0;
}

static int sim_g_fmt_meta(struct file *file, void *fh, struct v4l2_format *f)
{
	struct sim_video *v = video_drvdata(file);

	if (f->type != v->buf_type)
		return -EINVAL;
	memset(&f->fmt.meta, 0, sizeof(f->fmt.meta));
	f->fmt.meta.dataformat = v->formats[0];
	f->fmt.meta.buffersize = 0x10000; /* synthetic */
	return 0;
}

static const struct v4l2_ioctl_ops sim_ioctl_ops = {
	.vidioc_querycap = sim_querycap,
	.vidioc_enum_fmt_vid_cap = sim_enum_fmt,
	.vidioc_enum_fmt_vid_out = sim_enum_fmt,
	.vidioc_enum_fmt_meta_cap = sim_enum_fmt,
	.vidioc_enum_fmt_meta_out = sim_enum_fmt,
	.vidioc_g_fmt_vid_cap_mplane = sim_g_fmt_mplane,
	.vidioc_g_fmt_vid_out_mplane = sim_g_fmt_mplane,
	.vidioc_g_fmt_meta_cap = sim_g_fmt_meta,
	.vidioc_g_fmt_meta_out = sim_g_fmt_meta,
};

/* Links. */

/* The log's link notifier calls this after it records the change. */
void book2_lab_sim_link_changed(struct media_link *link, u32 flags)
{
	/* As the log derives a record's instance: another driver may own mdev->dev's data. */
	u32 instance = book2_lab_instance(link->graph_obj.mdev->dev);

	/*
	 * Only sensor entities are sim_sensor subdevs; the pause follows the front
	 * link enable. This notifier runs under the CIO2 graph lock, so reading the
	 * topology or replacing the graph during this pause waits for the timeout:
	 * graph changes belong at the format pause.
	 */
	if (link->flags == flags && (flags & MEDIA_LNK_FL_ENABLED) &&
	    link->source->entity->function == MEDIA_ENT_F_CAM_SENSOR &&
	    container_of(media_entity_to_v4l2_subdev(link->source->entity), struct sim_sensor, sd)->front)
		sim_pause(instance, SIM_PAUSE_FRONT_LINK);
}

/* Registration. */

static int sim_media_init(struct media_device *mdev, struct platform_device *pdev,
			  const char *driver, const char *model)
{
	mdev->dev = &pdev->dev;
	strscpy(mdev->driver_name, driver, sizeof(mdev->driver_name));
	strscpy(mdev->model, model, sizeof(mdev->model));
	snprintf(mdev->bus_info, sizeof(mdev->bus_info), "platform:%s", dev_name(&pdev->dev));
	mdev->hw_revision = 0;
	mdev->ops = &book2_lab_media_ops;
	media_device_init(mdev);
	return 0;
}

static int sim_v4l2_init(struct v4l2_device *v4l2, struct media_device *mdev,
			 struct platform_device *pdev)
{
	snprintf(v4l2->name, sizeof(v4l2->name), "book2-lab %s", dev_name(&pdev->dev));
	v4l2->mdev = mdev;
	return v4l2_device_register(&pdev->dev, v4l2);
}

static int sim_subdev_register(struct sim_subdev *sub, struct sim_instance *inst,
			       struct v4l2_device *v4l2, const char *name, u32 function,
			       const unsigned long *pad_flags, unsigned int n_pads)
{
	unsigned int i;
	int ret;

	sim_node_init(&sub->node, inst, name);
	v4l2_subdev_init(&sub->sd, &sim_bridge_ops);
	sub->sd.internal_ops = &sim_bridge_internal_ops;
	sub->sd.flags |= V4L2_SUBDEV_FL_HAS_DEVNODE;
	sub->sd.owner = THIS_MODULE;
	sub->sd.dev = v4l2->dev;
	strscpy(sub->sd.name, name, sizeof(sub->sd.name));
	sub->sd.entity.function = function;
	v4l2_set_subdevdata(&sub->sd, &sub->node);
	for (i = 0; i < n_pads; i++)
		sub->pads[i].flags = pad_flags[i];
	ret = media_entity_pads_init(&sub->sd.entity, n_pads, sub->pads);
	if (ret)
		return ret;
	ret = v4l2_subdev_init_finalize(&sub->sd);
	if (ret)
		return ret;
	return v4l2_device_register_subdev(v4l2, &sub->sd);
}

static void sim_sensor_controls(struct sim_sensor *s)
{
	const struct sim_sensor_desc *d = s->desc;
	struct v4l2_ctrl_handler *hdl = &s->ctrls.hdl;
	struct v4l2_ctrl *ctrl;
	const s64 *link_freq = &d->link_freq;

	s->ctrls.node = &s->node;
	v4l2_ctrl_handler_init(hdl, 14);
	ctrl = v4l2_ctrl_new_int_menu(hdl, NULL, V4L2_CID_LINK_FREQ, 0, 0, link_freq);
	if (ctrl)
		ctrl->flags |= V4L2_CTRL_FLAG_READ_ONLY;
	s->pixel_rate = v4l2_ctrl_new_std(hdl, NULL, V4L2_CID_PIXEL_RATE, d->pixel_rate,
					  d->pixel_rate, 1, d->pixel_rate);
	s->exposure = v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_EXPOSURE, d->exp_min,
					d->exp_max, 1, d->exp_def);
	s->gain = v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, d->gain_id, d->gain_min, d->gain_max,
				    d->gain_step, d->gain_def);
	if (d->digital_gain)
		v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_DIGITAL_GAIN, 1, 4095, 1, 1024);
	if (d->white_balance) {
		v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_RED_BALANCE, 1, 32767, 1, 1024);
		v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_BLUE_BALANCE, 1, 32767, 1, 1024);
	}
	v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_HFLIP, 0, 1, 1, 0);
	v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_VFLIP, 0, 1, 1, 0);
	s->hblank = v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_HBLANK, d->hblank, d->hblank, 1,
				      d->hblank);
	if (s->hblank)
		s->hblank->flags |= V4L2_CTRL_FLAG_READ_ONLY;
	s->vblank = v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_VBLANK, d->vblank_min,
				      d->vblank_max, 1, d->vblank_def);
	v4l2_ctrl_new_std_menu_items(hdl, &sim_ctrl_ops, V4L2_CID_TEST_PATTERN,
				     d->n_patterns - 1, 0, 0, d->patterns);
	if (d->fwnode_props) {
		v4l2_ctrl_new_std_menu(hdl, &sim_ctrl_ops, V4L2_CID_CAMERA_ORIENTATION,
				       V4L2_CAMERA_ORIENTATION_EXTERNAL, 0, d->orientation);
		v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_CAMERA_SENSOR_ROTATION, 0, 0, 1, 0);
	}
	/* The OV7251 backport's strobe output (ov7251.c:1685-1687 at 0126416f): boolean, default 0. */
	if (d->strobe)
		v4l2_ctrl_new_std(hdl, &sim_ctrl_ops, V4L2_CID_FLASH_STROBE_OE, 0, 1, 1, 0);
	s->sd.ctrl_handler = hdl;
}

/* A record's instance is the platform device's id, so every device carries the instance id. */
static struct platform_device *sim_device_register(const char *name, u32 id,
						   const struct software_node *swnode)
{
	const struct platform_device_info info = { .name = name, .id = id, .swnode = swnode };

	return platform_device_register_full(&info);
}

static const u32 sim_data_lanes[] = { 1, 2 };

/* The CIO2 side needs data-lanes too: without it the driver programs zero lanes. */
static void sim_fw_port_init(struct sim_fw_port *p, const struct software_node *parent,
			     unsigned int port, const struct software_node *remote, bool sensor)
{
	unsigned int n = 0;

	snprintf(p->name, sizeof(p->name), "port@%u", port);
	p->port = NODE_PORT(p->name, parent);
	if (sensor)
		p->props[n++] = PROPERTY_ENTRY_U32("bus-type", V4L2_FWNODE_BUS_TYPE_CSI2_DPHY);
	p->props[n++] = PROPERTY_ENTRY_U32_ARRAY("data-lanes", sim_data_lanes);
	p->remote[0] = SOFTWARE_NODE_REFERENCE(remote);
	p->props[n++] = PROPERTY_ENTRY_REF_ARRAY("remote-endpoint", p->remote);
	p->endpoint = NODE_ENDPOINT("endpoint@0", &p->port, p->props);
}

static int sim_sensor_register(struct sim_sensor *s, struct sim_instance *inst,
			       const struct sim_sensor_desc *desc, bool front, unsigned int port)
{
	int ret;

	s->desc = desc;
	s->front = front;
	s->pdev = sim_device_register(desc->pdev_name, inst->id, &s->fw.root);
	if (IS_ERR(s->pdev))
		return PTR_ERR(s->pdev);
	/* Never released: a descriptor of the sensor can outlive its registration. */
	get_device(&s->pdev->dev);
	book2_lab_sensor_init(&s->lab, &s->pdev->dev, desc->name, &inst->cio2_pdev->dev, port,
			      desc->strobe);
	sim_node_init(&s->node, inst, desc->name);
	v4l2_subdev_init(&s->sd, &sim_sensor_ops);
	s->sd.internal_ops = &sim_sensor_internal_ops;
	s->sd.flags |= V4L2_SUBDEV_FL_HAS_DEVNODE;
	s->sd.owner = THIS_MODULE;
	/* sd.fwnode stays NULL: the async core takes the device's node, the root. */
	s->sd.dev = &s->pdev->dev;
	strscpy(s->sd.name, desc->name, sizeof(s->sd.name));
	s->sd.entity.function = MEDIA_ENT_F_CAM_SENSOR;
	v4l2_set_subdevdata(&s->sd, &s->node);
	sim_sensor_controls(s);
	if (s->ctrls.hdl.error)
		return s->ctrls.hdl.error;
	s->pad.flags = MEDIA_PAD_FL_SOURCE;
	ret = media_entity_pads_init(&s->sd.entity, 1, &s->pad);
	if (ret)
		return ret;
	ret = v4l2_subdev_init_finalize(&s->sd);
	if (ret)
		return ret;
	/* The CIO2 driver's notifier binds it and, with the last sensor, links and publishes all. */
	return v4l2_async_register_subdev_sensor(&s->sd);
}

static int sim_video_register(struct sim_video *v, struct sim_instance *inst,
			      struct v4l2_device *v4l2, const char *name, u32 buf_type,
			      u32 caps, const u32 *formats, unsigned int n_formats)
{
	bool output = buf_type == V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE ||
		      buf_type == V4L2_BUF_TYPE_META_OUTPUT;
	int ret;

	sim_node_init(&v->node, inst, name);
	v->formats = formats;
	v->n_formats = n_formats;
	v->buf_type = buf_type;
	strscpy(v->vdev.name, name, sizeof(v->vdev.name));
	v->vdev.fops = &sim_video_fops;
	v->vdev.ioctl_ops = &sim_ioctl_ops;
	v->vdev.v4l2_dev = v4l2;
	v->vdev.release = video_device_release_empty;
	v->vdev.vfl_dir = output ? VFL_DIR_TX : VFL_DIR_RX;
	v->vdev.device_caps = caps;
	v->pad.flags = output ? MEDIA_PAD_FL_SOURCE : MEDIA_PAD_FL_SINK;
	ret = media_entity_pads_init(&v->vdev.entity, 1, &v->pad);
	if (ret)
		return ret;
	/* video_drvdata() returns this sim_video, whose first member is the node. */
	video_set_drvdata(&v->vdev, v);
	return video_register_device(&v->vdev, VFL_TYPE_VIDEO, -1);
}

static const struct {
	const char *suffix;
	u32 buf_type;
	u32 caps;
	const u32 *formats;
	unsigned int n_formats;
	bool immutable;
} sim_imgu_nodes[SIM_IMGU_NODES] = {
	{ "input", V4L2_BUF_TYPE_VIDEO_OUTPUT_MPLANE, V4L2_CAP_VIDEO_OUTPUT_MPLANE,
	  imgu_raw_formats, ARRAY_SIZE(imgu_raw_formats), false },
	{ "parameters", V4L2_BUF_TYPE_META_OUTPUT, V4L2_CAP_META_OUTPUT,
	  imgu_params_formats, ARRAY_SIZE(imgu_params_formats), false },
	{ "output", V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_CAPTURE_MPLANE,
	  imgu_yuv_formats, ARRAY_SIZE(imgu_yuv_formats), true },
	{ "viewfinder", V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE, V4L2_CAP_VIDEO_CAPTURE_MPLANE,
	  imgu_yuv_formats, ARRAY_SIZE(imgu_yuv_formats), false },
	{ "3a stat", V4L2_BUF_TYPE_META_CAPTURE, V4L2_CAP_META_CAPTURE,
	  imgu_stat_formats, ARRAY_SIZE(imgu_stat_formats), false },
};

static const char *const sim_imgu_modes[] = { "Video mode", "Still mode" };

static int sim_imgu_register(struct sim_instance *inst, unsigned int pipe)
{
	static const unsigned long pads[SIM_IMGU_NODES] = {
		MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SINK, MEDIA_PAD_FL_SOURCE,
		MEDIA_PAD_FL_SOURCE, MEDIA_PAD_FL_SOURCE,
	};
	const struct v4l2_ctrl_config mode = {
		.ops = &sim_ctrl_ops, .id = SIM_CID_INTEL_IPU3_MODE, .name = "IPU3 Pipe Mode",
		.type = V4L2_CTRL_TYPE_MENU, .max = ARRAY_SIZE(sim_imgu_modes) - 1, .def = 0,
		.qmenu = sim_imgu_modes,
	};
	struct sim_subdev *sub = &inst->imgu[pipe];
	char name[48];
	unsigned int i;
	int ret;

	snprintf(name, sizeof(name), "ipu3-imgu %u", pipe);
	sub->ctrls.node = &sub->node;
	v4l2_ctrl_handler_init(&sub->ctrls.hdl, 1);
	v4l2_ctrl_new_custom(&sub->ctrls.hdl, &mode, NULL);
	if (sub->ctrls.hdl.error)
		return sub->ctrls.hdl.error;
	sub->sd.ctrl_handler = &sub->ctrls.hdl;
	ret = sim_subdev_register(sub, inst, &inst->imgu_v4l2, name,
				  MEDIA_ENT_F_PROC_VIDEO_STATISTICS, pads, SIM_IMGU_NODES);
	if (ret)
		return ret;
	for (i = 0; i < SIM_IMGU_NODES; i++) {
		snprintf(name, sizeof(name), "ipu3-imgu %u %s", pipe, sim_imgu_nodes[i].suffix);
		ret = sim_video_register(&inst->imgu_video[pipe][i], inst, &inst->imgu_v4l2, name,
					 sim_imgu_nodes[i].buf_type,
					 sim_imgu_nodes[i].caps | V4L2_CAP_STREAMING | V4L2_CAP_IO_MC,
					 sim_imgu_nodes[i].formats, sim_imgu_nodes[i].n_formats);
		if (ret)
			return ret;
	}
	return 0;
}

static int sim_imgu_links(struct sim_instance *inst, unsigned int pipe)
{
	struct media_entity *sd = &inst->imgu[pipe].sd.entity;
	unsigned int i;
	int ret;

	for (i = 0; i < SIM_IMGU_NODES; i++) {
		struct media_entity *vdev = &inst->imgu_video[pipe][i].vdev.entity;
		u32 flags = sim_imgu_nodes[i].immutable ?
			    MEDIA_LNK_FL_ENABLED | MEDIA_LNK_FL_IMMUTABLE : 0;

		if (inst->imgu_video[pipe][i].pad.flags & MEDIA_PAD_FL_SOURCE)
			ret = media_create_pad_link(vdev, 0, sd, i, flags);
		else
			ret = media_create_pad_link(sd, i, vdev, 0, flags);
		if (ret)
			return ret;
	}
	return 0;
}

/* The CIO2 driver's media device, through the front sensor it bound; NULL before that. */
static struct media_device *sim_cio2_media(struct sim_instance *inst)
{
	return inst->sensors[SENSOR_FRONT].sd.entity.graph_obj.mdev;
}

/* The firmware graph: a CIO2 port per sensor, each endpoint naming the other. */
static int sim_fw_register(struct sim_instance *inst, const unsigned int *ports)
{
	unsigned int i, n = 0;
	int ret;

	snprintf(inst->cio2_fw.name, sizeof(inst->cio2_fw.name), "book2-lab-cio2-%u", inst->id);
	inst->cio2_fw.root = NODE_SENSOR(inst->cio2_fw.name, NULL);
	inst->cio2_fw_group[n++] = &inst->cio2_fw.root;
	for (i = 0; i < SIM_SENSORS; i++) {
		struct sim_sensor *s = &inst->sensors[i];

		snprintf(s->fw.name, sizeof(s->fw.name), "%s-%u", sim_sensor_descs[i].pdev_name, inst->id);
		s->fw.root = NODE_SENSOR(s->fw.name, NULL);
		sim_fw_port_init(&inst->cio2_fw_ports[i], &inst->cio2_fw.root, ports[i],
				 &s->fw_port.endpoint, false);
		sim_fw_port_init(&s->fw_port, &s->fw.root, 0, &inst->cio2_fw_ports[i].endpoint, true);
		inst->cio2_fw_group[n++] = &inst->cio2_fw_ports[i].port;
		inst->cio2_fw_group[n++] = &inst->cio2_fw_ports[i].endpoint;
		s->fw_group[0] = &s->fw.root;
		s->fw_group[1] = &s->fw_port.port;
		s->fw_group[2] = &s->fw_port.endpoint;
	}
	/* The sensors' nodes first: the CIO2 probe follows its endpoints to them. */
	for (i = 0; i < SIM_SENSORS; i++) {
		ret = software_node_register_node_group(inst->sensors[i].fw_group);
		if (ret)
			return ret;
	}
	return software_node_register_node_group(inst->cio2_fw_group);
}

static struct sim_instance *sim_instance_create(u32 id)
{
	const unsigned int ports[SIM_SENSORS] = {
		[SENSOR_FRONT] = front_port, [SENSOR_IR] = 1, [SENSOR_REAR] = 2,
	};
	struct sim_instance *inst;
	unsigned int i;
	int ret;

	inst = kzalloc(sizeof(*inst), GFP_KERNEL);
	if (!inst)
		return ERR_PTR(-ENOMEM);
	inst->id = id;
	ret = sim_fw_register(inst, ports);
	if (ret)
		return ERR_PTR(ret);
	/* The ported driver probes here and registers its media device first, as before. */
	inst->cio2_pdev = sim_device_register("book2-lab-cio2", id, &inst->cio2_fw.root);
	inst->imgu_pdev = sim_device_register("book2-lab-imgu", id, NULL);
	if (IS_ERR(inst->cio2_pdev) || IS_ERR(inst->imgu_pdev) ||
	    !inst->cio2_pdev->dev.driver || !inst->imgu_pdev->dev.driver)
		return ERR_PTR(-ENODEV);
	platform_set_drvdata(inst->imgu_pdev, inst);
	sim_media_init(&inst->imgu_mdev, inst->imgu_pdev, "ipu3-imgu", "ipu3-imgu");
	ret = sim_v4l2_init(&inst->imgu_v4l2, &inst->imgu_mdev, inst->imgu_pdev);
	for (i = 0; !ret && i < SIM_SENSORS; i++)
		ret = sim_sensor_register(&inst->sensors[i], inst, &sim_sensor_descs[i],
					  i == SENSOR_FRONT, ports[i]);
	/* The last sensor completed the CIO2 notifier: links and device nodes exist. */
	for (i = 0; !ret && i < SIM_SENSORS; i++)
		if (!inst->sensors[i].sd.devnode || !sim_cio2_media(inst))
			ret = -ENODEV;
	for (i = 0; !ret && i < SIM_PIPES; i++)
		ret = sim_imgu_register(inst, i);
	if (!ret)
		ret = v4l2_device_register_subdev_nodes(&inst->imgu_v4l2);
	for (i = 0; !ret && i < SIM_PIPES; i++)
		ret = sim_imgu_links(inst, i);
	if (!ret)
		ret = media_device_register(&inst->imgu_mdev);
	return ret ? ERR_PTR(ret) : inst;
}

/* The sensors leave the CIO2 graph, then the CIO2 device goes, which runs the driver's removal. */
static void sim_instance_unregister(struct sim_instance *inst)
{
	unsigned int i, j;

	for (i = 0; i < SIM_SENSORS; i++) {
		v4l2_async_unregister_subdev(&inst->sensors[i].sd);
		platform_device_unregister(inst->sensors[i].pdev);
	}
	platform_device_unregister(inst->cio2_pdev);
	media_device_unregister(&inst->imgu_mdev);
	for (i = 0; i < SIM_PIPES; i++)
		for (j = 0; j < SIM_IMGU_NODES; j++)
			video_unregister_device(&inst->imgu_video[i][j].vdev);
	v4l2_device_unregister(&inst->imgu_v4l2);
}

static void sim_extra_register(struct sim_instance *inst)
{
	struct media_device *mdev = sim_cio2_media(inst);

	if (inst->extra_registered || !mdev)
		return;
	/* A lens appearing late, as a VCM would; a defined function avoids a core warning. */
	inst->extra.name = "book2-lab-extra";
	inst->extra.function = MEDIA_ENT_F_LENS;
	inst->extra_pad.flags = MEDIA_PAD_FL_SINK;
	if (media_entity_pads_init(&inst->extra, 1, &inst->extra_pad) ||
	    media_device_register_entity(mdev, &inst->extra))
		return;
	inst->extra_registered = true;
}

static int sim_add_media(void)
{
	guard(mutex)(&sim_extra_lock);
	if (sim_extra_pdev)
		return -EBUSY;
	sim_extra_pdev = platform_device_register_simple("book2-lab-extra", 0, NULL, 0);
	if (IS_ERR(sim_extra_pdev))
		return PTR_ERR(sim_extra_pdev);
	if (!sim_extra_pdev->dev.driver)
		return -ENODEV;
	sim_media_init(&sim_extra_mdev, sim_extra_pdev, "book2-lab-extra", "book2-lab-extra");
	sim_extra_mdev.ops = NULL;
	return media_device_register(&sim_extra_mdev);
}

/* debugfs: control (write), root only; effects and open_counts are the log's. */

/* "fault <name>" or "fault <name> <n>": arms a fault of the models; it records when it fires. */
static int sim_fault(struct sim_instance *inst, const char *text)
{
	char buf[32], *arg = buf, *name;
	unsigned int n;

	strscpy(buf, text, sizeof(buf));
	name = strsep(&arg, " ");

	/* The optics model's faults take no number. */
	if (!strcmp(name, "cutoff-missing") || !strcmp(name, "detector-absent"))
		return arg ? -EINVAL : book2_lab_optics_arm(name);
	if (!arg)
		return book2_lab_cio2_arm(&inst->cio2_pdev->dev, name, -1);
	if (kstrtouint(arg, 10, &n) || n > INT_MAX)
		return -EINVAL;
	return book2_lab_cio2_arm(&inst->cio2_pdev->dev, name, n);
}

static ssize_t sim_control_write(struct file *file, const char __user *ubuf, size_t len,
				 loff_t *ppos)
{
	struct sim_instance *next;
	char buf[32];
	const char *cmd;
	int ret = 0;

	if (len == 0 || len >= sizeof(buf))
		return -EINVAL;
	if (copy_from_user(buf, ubuf, len))
		return -EFAULT;
	buf[len] = '\0';
	cmd = strim(buf);

	mutex_lock(&sim_control_lock);
	if (!sim_current) {
		ret = -ENODEV;
	} else if (!strcmp(cmd, "replace")) {
		book2_lab_record_instance(sim_current->id, "control replace");
		sim_instance_unregister(sim_current);
		next = sim_instance_create(sim_current->id + 1);
		if (IS_ERR(next)) {
			ret = PTR_ERR(next);
			sim_current = NULL;
		} else {
			sim_current = next;
		}
	} else if (!strcmp(cmd, "add-entity")) {
		book2_lab_record_instance(sim_current->id, "control add-entity");
		sim_extra_register(sim_current);
		ret = sim_current->extra_registered ? 0 : -EIO;
	} else if (!strcmp(cmd, "add-media")) {
		book2_lab_record_instance(sim_current->id, "control add-media");
		ret = sim_add_media();
	} else if (!strcmp(cmd, "bump-on-front-fmt")) {
		book2_lab_record_instance(sim_current->id, "control bump-on-front-fmt");
		atomic_set(&sim_bump_armed, 1);
	} else if (!strcmp(cmd, "add-media-on-front-fmt")) {
		book2_lab_record_instance(sim_current->id, "control add-media-on-front-fmt");
		atomic_set(&sim_media_armed, 1);
	} else if (!strcmp(cmd, "canary")) {
		book2_lab_record_instance(sim_current->id, "control canary");
	} else if (!strcmp(cmd, "pause-on-front-link")) {
		book2_lab_record_instance(sim_current->id, "control pause-on-front-link");
		atomic_set(&sim_pause_point, SIM_PAUSE_FRONT_LINK);
	} else if (!strcmp(cmd, "pause-on-front-fmt")) {
		book2_lab_record_instance(sim_current->id, "control pause-on-front-fmt");
		atomic_set(&sim_pause_point, SIM_PAUSE_FRONT_FMT);
	} else if (!strncmp(cmd, "fault ", 6)) {
		ret = sim_fault(sim_current, cmd + 6);
	} else if (!strcmp(cmd, "cutoff engage") || !strcmp(cmd, "cutoff release") ||
		   !strcmp(cmd, "detector calibrate")) {
		/* The optics model records each command itself, as model-optics. */
		ret = book2_lab_optics_command(cmd);
	} else if (!strcmp(cmd, "resume")) {
		book2_lab_record_instance(sim_current->id, "control resume");
		WRITE_ONCE(sim_paused, false);
		wake_up(&sim_pause_wq);
	} else {
		ret = -EINVAL;
	}
	mutex_unlock(&sim_control_lock);
	return ret ? ret : (ssize_t)len;
}

static const struct file_operations sim_control_fops = {
	.owner = THIS_MODULE,
	.write = sim_control_write,
	.llseek = noop_llseek,
};

/* debugfs: ports and model-optics, the models' state, root only. */

static int sim_ports_show(struct seq_file *m, void *unused)
{
	guard(mutex)(&sim_control_lock);
	if (!sim_current)
		return -ENODEV;
	book2_lab_cio2_ports_show(m, &sim_current->cio2_pdev->dev);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sim_ports);

static int sim_model_optics_show(struct seq_file *m, void *unused)
{
	book2_lab_sensor_optics_show(m);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(sim_model_optics);

/*
 * Media and V4L2 cores expect the media device's parent to be bound to a
 * driver (subdev_open() takes mdev->dev->driver->owner), as real drivers are.
 * Unbinding through sysfs is suppressed.
 */
static int sim_platform_probe(struct platform_device *pdev)
{
	return 0;
}

static const struct platform_device_id sim_platform_ids[] = {
	{ "book2-lab-imgu" }, { "book2-lab-extra" }, { }
};

static struct platform_driver sim_platform_driver = {
	.probe = sim_platform_probe,
	.id_table = sim_platform_ids,
	.driver = { .name = "book2-lab-sim", .suppress_bind_attrs = true },
};

static int __init sim_init(void)
{
	struct dentry *dir;
	struct sim_instance *inst;
	int ret;

	if (front_port != 0 && front_port != 3) {
		pr_err("book2_lab_sim: front_port must be 0 or 3\n");
		return -EINVAL;
	}
	book2_lab_sensor_setup();
	ret = platform_driver_register(&sim_platform_driver);
	if (!ret)
		ret = book2_lab_cio2_register();
	if (ret)
		return ret;
	inst = sim_instance_create(1);
	if (IS_ERR(inst)) {
		pr_err("book2_lab_sim: graph registration failed: %ld\n", PTR_ERR(inst));
		return PTR_ERR(inst);
	}
	sim_current = inst;
	dir = debugfs_create_dir("book2_lab_sim", NULL);
	book2_lab_log_debugfs(dir);
	debugfs_create_file("control", 0200, dir, NULL, &sim_control_fops);
	debugfs_create_file("ports", 0400, dir, NULL, &sim_ports_fops);
	debugfs_create_file("model-optics", 0400, dir, NULL, &sim_model_optics_fops);
	return 0;
}
device_initcall(sim_init);
