// SPDX-License-Identifier: GPL-2.0-only
/*
 * The simulated hardware the lab port of the pinned ipu3-cio2 driver calls
 * (cio2-port.patch): its register accessors, its base and interrupt line,
 * and the call that stops the model when the driver is removed. Also the
 * sensor model, whose frame timers drive the DMA model through
 * book2_lab_frame().
 */
#ifndef BOOK2_LAB_HW_H
#define BOOK2_LAB_HW_H

#include <linux/compiler_types.h>
#include <linux/hrtimer.h>
#include <linux/init.h>
#include <linux/list.h>
#include <linux/platform_device.h>
#include <linux/types.h>

struct device;
struct seq_file;

u32 book2_lab_cio2_readl(const volatile void __iomem *addr);
void book2_lab_cio2_writel(u32 value, const volatile void __iomem *addr);

/* Whether a device that has no base yet can still get one: slots are never freed. */
bool book2_lab_cio2_slot_free(void);
/* Takes a reference to DEV that is never released and prepares the device once. */
void __iomem *book2_lab_cio2_base(struct device *dev);
/* The device's simulated interrupt line, or a negative errno; DEV must have a base. */
int book2_lab_cio2_irq(struct device *dev);
/* The first statement of the driver's removal: cancels the sensors' timers, disables the DMA. */
void book2_lab_cio2_removed(struct device *dev);

/* Defined by cio2-port.patch: registers the lab CIO2 platform driver. */
int __init book2_lab_cio2_register(void);

/* When DMA_HALTED follows a write that clears DMA_EN of a running DMA. */
enum book2_lab_cio2_halt {
	BOOK2_LAB_CIO2_HALT_AT_ONCE,	/* the default */
	BOOK2_LAB_CIO2_HALT_LATE,	/* at the fourth read of CDMAC0 after the request */
	BOOK2_LAB_CIO2_HALT_NEVER,
};

/* Selects the halt of DEV's DMA until changed again; -ENODEV when DEV has no base. */
int book2_lab_cio2_set_halt(struct device *dev, enum book2_lab_cio2_halt halt);
/* Registered by the sensor model: cancels the frame timers of the sensors of CIO2_DEV. */
void book2_lab_cio2_set_timer_cancel(void (*cancel)(struct device *cio2_dev));

/*
 * Arms fault NAME of DEV's models, firing at frame N (negative: none given):
 * "dma-empty-entry <s>"; without a number "dma-halt-late", "dma-halt-never" and
 * "receiver-disable-stuck" of the CIO2 model, "sensor-start-fail" and
 * "sensor-stop-fail" of the sensor model. Each fires once. -EINVAL for any other
 * fault or number, -ENODEV when DEV has no base.
 */
int book2_lab_cio2_arm(struct device *dev, const char *name, int n);
/* One "<port> sensor=<state> receiver=<0 or 1> backend=<0 or 1>" line per port of DEV. */
void book2_lab_cio2_ports_show(struct seq_file *m, struct device *dev);

/* The sensor model (book2_lab_sensor.c). */

enum lab_sensor_power { LAB_SENSOR_OFF, LAB_SENSOR_STANDBY, LAB_SENSOR_STREAMING };

/* One simulated sensor's streaming state; the simulator embeds one in each sensor. */
struct lab_sensor {
	struct device *dev;		/* the sensor's platform device, whose id is the instance */
	char name[48];			/* the entity name, labelled in its records */
	struct device *cio2;		/* the CIO2 device whose port receives the frames */
	unsigned int port;
	bool strobe;			/* has the OV7251 strobe output */
	bool strobe_cached, strobe_reg;
	enum lab_sensor_power power;
	/* Set before the timer starts; then read by the timer and the DMA model only. */
	unsigned int width, height;
	ktime_t period, readout;
	unsigned int frame;		/* the sensor's frame number s: frames started since s_stream(1) */
	bool in_frame;			/* frame - 1 has started and not ended */
	struct hrtimer timer;
	struct list_head list;
};

/* Registers the sensor's timer cancel with the CIO2 model; called once, before any sensor. */
void book2_lab_sensor_setup(void);
void book2_lab_sensor_init(struct lab_sensor *s, struct device *dev, const char *name,
			   struct device *cio2, unsigned int port, bool strobe);
/*
 * Arms "sensor-start-fail" or "sensor-stop-fail" for the next s_stream(1) or
 * s_stream(0) of a sensor of CIO2; -EINVAL for any other name.
 */
int book2_lab_sensor_arm(struct device *cio2, const char *name);
/* s_stream: the timer runs from the active format and the blanking and pixel rate controls. */
int book2_lab_sensor_stream(struct lab_sensor *s, bool on, u32 width, u32 height, s32 hblank,
			    s32 vblank, s64 pixel_rate);
/* "streaming", "standby" or "off" for the sensor on PORT of CIO2; "off" when none is. */
const char *book2_lab_sensor_power(struct device *cio2, unsigned int port);
/* "emitter <lit or dark> detector <on or off> calibrated <0 or 1> cutoff <...> strobe <0 or 1> seq <n>" */
void book2_lab_sensor_optics_show(struct seq_file *m);
/*
 * The s_ctrl of V4L2_CID_FLASH_STROBE_OE with a value that differs from the
 * cache: cached, and written to the strobe register while streaming. Returns
 * -EIO when strobe-disarm-fail is armed for a streaming disarm, leaving the
 * cache and register set.
 */
int book2_lab_sensor_strobe(struct lab_sensor *s, bool on);
/*
 * The optics model (book2_lab_sensor.c), a model and not optics evidence:
 * "cutoff engage", "cutoff release" or "detector calibrate"; -EINVAL for any
 * other command.
 */
int book2_lab_optics_command(const char *cmd);
/* Arms "cutoff-missing", "detector-absent" or "strobe-disarm-fail"; -EINVAL for any other name. */
int book2_lab_optics_arm(const char *name);

/* The one call the sensor makes into the DMA model: the start or the end of its frame FRAME. */
void book2_lab_frame(struct lab_sensor *s, unsigned int frame, bool end);

/* The behavioral ImgU (book2_lab_imgu.c). */

struct book2_lab_imgu;
struct v4l2_device;

/*
 * Registers both pipes of an ImgU on V4L2, whose device is the ImgU's platform
 * device: each pipe's subdevice and five video nodes, the subdevice nodes and
 * the links. The caller registers the media device. An ERR_PTR on failure.
 */
struct book2_lab_imgu *book2_lab_imgu_register(struct v4l2_device *v4l2, u32 instance);
int book2_lab_imgu_arm(struct book2_lab_imgu *imgu, const char *name);
/* Stops and unregisters every node; called before the ImgU's media device is unregistered. */
void book2_lab_imgu_unregister(struct book2_lab_imgu *imgu);

#endif
