// SPDX-License-Identifier: GPL-2.0-only
/*
 * The Book 2 lab's sensor model: streaming, frame timing and the OV7251
 * strobe. Each sensor has one hard hrtimer, as drivers/iio/trigger/
 * iio-trig-hrtimer.c sets one up. s_stream(1) starts it; a frame starts at
 * each period, (height + VBLANK) line times of (width + HBLANK) / PIXEL_RATE,
 * and ends height line times later, so no frame record can precede the
 * stream-on record. Frame delivery runs in the timer callback, in hard
 * interrupt context, through book2_lab_frame(). Exposure is not modelled.
 * Two faults fire once in s_stream: sensor-start-fail refuses the streaming
 * bit after the strobe write, sensor-stop-fail refuses the standby write.
 * The strobe control arrives later: the cache stays 0, so the emitter stays
 * dark and the optics model holds its state before any record.
 */

#include <linux/hrtimer.h>
#include <linux/ktime.h>
#include <linux/list.h>
#include <linux/math64.h>
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <linux/string.h>

#include "book2_lab_hw.h"
#include "book2_lab_log.h"

static LIST_HEAD(book2_lab_sensors);
static DEFINE_MUTEX(book2_lab_sensors_lock);	/* the list and the faults; sensors are never freed */
static struct lab_sensor *book2_lab_strobe_sensor;	/* the last OV7251 registered */
/* The armed sensor faults, for the sensors of one CIO2 device. */
static struct {
	struct device *cio2;
	bool start_fail, stop_fail;
} book2_lab_sensor_faults;

static enum hrtimer_restart book2_lab_sensor_tick(struct hrtimer *timer)
{
	struct lab_sensor *s = container_of(timer, struct lab_sensor, timer);

	/* Forwarding from now skips the periods an overrunning callback missed. */
	if (!s->in_frame) {
		s->in_frame = true;
		book2_lab_frame(s, s->frame, false);
		hrtimer_forward_now(timer, s->readout);
	} else {
		s->in_frame = false;
		book2_lab_frame(s, s->frame++, true);
		hrtimer_forward_now(timer, ktime_sub(s->period, s->readout));
	}
	return HRTIMER_RESTART;
}

/*
 * The removal of CIO2's driver: nothing of the model may touch its tables
 * afterwards. A sensor whose timer stops no longer streams.
 */
static void book2_lab_sensors_cancel(struct device *cio2)
{
	struct lab_sensor *s;

	guard(mutex)(&book2_lab_sensors_lock);
	list_for_each_entry(s, &book2_lab_sensors, list) {
		if (s->cio2 != cio2)
			continue;
		hrtimer_cancel(&s->timer);
		s->in_frame = false;
		if (READ_ONCE(s->power) == LAB_SENSOR_STREAMING)
			WRITE_ONCE(s->power, LAB_SENSOR_STANDBY);
	}
}

int book2_lab_sensor_arm(struct device *cio2, const char *name)
{
	bool start = !strcmp(name, "sensor-start-fail");

	if (!start && strcmp(name, "sensor-stop-fail"))
		return -EINVAL;
	guard(mutex)(&book2_lab_sensors_lock);
	if (book2_lab_sensor_faults.cio2 != cio2) {
		book2_lab_sensor_faults.cio2 = cio2;
		book2_lab_sensor_faults.start_fail = false;
		book2_lab_sensor_faults.stop_fail = false;
	}
	if (start)
		book2_lab_sensor_faults.start_fail = true;
	else
		book2_lab_sensor_faults.stop_fail = true;
	return 0;
}

/* Whether the fault armed for S's s_stream(ON) fires now; it disarms as it fires. */
static bool book2_lab_sensor_fault(struct lab_sensor *s, bool on)
{
	bool *armed = on ? &book2_lab_sensor_faults.start_fail : &book2_lab_sensor_faults.stop_fail;

	guard(mutex)(&book2_lab_sensors_lock);
	if (book2_lab_sensor_faults.cio2 != s->cio2 || !*armed)
		return false;
	*armed = false;
	return true;
}

void book2_lab_sensor_setup(void)
{
	book2_lab_cio2_set_timer_cancel(book2_lab_sensors_cancel);
}

void book2_lab_sensor_init(struct lab_sensor *s, struct device *dev, const char *name,
			   struct device *cio2, unsigned int port, bool strobe)
{
	s->dev = dev;
	strscpy(s->name, name, sizeof(s->name));
	s->cio2 = cio2;
	s->port = port;
	s->strobe = strobe;
	s->power = LAB_SENSOR_OFF;
	hrtimer_setup(&s->timer, book2_lab_sensor_tick, CLOCK_MONOTONIC, HRTIMER_MODE_REL_HARD);
	guard(mutex)(&book2_lab_sensors_lock);
	list_add_tail(&s->list, &book2_lab_sensors);
	if (strobe)
		book2_lab_strobe_sensor = s;
}

int book2_lab_sensor_stream(struct lab_sensor *s, bool on, u32 width, u32 height, s32 hblank,
			    s32 vblank, s64 pixel_rate)
{
	u64 line;
	bool fail;

	if (!on) {
		if (book2_lab_sensor_fault(s, false)) {
			/* sensor-stop-fail: the standby write is refused, so the timer runs on. */
			book2_lab_record(s->dev, "fault sensor-stop-fail fired");
			book2_lab_dev_record(s->dev, s->name, "sensor", "standby failed");
			return -EIO;
		}
		hrtimer_cancel(&s->timer);
		s->in_frame = false;
		/* The standby register only; the strobe register and its cache stay. */
		WRITE_ONCE(s->power, LAB_SENSOR_STANDBY);
		book2_lab_dev_record(s->dev, s->name, "sensor", "standby");
		return 0;
	}
	if (pixel_rate <= 0 || hblank < 0 || vblank < 0)
		return -EINVAL;
	/*
	 * A refused standby leaves the timer running, and the core then counts the
	 * sensor as stopped: stop that timer before its fields change under it.
	 */
	hrtimer_cancel(&s->timer);
	/* Line time in picoseconds keeps the period exact to within a nanosecond. */
	line = div64_u64((u64)(width + hblank) * 1000 * NSEC_PER_SEC, pixel_rate);
	s->width = width;
	s->height = height;
	s->period = ns_to_ktime(div_u64(line * (height + vblank), 1000));
	s->readout = ns_to_ktime(div_u64(line * height, 1000));
	s->frame = 0;
	s->in_frame = false;
	fail = book2_lab_sensor_fault(s, true);
	if (fail)
		book2_lab_record(s->dev, "fault sensor-start-fail fired");
	if (s->strobe) {
		/* As the backport does: the strobe register takes the cached value first. */
		s->strobe_reg = s->strobe_cached;
		book2_lab_dev_record(s->dev, s->name, "sensor", "strobe cached=%d write=%s",
				     s->strobe_cached, s->strobe_reg ? "on" : "off");
	}
	if (fail) {
		/* sensor-start-fail: no streaming bit; the sensor stays powered, in standby, with no timer. */
		WRITE_ONCE(s->power, LAB_SENSOR_STANDBY);
		book2_lab_dev_record(s->dev, s->name, "sensor", "stream-on failed");
		return -EIO;
	}
	WRITE_ONCE(s->power, LAB_SENSOR_STREAMING);
	book2_lab_dev_record(s->dev, s->name, "sensor", "stream-on");
	/* The first frame starts one period later. */
	hrtimer_start(&s->timer, s->period, HRTIMER_MODE_REL_HARD);
	return 0;
}

const char *book2_lab_sensor_power(struct device *cio2, unsigned int port)
{
	static const char *const names[] = {
		[LAB_SENSOR_OFF] = "off", [LAB_SENSOR_STANDBY] = "standby",
		[LAB_SENSOR_STREAMING] = "streaming",
	};
	struct lab_sensor *s;

	guard(mutex)(&book2_lab_sensors_lock);
	list_for_each_entry(s, &book2_lab_sensors, list)
		if (s->cio2 == cio2 && s->port == port)
			return names[READ_ONCE(s->power)];
	return names[LAB_SENSOR_OFF];
}

void book2_lab_sensor_optics_show(struct seq_file *m)
{
	bool strobe;

	scoped_guard(mutex, &book2_lab_sensors_lock)
		strobe = book2_lab_strobe_sensor && book2_lab_strobe_sensor->strobe_reg;
	/* No optics record exists yet: the emitter is dark and seq names no record. */
	seq_printf(m, "emitter dark detector off calibrated 0 cutoff released strobe %d seq 0\n", strobe);
}
