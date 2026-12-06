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
 *
 * The OV7251 strobe, V4L2_CID_FLASH_STROBE_OE as the backport registers it
 * (ov7251.c:1685-1687 at 0126416f), keeps a cached value and a register bit:
 * a write while idle is cached only, a write while streaming reaches the
 * register, s_stream(1) writes the cached value before the streaming bit and
 * s_stream(0) leaves both. A write of the cached value never reaches the model
 * (v4l2-ctrls-core.c:2708-2711).
 *
 * The optics model around it is a model, not optics: an emitter lit exactly
 * while the strobe sensor streams with its strobe register set and the cutoff
 * released; an independent end-of-emission cutoff; and a detector that, once
 * calibrated, records each emitter transition. Its records have the kind
 * model-optics and are never optical evidence. Two faults: cutoff-missing
 * refuses the next cutoff engage, detector-absent silences the detector from
 * the next emitter transition until it is calibrated again.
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
/*
 * The optics model's state. Its lock is never taken with
 * book2_lab_sensors_lock held, nor that lock under it, and it covers the
 * strobe sensor's cache and register.
 */
static DEFINE_MUTEX(book2_lab_optics_lock);
static struct {
	bool lit, detector, calibrated, cutoff;
	bool cutoff_missing, absent_armed, absent;	/* the two faults: armed, and fired and lasting */
	bool strobe_disarm_fail;
	u64 seq;	/* the last model-optics record */
} book2_lab_optics;
/* The armed sensor faults, for the sensors of one CIO2 device. */
static struct {
	struct device *cio2;
	bool start_fail, stop_fail;
} book2_lab_sensor_faults;

static enum hrtimer_restart book2_lab_sensor_tick(struct hrtimer *timer)
{
	struct lab_sensor *s = container_of(timer, struct lab_sensor, timer);
	const ktime_t now = hrtimer_cb_get_time(timer);

	/*
	 * A frame ends a readout after its start actually ran, so a late start
	 * keeps its whole readout. The next start is due a period after that
	 * actual start, so callback latency accumulates and the starts drift
	 * from a fixed grid. An end that runs later than the next start was due
	 * is forwarded from now in steps of (period - readout), not of the
	 * period: it skips those steps, and the frame number does not count them.
	 */
	if (!s->in_frame) {
		s->in_frame = true;
		book2_lab_frame(s, s->frame, false);
		hrtimer_set_expires(timer, ktime_add(now, s->readout));
	} else {
		s->in_frame = false;
		book2_lab_frame(s, s->frame++, true);
		hrtimer_forward_now(timer, ktime_sub(s->period, s->readout));
	}
	return HRTIMER_RESTART;
}

static void book2_lab_optics_settle(void);

/*
 * The removal of CIO2's driver: nothing of the model may touch its tables
 * afterwards. A sensor whose timer stops no longer streams.
 */
static void book2_lab_sensors_cancel(struct device *cio2)
{
	struct lab_sensor *s;

	scoped_guard(mutex, &book2_lab_sensors_lock) {
		list_for_each_entry(s, &book2_lab_sensors, list) {
			if (s->cio2 != cio2)
				continue;
			hrtimer_cancel(&s->timer);
			s->in_frame = false;
			if (READ_ONCE(s->power) == LAB_SENSOR_STREAMING)
				WRITE_ONCE(s->power, LAB_SENSOR_STANDBY);
		}
	}
	/* A strobe sensor that stopped streaming darkens the emitter. */
	book2_lab_optics_settle();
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
		WRITE_ONCE(book2_lab_strobe_sensor, s);
}

/*
 * Called with the optics lock held, after a change of a sensor's streaming,
 * the strobe register or the cutoff: records the emitter's transition, if
 * any, and what the detector sees of it.
 */
static void book2_lab_optics_update(void)
{
	struct lab_sensor *lab_s = READ_ONCE(book2_lab_strobe_sensor);
	struct device *lab_dev = lab_s ? lab_s->dev : NULL;
	bool lab_lit = lab_s && READ_ONCE(lab_s->power) == LAB_SENSOR_STREAMING && lab_s->strobe_reg &&
		       !book2_lab_optics.cutoff;

	lockdep_assert_held(&book2_lab_optics_lock);
	if (lab_lit == book2_lab_optics.lit)
		return;
	book2_lab_optics.lit = lab_lit;
	book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics emitter %s",
						    lab_lit ? "lit" : "dark");
	if (book2_lab_optics.absent_armed) {
		/* detector-absent fires at this transition and lasts until the next calibration. */
		book2_lab_optics.absent_armed = false;
		book2_lab_optics.absent = true;
		book2_lab_record(lab_dev, "fault detector-absent fired");
	}
	if (!book2_lab_optics.calibrated || book2_lab_optics.absent)
		return;
	book2_lab_optics.detector = lab_lit;
	book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics detector %s",
						    lab_lit ? "on" : "off");
}

static void book2_lab_optics_settle(void)
{
	guard(mutex)(&book2_lab_optics_lock);
	book2_lab_optics_update();
}

int book2_lab_sensor_strobe(struct lab_sensor *s, bool on)
{
	guard(mutex)(&book2_lab_optics_lock);
	if (!on && READ_ONCE(s->power) == LAB_SENSOR_STREAMING &&
	    book2_lab_optics.strobe_disarm_fail) {
		book2_lab_optics.strobe_disarm_fail = false;
		book2_lab_record(s->dev, "fault strobe-disarm-fail fired");
		book2_lab_dev_record(s->dev, s->name, "sensor", "strobe disarm failed");
		return -EIO;
	}
	s->strobe_cached = on;
	if (READ_ONCE(s->power) != LAB_SENSOR_STREAMING) {
		/* Idle: the backport writes no register and keeps the value for the next s_stream(1). */
		book2_lab_dev_record(s->dev, s->name, "sensor", "strobe cached=%d write=none", on);
		return 0;
	}
	s->strobe_reg = on;
	book2_lab_dev_record(s->dev, s->name, "sensor", "strobe cached=%d write=%s", on,
			     on ? "on" : "off");
	book2_lab_optics_update();
	return 0;
}

int book2_lab_optics_arm(const char *name)
{
	guard(mutex)(&book2_lab_optics_lock);
	if (!strcmp(name, "cutoff-missing"))
		book2_lab_optics.cutoff_missing = true;
	else if (!strcmp(name, "detector-absent"))
		book2_lab_optics.absent_armed = true;
	else if (!strcmp(name, "strobe-disarm-fail"))
		book2_lab_optics.strobe_disarm_fail = true;
	else
		return -EINVAL;
	return 0;
}

int book2_lab_optics_command(const char *cmd)
{
	struct lab_sensor *lab_s = READ_ONCE(book2_lab_strobe_sensor);
	struct device *lab_dev = lab_s ? lab_s->dev : NULL;

	guard(mutex)(&book2_lab_optics_lock);
	if (!strcmp(cmd, "cutoff engage")) {
		if (book2_lab_optics.cutoff_missing) {
			/* cutoff-missing: the cutoff does not engage, so the emitter keeps its state. */
			book2_lab_optics.cutoff_missing = false;
			book2_lab_record(lab_dev, "fault cutoff-missing fired");
			book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics cutoff missing");
			return 0;
		}
		book2_lab_optics.cutoff = true;
		book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics cutoff engaged");
	} else if (!strcmp(cmd, "cutoff release")) {
		book2_lab_optics.cutoff = false;
		book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics cutoff released");
	} else if (!strcmp(cmd, "detector calibrate")) {
		/* A calibration ends a fired detector-absent. */
		book2_lab_optics.calibrated = true;
		book2_lab_optics.absent = false;
		book2_lab_optics.seq = book2_lab_record_seq(lab_dev, "model-optics detector calibrated");
		return 0;
	} else {
		return -EINVAL;
	}
	book2_lab_optics_update();
	return 0;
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
		if (s->strobe)
			book2_lab_optics_settle();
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
		/*
		 * As the backport does (ov7251.c:1401-1410 at 0126416f): the strobe
		 * register takes the cached value first.
		 */
		guard(mutex)(&book2_lab_optics_lock);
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
	/* The streaming bit lights the emitter if the strobe register is set and the cutoff released. */
	if (s->strobe)
		book2_lab_optics_settle();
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
	struct lab_sensor *lab_s = READ_ONCE(book2_lab_strobe_sensor);

	guard(mutex)(&book2_lab_optics_lock);
	/* seq is 0 until the first model-optics record. */
	seq_printf(m, "emitter %s detector %s calibrated %d cutoff %s strobe %d seq %llu\n",
		   book2_lab_optics.lit ? "lit" : "dark", book2_lab_optics.detector ? "on" : "off",
		   book2_lab_optics.calibrated, book2_lab_optics.cutoff ? "engaged" : "released",
		   lab_s && lab_s->strobe_reg, book2_lab_optics.seq);
}
