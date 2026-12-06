// SPDX-License-Identifier: GPL-2.0-only
/*
 * The effect log of the Book 2 discovery lab, shared by the simulated graph
 * and the lab CIO2 driver. Records are "<seq> <instance> <tgid> <text>" in
 * /sys/kernel/debug/book2_lab_sim/effects, after one "dropped <n>" line; a
 * record no process wrote (interrupt context or a kernel thread) has tgid -1.
 * Nodes are never freed, like the instances that own them.
 */

#include <linux/debugfs.h>
#include <linux/device.h>
#include <linux/mutex.h>
#include <linux/platform_device.h>
#include <linux/preempt.h>
#include <linux/sched.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <media/media-device.h>
#include <media/media-entity.h>

#include "book2_lab_log.h"

#define BOOK2_LAB_LOG_SIZE 8192
#define BOOK2_LAB_TEXT 112

struct book2_lab_rec {
	u64 seq;
	u32 instance;
	pid_t tgid;
	char text[BOOK2_LAB_TEXT];
};

static struct {
	raw_spinlock_t lock;	/* taken in the hard frame timer of the sensor model */
	u64 count;
	u64 dropped;
	struct book2_lab_rec rec[BOOK2_LAB_LOG_SIZE];
} book2_lab_log = { .lock = __RAW_SPIN_LOCK_UNLOCKED(book2_lab_log.lock) };

static LIST_HEAD(book2_lab_nodes);
static DEFINE_MUTEX(book2_lab_nodes_lock);
static atomic_t book2_lab_link_restore_fail = ATOMIC_INIT(0);

u32 book2_lab_instance(struct device *dev)
{
	return dev && dev_is_platform(dev) ? (u32)to_platform_device(dev)->id : 0;
}

static void book2_lab_drop(void)
{
	unsigned long flags;

	raw_spin_lock_irqsave(&book2_lab_log.lock, flags);
	book2_lab_log.dropped++;
	raw_spin_unlock_irqrestore(&book2_lab_log.lock, flags);
}

/* Returns the record's sequence number, or 0 when it was dropped. */
static __printf(2, 0) u64 book2_lab_vrecord(u32 instance, const char *fmt, va_list ap)
{
	char text[BOOK2_LAB_TEXT];
	unsigned long flags;
	u64 lab_seq = 0;
	int len;

	len = vsnprintf(text, sizeof(text), fmt, ap);

	raw_spin_lock_irqsave(&book2_lab_log.lock, flags);
	if (len < 0 || len >= (int)sizeof(text) || book2_lab_log.count >= BOOK2_LAB_LOG_SIZE) {
		book2_lab_log.dropped++;
	} else {
		struct book2_lab_rec *r = &book2_lab_log.rec[book2_lab_log.count];

		r->seq = book2_lab_log.count + 1;
		r->instance = instance;
		r->tgid = !in_task() || (current->flags & PF_KTHREAD) ? -1 : task_tgid_nr(current);
		strscpy(r->text, text, sizeof(r->text));
		book2_lab_log.count++;
		lab_seq = r->seq;
	}
	raw_spin_unlock_irqrestore(&book2_lab_log.lock, flags);
	return lab_seq;
}

void book2_lab_record_instance(u32 instance, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	book2_lab_vrecord(instance, fmt, ap);
	va_end(ap);
}

void book2_lab_record(struct device *dev, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	book2_lab_vrecord(book2_lab_instance(dev), fmt, ap);
	va_end(ap);
}

u64 book2_lab_record_seq(struct device *dev, const char *fmt, ...)
{
	va_list ap;
	u64 lab_seq;

	va_start(ap, fmt);
	lab_seq = book2_lab_vrecord(book2_lab_instance(dev), fmt, ap);
	va_end(ap);
	return lab_seq;
}

void book2_lab_label(char *out, size_t size, const char *name)
{
	size_t i;

	strscpy(out, name, size);
	for (i = 0; out[i]; i++)
		if (out[i] == ' ')
			out[i] = '_';
}

static __printf(4, 0) void book2_lab_named_vrecord(u32 instance, const char *name,
						   const char *kind, const char *fmt, va_list ap)
{
	char label[BOOK2_LAB_NAME], rest[BOOK2_LAB_TEXT];
	int len;

	book2_lab_label(label, sizeof(label), name);
	len = vsnprintf(rest, sizeof(rest), fmt, ap);
	if (len < 0 || len >= (int)sizeof(rest)) {
		/* Too long to record exactly: count it as dropped. */
		book2_lab_drop();
		return;
	}
	book2_lab_record_instance(instance, "%s %s%s%s", kind, label, rest[0] ? " " : "", rest);
}

void book2_lab_node_record(struct book2_lab_node *node, const char *kind, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	book2_lab_named_vrecord(node->instance, node->name, kind, fmt, ap);
	va_end(ap);
}

void book2_lab_dev_record(struct device *dev, const char *name, const char *kind,
			  const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	book2_lab_named_vrecord(book2_lab_instance(dev), name, kind, fmt, ap);
	va_end(ap);
}

void book2_lab_node_init(struct book2_lab_node *node, u32 instance, const char *name)
{
	node->instance = instance;
	strscpy(node->name, name, sizeof(node->name));
	atomic_set(&node->opens, 0);
	mutex_lock(&book2_lab_nodes_lock);
	list_add_tail(&node->list, &book2_lab_nodes);
	mutex_unlock(&book2_lab_nodes_lock);
}

void book2_lab_node_new(struct device *dev, const char *name)
{
	struct book2_lab_node *node = kzalloc(sizeof(*node), GFP_KERNEL);

	if (node)
		book2_lab_node_init(node, book2_lab_instance(dev), name);
}

static struct book2_lab_node *book2_lab_node_find(struct device *dev, const char *name)
{
	u32 instance = book2_lab_instance(dev);
	struct book2_lab_node *node;

	guard(mutex)(&book2_lab_nodes_lock);
	list_for_each_entry(node, &book2_lab_nodes, list)
		if (node->instance == instance && !strcmp(node->name, name))
			return node;
	return NULL;
}

void book2_lab_node_opened(struct device *dev, const char *name)
{
	struct book2_lab_node *node = book2_lab_node_find(dev, name);

	if (node)
		atomic_inc(&node->opens);
	book2_lab_dev_record(dev, name, "open", "%s", "");
}

void book2_lab_node_closed(struct device *dev, const char *name)
{
	struct book2_lab_node *node = book2_lab_node_find(dev, name);

	book2_lab_dev_record(dev, name, "release", "%s", "");
	if (node)
		atomic_dec(&node->opens);
}

static int book2_lab_link_notify(struct media_link *link, u32 flags, unsigned int notification)
{
	struct media_device *mdev = link->graph_obj.mdev;
	char source[BOOK2_LAB_NAME], sink[BOOK2_LAB_NAME];

	if (notification == MEDIA_DEV_NOTIFY_PRE_LINK_CH) {
		if (atomic_cmpxchg(&book2_lab_link_restore_fail, 1, 0) == 1) {
			book2_lab_record(mdev->dev, "fault link-restore-fail fired");
			return -EIO;
		}
		return 0;
	}
	if (notification != MEDIA_DEV_NOTIFY_POST_LINK_CH)
		return 0;
	book2_lab_label(source, sizeof(source), link->source->entity->name);
	book2_lab_label(sink, sizeof(sink), link->sink->entity->name);
	book2_lab_record(mdev->dev, "%s %s:%u %s:%u 0x%x",
			 link->flags == flags ? "link" : "link-failed",
			 source, link->source->index, sink, link->sink->index, flags);
	book2_lab_sim_link_changed(link, flags);
	return 0;
}

const struct media_device_ops book2_lab_media_ops = { .link_notify = book2_lab_link_notify };

void book2_lab_log_inject_drop(u32 instance)
{
	book2_lab_record_instance(instance, "fault observer-drop fired");
	book2_lab_drop();
}

void book2_lab_log_arm_link_restore_fail(void)
{
	atomic_set(&book2_lab_link_restore_fail, 1);
}

static int book2_lab_effects_show(struct seq_file *m, void *unused)
{
	unsigned long flags;
	u64 i;

	raw_spin_lock_irqsave(&book2_lab_log.lock, flags);
	seq_printf(m, "dropped %llu\n", book2_lab_log.dropped);
	for (i = 0; i < book2_lab_log.count; i++)
		seq_printf(m, "%llu %u %d %s\n", book2_lab_log.rec[i].seq, book2_lab_log.rec[i].instance,
			   book2_lab_log.rec[i].tgid, book2_lab_log.rec[i].text);
	raw_spin_unlock_irqrestore(&book2_lab_log.lock, flags);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(book2_lab_effects);

static int book2_lab_open_counts_show(struct seq_file *m, void *unused)
{
	struct book2_lab_node *node;
	char label[BOOK2_LAB_NAME];

	mutex_lock(&book2_lab_nodes_lock);
	list_for_each_entry(node, &book2_lab_nodes, list) {
		book2_lab_label(label, sizeof(label), node->name);
		seq_printf(m, "%u %s %d\n", node->instance, label, atomic_read(&node->opens));
	}
	mutex_unlock(&book2_lab_nodes_lock);
	return 0;
}
DEFINE_SHOW_ATTRIBUTE(book2_lab_open_counts);

void book2_lab_log_debugfs(struct dentry *dir)
{
	debugfs_create_file("effects", 0400, dir, NULL, &book2_lab_effects_fops);
	debugfs_create_file("open_counts", 0400, dir, NULL, &book2_lab_open_counts_fops);
}
