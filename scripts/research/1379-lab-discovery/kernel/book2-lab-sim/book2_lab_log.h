// SPDX-License-Identifier: GPL-2.0-only
/*
 * The Book 2 lab's effect log: a root-only debugfs record of every state
 * change userspace causes in the simulated graph and the lab CIO2 driver.
 */
#ifndef BOOK2_LAB_LOG_H
#define BOOK2_LAB_LOG_H

#include <linux/atomic.h>
#include <linux/compiler_attributes.h>
#include <linux/list.h>
#include <linux/types.h>

struct dentry;
struct device;
struct media_device_ops;
struct media_link;

#define BOOK2_LAB_NAME 48

/* A node whose opens and releases are counted in open_counts. */
struct book2_lab_node {
	u32 instance;
	char name[BOOK2_LAB_NAME];
	atomic_t opens;
	struct list_head list;
};

/* The instance of a device: the id of its platform device, or 0 for any other device. */
u32 book2_lab_instance(struct device *dev);

__printf(2, 3) void book2_lab_record_instance(u32 instance, const char *fmt, ...);
__printf(2, 3) void book2_lab_record(struct device *dev, const char *fmt, ...);
/* As book2_lab_record, returning the record's sequence number, or 0 when it was dropped. */
__printf(2, 3) u64 book2_lab_record_seq(struct device *dev, const char *fmt, ...);

/* A name as one word: spaces become underscores. */
void book2_lab_label(char *out, size_t size, const char *name);

/* "<kind> <label of the node>[ <rest>]" */
__printf(3, 4) void book2_lab_node_record(struct book2_lab_node *node, const char *kind,
					  const char *fmt, ...);
__printf(4, 5) void book2_lab_dev_record(struct device *dev, const char *name, const char *kind,
					 const char *fmt, ...);

void book2_lab_node_init(struct book2_lab_node *node, u32 instance, const char *name);
void book2_lab_node_new(struct device *dev, const char *name);
void book2_lab_node_opened(struct device *dev, const char *name);
void book2_lab_node_closed(struct device *dev, const char *name);

/* Its link_notify records each link change. */
extern const struct media_device_ops book2_lab_media_ops;

/* Called by the link notifier after it records a change; the simulator pauses there. */
void book2_lab_sim_link_changed(struct media_link *link, u32 flags);

/* Creates effects and open_counts in DIR. */
void book2_lab_log_debugfs(struct dentry *dir);
/* Records fault observer-drop fired and increments the dropped counter once. */
void book2_lab_log_inject_drop(u32 instance);
/* Arms link-restore-fail: fails the next MEDIA_DEV_NOTIFY_PRE_LINK_CH with -EIO. */
void book2_lab_log_arm_link_restore_fail(void);

#endif
