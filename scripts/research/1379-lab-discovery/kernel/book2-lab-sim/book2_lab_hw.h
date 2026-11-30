// SPDX-License-Identifier: GPL-2.0-only
/*
 * The simulated hardware the lab port of the pinned ipu3-cio2 driver calls
 * (cio2-port.patch): its register accessors, its base and interrupt line,
 * and the call that stops the model when the driver is removed.
 */
#ifndef BOOK2_LAB_HW_H
#define BOOK2_LAB_HW_H

#include <linux/compiler_types.h>
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/types.h>

struct device;

u32 book2_lab_cio2_readl(const volatile void __iomem *addr);
void book2_lab_cio2_writel(u32 value, const volatile void __iomem *addr);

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

#endif
