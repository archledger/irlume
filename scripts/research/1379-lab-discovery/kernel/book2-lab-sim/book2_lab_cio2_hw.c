// SPDX-License-Identifier: GPL-2.0-only
/*
 * Simulated CIO2 hardware for the Book 2 lab's port of the pinned ipu3-cio2
 * driver. Each device gets a 0x1800-byte register block behind a constant
 * base with no memory behind it, and a simulated interrupt line. Registers
 * store what is written, except INT_STS (write one to clear), CDMAC0 of the
 * driver's DMA channel (enable latches the frame buffer pointer table; a
 * disable halts at once, late or never) and CDMARI (the read pointer).
 * Frames do not exist yet. Devices and their blocks are never freed.
 */

#include <linux/bits.h>
#include <linux/device.h>
#include <linux/io.h>
#include <linux/irq.h>
#include <linux/irq_sim.h>
#include <linux/irqdomain.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include "book2_lab_hw.h"
#include "ipu3-cio2.h"

#define BOOK2_LAB_CIO2_REGS 0x1800
#define BOOK2_LAB_CIO2_STRIDE 0x2000
#define BOOK2_LAB_CIO2_SLOTS 16
/* Non-canonical on x86-64, so a dereference faults instead of reaching memory. */
#define BOOK2_LAB_CIO2_MMIO 0xb2a0000000000000UL
#define BOOK2_LAB_CIO2_LATE_READS 4

struct book2_lab_cio2_hw {
	struct device *dev;
	spinlock_t lock;		/* everything below */
	u32 regs[BOOK2_LAB_CIO2_REGS / 4];
	int irq;
	enum book2_lab_cio2_halt halt;
	unsigned int halt_reads;	/* CDMAC0 reads left until DMA_HALTED, 0 for none */
	bool dma_enabled;
	bool dma_halted;
	bool removed;
	u32 fbpt_pfn;
	unsigned int fbpt_entries;
	unsigned int rp;
};

static DEFINE_MUTEX(book2_lab_cio2_lock);	/* assigns slots */
static struct book2_lab_cio2_hw *book2_lab_cio2_slots[BOOK2_LAB_CIO2_SLOTS];
static void (*book2_lab_cio2_cancel)(struct device *cio2_dev);

static void __iomem *book2_lab_cio2_mmio(unsigned int slot)
{
	return (__force void __iomem *)(BOOK2_LAB_CIO2_MMIO + slot * BOOK2_LAB_CIO2_STRIDE);
}

static struct book2_lab_cio2_hw *book2_lab_cio2_find(struct device *dev)
{
	unsigned int slot;

	guard(mutex)(&book2_lab_cio2_lock);
	for (slot = 0; slot < BOOK2_LAB_CIO2_SLOTS && book2_lab_cio2_slots[slot]; slot++)
		if (book2_lab_cio2_slots[slot]->dev == dev)
			return book2_lab_cio2_slots[slot];
	return NULL;
}

void __iomem *book2_lab_cio2_base(struct device *dev)
{
	struct book2_lab_cio2_hw *hw;
	unsigned int slot;

	guard(mutex)(&book2_lab_cio2_lock);
	for (slot = 0; slot < BOOK2_LAB_CIO2_SLOTS && book2_lab_cio2_slots[slot]; slot++)
		if (book2_lab_cio2_slots[slot]->dev == dev)
			return book2_lab_cio2_mmio(slot);
	if (slot == BOOK2_LAB_CIO2_SLOTS)
		return IOMEM_ERR_PTR(-ENOSPC);
	hw = kzalloc(sizeof(*hw), GFP_KERNEL);
	if (!hw)
		return IOMEM_ERR_PTR(-ENOMEM);
	/*
	 * Never released: a descriptor that outlives the registration still
	 * names the device after the video device drops its last reference.
	 */
	hw->dev = get_device(dev);
	spin_lock_init(&hw->lock);
	hw->dma_halted = true;
	/* The accessors read the slot without the mutex. */
	smp_store_release(&book2_lab_cio2_slots[slot], hw);
	return book2_lab_cio2_mmio(slot);
}

static void book2_lab_cio2_dispose(void *irq)
{
	irq_dispose_mapping((unsigned int)(uintptr_t)irq);
}

int book2_lab_cio2_irq(struct device *dev)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	struct irq_domain *domain;
	unsigned long flags;
	unsigned int irq;
	int ret;

	if (!hw)
		return -ENODEV;
	/* As gpio-mockup does: the domain and the mapping go with the driver's devres. */
	domain = devm_irq_domain_create_sim(dev, NULL, 1);
	if (IS_ERR(domain))
		return PTR_ERR(domain);
	irq = irq_create_mapping(domain, 0);
	if (!irq)
		return -ENXIO;
	ret = devm_add_action_or_reset(dev, book2_lab_cio2_dispose, (void *)(uintptr_t)irq);
	if (ret)
		return ret;
	spin_lock_irqsave(&hw->lock, flags);
	hw->irq = irq;
	spin_unlock_irqrestore(&hw->lock, flags);
	return irq;
}

void book2_lab_cio2_removed(struct device *dev)
{
	void (*cancel)(struct device *cio2_dev) = READ_ONCE(book2_lab_cio2_cancel);
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	unsigned long flags;

	if (cancel)
		cancel(dev);
	if (!hw)
		return;
	spin_lock_irqsave(&hw->lock, flags);
	hw->removed = true;
	hw->dma_enabled = false;
	hw->rp = 0;
	spin_unlock_irqrestore(&hw->lock, flags);
}

int book2_lab_cio2_set_halt(struct device *dev, enum book2_lab_cio2_halt halt)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	unsigned long flags;

	if (!hw)
		return -ENODEV;
	spin_lock_irqsave(&hw->lock, flags);
	hw->halt = halt;
	spin_unlock_irqrestore(&hw->lock, flags);
	return 0;
}

void book2_lab_cio2_set_timer_cancel(void (*cancel)(struct device *cio2_dev))
{
	WRITE_ONCE(book2_lab_cio2_cancel, cancel);
}

static struct book2_lab_cio2_hw *book2_lab_cio2_decode(const volatile void __iomem *addr, u32 *reg)
{
	unsigned long off = (__force unsigned long)addr - BOOK2_LAB_CIO2_MMIO;
	unsigned long slot = off / BOOK2_LAB_CIO2_STRIDE;
	struct book2_lab_cio2_hw *hw = NULL;

	*reg = off % BOOK2_LAB_CIO2_STRIDE;
	if (slot < BOOK2_LAB_CIO2_SLOTS && *reg < BOOK2_LAB_CIO2_REGS && !(*reg % 4))
		hw = smp_load_acquire(&book2_lab_cio2_slots[slot]);
	WARN_ONCE(!hw, "book2_lab_cio2: access outside a simulated register block (offset 0x%lx)\n", off);
	return hw;
}

u32 book2_lab_cio2_readl(const volatile void __iomem *addr)
{
	struct book2_lab_cio2_hw *hw;
	unsigned long flags;
	u32 reg, value;

	hw = book2_lab_cio2_decode(addr, &reg);
	if (!hw)
		return 0;
	spin_lock_irqsave(&hw->lock, flags);
	value = hw->regs[reg / 4];
	if (reg == CIO2_REG_CDMAC0(CIO2_DMA_CHAN)) {
		if (hw->halt_reads && !--hw->halt_reads)
			hw->dma_halted = true;
		value &= ~CIO2_CDMAC0_DMA_HALTED;
		if (hw->dma_halted)
			value |= CIO2_CDMAC0_DMA_HALTED;
	} else if (reg == CIO2_REG_CDMARI(CIO2_DMA_CHAN)) {
		value = (value & ~0xffU) | (hw->rp & 0xff);
	}
	spin_unlock_irqrestore(&hw->lock, flags);
	return value;
}

/* Called with hw->lock held. */
static void book2_lab_cio2_dma_control(struct book2_lab_cio2_hw *hw, u32 value)
{
	u32 base = hw->regs[CIO2_REG_CDMABA(CIO2_DMA_CHAN) / 4];

	hw->regs[CIO2_REG_CDMAC0(CIO2_DMA_CHAN) / 4] = value & ~CIO2_CDMAC0_DMA_HALTED;
	if (value & CIO2_CDMAC0_DMA_EN) {
		/* cio2_hw_init() writes a zero base first; a zero base is never latched. */
		if (!base || hw->removed)
			return;
		hw->fbpt_pfn = base;
		hw->fbpt_entries = ((value >> CIO2_CDMAC0_FBPT_LEN_SHIFT) & 0xff) + 1;
		hw->rp = 0;
		hw->halt_reads = 0;
		hw->dma_halted = false;
		hw->dma_enabled = true;
		return;
	}
	hw->dma_enabled = false;
	hw->rp = 0;
	if (hw->dma_halted)
		return;
	switch (hw->halt) {
	case BOOK2_LAB_CIO2_HALT_LATE:
		hw->halt_reads = BOOK2_LAB_CIO2_LATE_READS;
		break;
	case BOOK2_LAB_CIO2_HALT_NEVER:
		hw->halt_reads = 0;
		break;
	default:
		hw->halt_reads = 0;
		hw->dma_halted = true;
		break;
	}
}

void book2_lab_cio2_writel(u32 value, const volatile void __iomem *addr)
{
	struct book2_lab_cio2_hw *hw;
	unsigned long flags;
	u32 reg;

	hw = book2_lab_cio2_decode(addr, &reg);
	if (!hw)
		return;
	spin_lock_irqsave(&hw->lock, flags);
	if (reg == CIO2_REG_INT_STS)
		hw->regs[reg / 4] &= ~value;
	else if (reg == CIO2_REG_CDMAC0(CIO2_DMA_CHAN))
		book2_lab_cio2_dma_control(hw, value);
	else
		hw->regs[reg / 4] = value;
	spin_unlock_irqrestore(&hw->lock, flags);
}
