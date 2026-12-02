// SPDX-License-Identifier: GPL-2.0-only
/*
 * Simulated CIO2 hardware for the Book 2 lab's port of the pinned ipu3-cio2
 * driver. Each device gets a 0x1800-byte register block behind a constant
 * base with no memory behind it, and a simulated interrupt line. Registers
 * store what is written, except INT_STS (write one to clear), CDMAC0 of the
 * driver's DMA channel (enable latches the frame buffer pointer table; a
 * disable halts at once, late or never) and CDMARI (the read pointer).
 * Devices and their blocks are never freed. Three faults fire once in the
 * accessors: dma-halt-late and dma-halt-never at the write that clears
 * DMA_EN of CDMAC0, receiver-disable-stuck at a write of 0 to MIPIBE_ENABLE.
 * Four frame faults fire in the frame path at the sensor's frame number they
 * name: frame-drop at its start (nothing of it is delivered), frame-short at
 * its end (its last 64 bytes are not written), frame-repeat at its end (it
 * carries the words of the frame before) and frame-stall at its start (no
 * frame from it on until the stop's write that clears DMA_EN).
 *
 * Frames come from the sensors' timers through book2_lab_frame(), in hard
 * interrupt context. The DMA owns no timer, only state: it walks the driver's
 * frame buffer pointer table as the hardware does, writes each synthetic frame
 * through the table's list-of-pointers pages and raises the start and
 * completion interrupts on the simulated line. Each port keeps its own frame
 * in flight, so with two receivers enabled the frames of both go through the
 * one channel into the latched table in the order they end; that is a lab
 * decision, not a hardware fact.
 */

#include <asm/barrier.h>
#include <linux/bits.h>
#include <linux/device.h>
#include <linux/highmem.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irq.h>
#include <linux/irq_sim.h>
#include <linux/irqdomain.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/seq_file.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/unaligned.h>

#include "book2_lab_hw.h"
#include "book2_lab_log.h"
#include "ipu3-cio2.h"

#define BOOK2_LAB_CIO2_REGS 0x1800
#define BOOK2_LAB_CIO2_STRIDE 0x2000
#define BOOK2_LAB_CIO2_SLOTS 16
/* Non-canonical on x86-64, so a dereference faults instead of reaching memory. */
#define BOOK2_LAB_CIO2_MMIO 0xb2a0000000000000UL
#define BOOK2_LAB_CIO2_LATE_READS 4
#define BOOK2_LAB_CIO2_NO_FRAME (-1)

struct book2_lab_cio2_hw {
	struct device *dev;
	raw_spinlock_t lock;	/* everything below; taken in the hard frame timer */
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
	unsigned int delivered;		/* frame ends delivered since the DMA was enabled */
	struct {
		bool active;		/* the port's frame has started and not ended */
		unsigned int frame;	/* its sensor frame number */
	} flight[CIO2_NUM_PORTS];
	int empty_entry;		/* dma-empty-entry: the sensor frame it fires at, or none */
	enum book2_lab_cio2_halt halt_fault;	/* dma-halt-late or -never armed, or AT_ONCE for none */
	bool mipibe_stuck;		/* receiver-disable-stuck armed */
	/* The frame faults: the sensor frame each fires at, or none. */
	int frame_drop, frame_short, frame_repeat, frame_stall;
	bool stalled;			/* frame-stall fired: no frame starts until the stop */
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

bool book2_lab_cio2_slot_free(void)
{
	guard(mutex)(&book2_lab_cio2_lock);
	/* Slots fill in order, so the last one is taken only when all are. */
	return !book2_lab_cio2_slots[BOOK2_LAB_CIO2_SLOTS - 1];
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
	raw_spin_lock_init(&hw->lock);
	hw->dma_halted = true;
	hw->empty_entry = BOOK2_LAB_CIO2_NO_FRAME;
	hw->frame_drop = BOOK2_LAB_CIO2_NO_FRAME;
	hw->frame_short = BOOK2_LAB_CIO2_NO_FRAME;
	hw->frame_repeat = BOOK2_LAB_CIO2_NO_FRAME;
	hw->frame_stall = BOOK2_LAB_CIO2_NO_FRAME;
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
	raw_spin_lock_irqsave(&hw->lock, flags);
	hw->irq = irq;
	raw_spin_unlock_irqrestore(&hw->lock, flags);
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
	raw_spin_lock_irqsave(&hw->lock, flags);
	hw->removed = true;
	hw->dma_enabled = false;
	memset(hw->flight, 0, sizeof(hw->flight));
	hw->rp = 0;
	raw_spin_unlock_irqrestore(&hw->lock, flags);
}

int book2_lab_cio2_set_halt(struct device *dev, enum book2_lab_cio2_halt halt)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	unsigned long flags;

	if (!hw)
		return -ENODEV;
	raw_spin_lock_irqsave(&hw->lock, flags);
	hw->halt = halt;
	raw_spin_unlock_irqrestore(&hw->lock, flags);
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
	raw_spin_lock_irqsave(&hw->lock, flags);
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
	raw_spin_unlock_irqrestore(&hw->lock, flags);
	return value;
}

/* Called with hw->lock held. */
static void book2_lab_cio2_dma_control(struct book2_lab_cio2_hw *hw, u32 value)
{
	u32 base = hw->regs[CIO2_REG_CDMABA(CIO2_DMA_CHAN) / 4];
	u32 *cdmac0 = &hw->regs[CIO2_REG_CDMAC0(CIO2_DMA_CHAN) / 4];
	/* A write that takes DMA_EN from set to clear: the stop's, never cio2_hw_init()'s zero. */
	bool clears = (*cdmac0 & CIO2_CDMAC0_DMA_EN) && !(value & CIO2_CDMAC0_DMA_EN);
	enum book2_lab_cio2_halt halt = hw->halt;

	*cdmac0 = value & ~CIO2_CDMAC0_DMA_HALTED;
	if (value & CIO2_CDMAC0_DMA_EN) {
		/* cio2_hw_init() writes a zero base first; a zero base is never latched. */
		if (!base || hw->removed)
			return;
		hw->fbpt_pfn = base;
		hw->fbpt_entries = ((value >> CIO2_CDMAC0_FBPT_LEN_SHIFT) & 0xff) + 1;
		hw->rp = 0;
		hw->delivered = 0;
		memset(hw->flight, 0, sizeof(hw->flight));
		hw->halt_reads = 0;
		hw->dma_halted = false;
		hw->dma_enabled = true;
		return;
	}
	/* A disable abandons every frame in flight and stops delivering. */
	hw->dma_enabled = false;
	memset(hw->flight, 0, sizeof(hw->flight));
	hw->rp = 0;
	/* The queue stops: a stall ends, and an armed stall no longer applies. */
	if (clears) {
		hw->frame_stall = BOOK2_LAB_CIO2_NO_FRAME;
		hw->stalled = false;
	}
	/* An armed halt fault fires once; the halt selected before it applies to every later disable. */
	if (clears && hw->halt_fault != BOOK2_LAB_CIO2_HALT_AT_ONCE) {
		halt = hw->halt_fault;
		hw->halt_fault = BOOK2_LAB_CIO2_HALT_AT_ONCE;
		book2_lab_record(hw->dev, "fault %s fired",
				 halt == BOOK2_LAB_CIO2_HALT_LATE ? "dma-halt-late" : "dma-halt-never");
	}
	if (hw->dma_halted)
		return;
	switch (halt) {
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

/* Whether REG is the MIPIBE_ENABLE register of one of the four pipes. */
static bool book2_lab_cio2_mipibe(u32 reg)
{
	return reg < CIO2_REG_PIPE_BASE(CIO2_NUM_PORTS) &&
	       reg % CIO2_REG_PIPE_BASE(1) == CIO2_REG_MIPIBE_ENABLE;
}

void book2_lab_cio2_writel(u32 value, const volatile void __iomem *addr)
{
	struct book2_lab_cio2_hw *hw;
	unsigned long flags;
	u32 reg;

	hw = book2_lab_cio2_decode(addr, &reg);
	if (!hw)
		return;
	raw_spin_lock_irqsave(&hw->lock, flags);
	if (reg == CIO2_REG_INT_STS) {
		hw->regs[reg / 4] &= ~value;
	} else if (reg == CIO2_REG_CDMAC0(CIO2_DMA_CHAN)) {
		book2_lab_cio2_dma_control(hw, value);
	} else if (!value && hw->mipibe_stuck && book2_lab_cio2_mipibe(reg)) {
		/* receiver-disable-stuck: this write of 0 is lost and the register keeps 1. */
		hw->mipibe_stuck = false;
		hw->regs[reg / 4] = 1;
		book2_lab_record(hw->dev, "fault receiver-disable-stuck fired");
	} else {
		hw->regs[reg / 4] = value;
	}
	raw_spin_unlock_irqrestore(&hw->lock, flags);
}

/* The slots are only ever appended and never freed, so the frame path reads them without the mutex. */
static struct book2_lab_cio2_hw *book2_lab_cio2_lookup(struct device *dev)
{
	unsigned int slot;

	for (slot = 0; slot < BOOK2_LAB_CIO2_SLOTS; slot++) {
		struct book2_lab_cio2_hw *hw = smp_load_acquire(&book2_lab_cio2_slots[slot]);

		if (!hw)
			break;
		if (hw->dev == dev)
			return hw;
	}
	return NULL;
}

/* The fault that NAME arms at a sensor frame number, or NULL. */
static int *book2_lab_cio2_frame_fault(struct book2_lab_cio2_hw *hw, const char *name)
{
	if (!strcmp(name, "dma-empty-entry"))
		return &hw->empty_entry;
	if (!strcmp(name, "frame-drop"))
		return &hw->frame_drop;
	if (!strcmp(name, "frame-short"))
		return &hw->frame_short;
	if (!strcmp(name, "frame-repeat"))
		return &hw->frame_repeat;
	if (!strcmp(name, "frame-stall"))
		return &hw->frame_stall;
	return NULL;
}

int book2_lab_cio2_arm(struct device *dev, const char *name, int n)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	unsigned long flags;
	int *lab_at;
	int ret = 0;

	if (!hw)
		return -ENODEV;
	lab_at = book2_lab_cio2_frame_fault(hw, name);
	if (lab_at) {
		/* A frame fault names its frame; a repeat needs a frame before it. */
		if (n < 0 || (lab_at == &hw->frame_repeat && n < 1))
			return -EINVAL;
		raw_spin_lock_irqsave(&hw->lock, flags);
		*lab_at = n;
		raw_spin_unlock_irqrestore(&hw->lock, flags);
		return 0;
	}
	/* The stop faults fire at the next matching call and take no number. */
	if (n >= 0)
		return -EINVAL;
	if (!strcmp(name, "sensor-start-fail") || !strcmp(name, "sensor-stop-fail"))
		return book2_lab_sensor_arm(dev, name);
	raw_spin_lock_irqsave(&hw->lock, flags);
	if (!strcmp(name, "dma-halt-late"))
		hw->halt_fault = BOOK2_LAB_CIO2_HALT_LATE;
	else if (!strcmp(name, "dma-halt-never"))
		hw->halt_fault = BOOK2_LAB_CIO2_HALT_NEVER;
	else if (!strcmp(name, "receiver-disable-stuck"))
		hw->mipibe_stuck = true;
	else
		ret = -EINVAL;
	raw_spin_unlock_irqrestore(&hw->lock, flags);
	return ret;
}

void book2_lab_cio2_ports_show(struct seq_file *m, struct device *dev)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_find(dev);
	unsigned int port;

	for (port = 0; port < CIO2_NUM_PORTS; port++) {
		u32 pipe = CIO2_REG_PIPE_BASE(port), receiver = 0, backend = 0;
		unsigned long flags;

		if (hw) {
			raw_spin_lock_irqsave(&hw->lock, flags);
			receiver = hw->regs[(pipe + CIO2_REG_CSIRX_ENABLE) / 4];
			backend = hw->regs[(pipe + CIO2_REG_MIPIBE_ENABLE) / 4];
			raw_spin_unlock_irqrestore(&hw->lock, flags);
		}
		seq_printf(m, "%u sensor=%s receiver=%u backend=%u\n", port, book2_lab_sensor_power(dev, port),
			   receiver ? 1 : 0, backend ? 1 : 0);
	}
}

/* Every little-endian word of frame S is (u64)S << 40 | ((word index * 0x9e3779b97f4a7c15) & 0xffffffffff). */
static u64 book2_lab_cio2_word(unsigned int s, size_t word)
{
	return (u64)s << 40 | (((u64)word * 0x9e3779b97f4a7c15ULL) & 0xffffffffffULL);
}

static void book2_lab_cio2_fill(u8 *dst, size_t at, size_t n, unsigned int s)
{
	size_t i = 0;

	while (i < n) {
		size_t o = at + i;
		u64 word = book2_lab_cio2_word(s, o >> 3);

		if (!(o & 7) && n - i >= 8) {
			put_unaligned_le64(word, dst + i);
			i += 8;
		} else {
			dst[i++] = (u8)(word >> ((o & 7) * 8));
		}
	}
}

/*
 * Writes LENGTH bytes of frame S through ENTRY's pages: from first_page_offset,
 * through the num_of_pages pages its lists of pointers name, in order and
 * never beyond that count. A page named twice in a row, as a dummy entry names
 * one page throughout, is written once. Returns the bytes delivered.
 */
static size_t book2_lab_cio2_write_frame(struct cio2_fbpt_entry *entry, unsigned int s, size_t length)
{
	unsigned int pages = entry[1].second_entry.num_of_pages, i;
	size_t done = 0, start = entry[0].first_entry.first_page_offset;
	unsigned long last = 0;

	if (start >= PAGE_SIZE)
		return 0;
	for (i = 0; i < pages && done < length; i++) {
		unsigned int lop = i / CIO2_LOP_ENTRIES;
		size_t n = min_t(size_t, PAGE_SIZE - start, length - done);
		unsigned long pfn;
		u32 *pointers;
		u8 *page;

		if (lop >= CIO2_MAX_LOPS || !pfn_valid(entry[lop].lop_page_addr))
			break;
		pointers = kmap_local_pfn(entry[lop].lop_page_addr);
		pfn = pointers[i % CIO2_LOP_ENTRIES];
		kunmap_local(pointers);
		if (!pfn_valid(pfn))
			break;
		if (pfn != last) {
			page = kmap_local_pfn(pfn);
			book2_lab_cio2_fill(page + start, done, n, s);
			kunmap_local(page);
			last = pfn;
		}
		done += n;
		start = 0;
	}
	return done;
}

/* Called with hw->lock held: sets BIT in INT_STS when INT_EN has it; true to raise the line. */
static bool book2_lab_cio2_status(struct book2_lab_cio2_hw *hw, u32 bit)
{
	if (!(hw->regs[CIO2_REG_INT_EN / 4] & bit))
		return false;
	hw->regs[CIO2_REG_INT_STS / 4] |= bit;
	return hw->irq > 0;
}

/* Whether the frame fault at AT fires at FRAME; it disarms and records as it fires. Called with hw->lock held. */
static bool book2_lab_cio2_fires(struct book2_lab_cio2_hw *hw, int *at, unsigned int frame, const char *name)
{
	if (*at != (int)frame)
		return false;
	*at = BOOK2_LAB_CIO2_NO_FRAME;
	book2_lab_record(hw->dev, "fault %s fired", name);
	return true;
}

/*
 * Called with hw->lock held, at the end of the frame in flight. A short frame
 * leaves its last 64 bytes unwritten; a repeated one carries the words of the
 * frame before it. Either is written whole otherwise.
 */
static bool book2_lab_cio2_frame_end(struct book2_lab_cio2_hw *hw, struct lab_sensor *s, unsigned int frame)
{
	bool lab_short = book2_lab_cio2_fires(hw, &hw->frame_short, frame, "frame-short");
	bool lab_repeat = book2_lab_cio2_fires(hw, &hw->frame_repeat, frame, "frame-repeat");
	unsigned int index = hw->rp * CIO2_MAX_LOPS;
	unsigned long pfn = hw->fbpt_pfn + index * sizeof(struct cio2_fbpt_entry) / PAGE_SIZE;
	size_t at = index * sizeof(struct cio2_fbpt_entry) % PAGE_SIZE;
	size_t length = DIV_ROUND_UP(s->width, 50) * 64 * s->height, bytes = 0;
	struct cio2_fbpt_entry *entry;
	bool valid;
	u8 *table;

	if (!pfn_valid(pfn))
		return false;
	table = kmap_local_pfn(pfn);
	entry = (struct cio2_fbpt_entry *)(table + at);
	if (hw->empty_entry == (int)frame) {
		hw->empty_entry = BOOK2_LAB_CIO2_NO_FRAME;
		entry[0].first_entry.ctrl &= ~CIO2_FBPT_CTRL_VALID;
		book2_lab_record(hw->dev, "fault dma-empty-entry fired");
	}
	valid = entry[0].first_entry.ctrl & CIO2_FBPT_CTRL_VALID;
	if (valid) {
		bytes = book2_lab_cio2_write_frame(entry, lab_repeat ? frame - 1 : frame,
						   lab_short ? length - 64 : length);
		entry[1].second_entry.num_of_bytes = bytes;
		/* The entry is handed back last, after the frame and its byte count. */
		dma_wmb();
		entry[0].first_entry.ctrl &= ~CIO2_FBPT_CTRL_VALID;
	}
	kunmap_local(table);
	if (!valid) {
		hw->dma_halted = true;
		book2_lab_record(hw->dev, "dma %u halted empty-entry", s->port);
		return false;
	}
	book2_lab_record(hw->dev, "dma %u frame %u done slot %u bytes %zu", s->port, hw->delivered,
			 hw->rp, bytes);
	hw->delivered++;
	hw->rp = (hw->rp + 1) % hw->fbpt_entries;
	return book2_lab_cio2_status(hw, CIO2_INT_IOC(CIO2_DMA_CHAN));
}

void book2_lab_frame(struct lab_sensor *s, unsigned int frame, bool end)
{
	struct book2_lab_cio2_hw *hw = book2_lab_cio2_lookup(s->cio2);
	u32 pipe = CIO2_REG_PIPE_BASE(s->port);
	unsigned long flags;
	bool raise = false;
	int irq;

	if (!hw || s->port >= CIO2_NUM_PORTS)
		return;
	raw_spin_lock_irqsave(&hw->lock, flags);
	if (!end && hw->dma_enabled && !hw->removed &&
	    (hw->stalled || book2_lab_cio2_fires(hw, &hw->frame_stall, frame, "frame-stall"))) {
		/* frame-stall: no frame from its number on, until the stop. */
		hw->stalled = true;
	} else if (!end && book2_lab_cio2_fires(hw, &hw->frame_drop, frame, "frame-drop")) {
		/* frame-drop: neither the start nor the end of this frame is delivered. */
	} else if (!end) {
		/*
		 * Lost, and unrecorded, unless the pipe and the DMA run. Another
		 * port's frame in flight does not stop it. The start names the
		 * frames delivered so far: with two ports in flight, the number
		 * its end gets depends on which frame ends first.
		 */
		if (!hw->removed && hw->dma_enabled && !hw->dma_halted && !hw->flight[s->port].active &&
		    hw->regs[(pipe + CIO2_REG_CSIRX_ENABLE) / 4] == 1 &&
		    hw->regs[(pipe + CIO2_REG_MIPIBE_ENABLE) / 4] == 1) {
			hw->flight[s->port].active = true;
			hw->flight[s->port].frame = frame;
			book2_lab_record(hw->dev, "dma %u frame %u start", s->port, hw->delivered);
			raise = book2_lab_cio2_status(hw, CIO2_INT_IOS_IOLN(CIO2_DMA_CHAN));
		}
	} else if (hw->flight[s->port].active && hw->flight[s->port].frame == frame) {
		/* Frames are delivered in the order they end, each at the read pointer. */
		hw->flight[s->port].active = false;
		if (hw->dma_enabled && !hw->dma_halted)
			raise = book2_lab_cio2_frame_end(hw, s, frame);
	}
	irq = hw->irq;
	raw_spin_unlock_irqrestore(&hw->lock, flags);
	if (raise)
		irq_set_irqchip_state(irq, IRQCHIP_STATE_PENDING, true);
}
