# SPDX-License-Identifier: GPL-2.0-only
ccflags-y := -Werror
obj-$(CONFIG_VIDEO_BOOK2_LAB_SIM) += book2_lab_sim.o book2_lab_log.o book2_lab_cio2_hw.o book2_lab_sensor.o \
	ipu3-cio2.o
KASAN_SANITIZE_book2_lab_cio2_hw.o := n
