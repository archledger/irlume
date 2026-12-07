// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.
//
// Prints one "kind name value" line per UAPI fact the lab crate mirrors.
// Every value comes from the exported headers through sizeof, offsetof or
// the macro itself; check_uapi.sh compiles this against one pinned tree.

#include <stddef.h>
#include <stdio.h>

#include <linux/media.h>
#include <linux/v4l2-controls.h>
#include <linux/v4l2-mediabus.h>
#include <linux/v4l2-subdev.h>
#include <linux/videodev2.h>

#ifdef CHECK_NEGATIVE
_Static_assert(sizeof(struct v4l2_buffer) == 87, "negative case: v4l2_buffer is not 87 bytes");
#endif

#define SIZE(type) printf("size %s %zu\n", #type, sizeof(struct type))
#define OFF(type, field) printf("off %s.%s %zu\n", #type, #field, offsetof(struct type, field))
#define CONST(name) printf("const %s 0x%llx\n", #name, (unsigned long long)(name))
// A flag the header spells as a signed int expression, printed as the __u32
// bit pattern of the flags field it is compared with.
#define CONST32(name) printf("const %s 0x%llx\n", #name, (unsigned long long)(unsigned int)(name))
#define IOCTL(name) printf("ioctl %s 0x%lx\n", #name, (unsigned long)(name))

int main(void)
{
    SIZE(v4l2_capability);
    SIZE(v4l2_format);
    SIZE(v4l2_pix_format_mplane);
    SIZE(v4l2_plane_pix_format);
    SIZE(v4l2_requestbuffers);
    SIZE(v4l2_buffer);
    SIZE(v4l2_plane);
    SIZE(v4l2_timecode);
    SIZE(v4l2_queryctrl);
    SIZE(v4l2_control);
    SIZE(v4l2_event_subscription);
    SIZE(v4l2_subdev_format);
    SIZE(v4l2_mbus_framefmt);
    SIZE(v4l2_subdev_capability);
    SIZE(media_device_info);
    SIZE(media_v2_topology);
    SIZE(media_v2_entity);
    SIZE(media_v2_interface);
    SIZE(media_v2_pad);
    SIZE(media_v2_link);
    SIZE(media_link_desc);
    SIZE(media_pad_desc);

    OFF(v4l2_buffer, timestamp);
    OFF(v4l2_buffer, sequence);
    OFF(v4l2_buffer, m);
    OFF(v4l2_buffer, length);
    OFF(v4l2_plane, m);
    OFF(v4l2_plane, data_offset);
    OFF(v4l2_format, fmt);
    OFF(v4l2_pix_format_mplane, plane_fmt);
    OFF(v4l2_pix_format_mplane, num_planes);
    OFF(v4l2_subdev_format, format);
    OFF(v4l2_subdev_format, stream);
    OFF(media_v2_interface, raw);
    OFF(media_v2_interface, devnode.major);
    OFF(media_v2_interface, devnode.minor);
    OFF(media_v2_entity, function);
    OFF(media_link_desc, flags);

    // Every other field the crate's non-test code reads or writes, so that
    // two same-sized fields swapped in a mirror fail the witness test.
    OFF(v4l2_capability, capabilities);
    OFF(v4l2_capability, device_caps);
    OFF(v4l2_format, type);
    OFF(v4l2_pix_format_mplane, width);
    OFF(v4l2_pix_format_mplane, height);
    OFF(v4l2_pix_format_mplane, pixelformat);
    OFF(v4l2_pix_format_mplane, field);
    OFF(v4l2_plane_pix_format, sizeimage);
    OFF(v4l2_plane_pix_format, bytesperline);
    OFF(v4l2_requestbuffers, count);
    OFF(v4l2_requestbuffers, type);
    OFF(v4l2_requestbuffers, memory);
    OFF(v4l2_buffer, index);
    OFF(v4l2_buffer, type);
    OFF(v4l2_buffer, bytesused);
    OFF(v4l2_buffer, flags);
    OFF(v4l2_buffer, memory);
    OFF(v4l2_buffer, m.planes);
    OFF(v4l2_plane, bytesused);
    OFF(v4l2_plane, length);
    OFF(v4l2_plane, m.mem_offset);
    OFF(v4l2_queryctrl, id);
    OFF(v4l2_queryctrl, type);
    OFF(v4l2_queryctrl, minimum);
    OFF(v4l2_queryctrl, maximum);
    OFF(v4l2_queryctrl, default_value);
    OFF(v4l2_control, id);
    OFF(v4l2_control, value);
    OFF(v4l2_mbus_framefmt, width);
    OFF(v4l2_mbus_framefmt, height);
    OFF(v4l2_mbus_framefmt, code);
    OFF(v4l2_mbus_framefmt, field);
    OFF(v4l2_subdev_format, which);
    OFF(v4l2_subdev_format, pad);
    OFF(media_device_info, driver);
    OFF(media_device_info, model);
    OFF(media_v2_topology, topology_version);
    OFF(media_v2_topology, num_entities);
    OFF(media_v2_topology, ptr_entities);
    OFF(media_v2_topology, num_interfaces);
    OFF(media_v2_topology, ptr_interfaces);
    OFF(media_v2_topology, num_pads);
    OFF(media_v2_topology, ptr_pads);
    OFF(media_v2_topology, num_links);
    OFF(media_v2_topology, ptr_links);
    OFF(media_v2_entity, id);
    OFF(media_v2_entity, name);
    OFF(media_v2_entity, flags);
    OFF(media_v2_interface, id);
    OFF(media_v2_interface, intf_type);
    OFF(media_v2_pad, id);
    OFF(media_v2_pad, entity_id);
    OFF(media_v2_pad, flags);
    OFF(media_v2_pad, index);
    OFF(media_v2_link, id);
    OFF(media_v2_link, source_id);
    OFF(media_v2_link, sink_id);
    OFF(media_v2_link, flags);
    OFF(media_pad_desc, entity);
    OFF(media_pad_desc, index);
    OFF(media_pad_desc, flags);
    OFF(media_link_desc, source);
    OFF(media_link_desc, sink);

    CONST(V4L2_BUF_FLAG_DONE);
    CONST(V4L2_BUF_FLAG_ERROR);
    CONST(V4L2_FIELD_NONE);
    CONST(V4L2_MEMORY_MMAP);
    CONST(V4L2_SUBDEV_FORMAT_ACTIVE);
    CONST(V4L2_CID_FLASH_STROBE_OE);
    CONST(V4L2_CID_EXPOSURE);
    CONST(V4L2_CID_VBLANK);
    CONST(V4L2_CID_GAIN);
    CONST(V4L2_CID_ANALOGUE_GAIN);
    CONST(V4L2_CTRL_TYPE_BOOLEAN);
    CONST(V4L2_CTRL_TYPE_INTEGER);
    CONST(MEDIA_ENT_F_CAM_SENSOR);
    CONST(MEDIA_ENT_F_LENS);
    CONST(MEDIA_ENT_F_VID_IF_BRIDGE);
    CONST(MEDIA_ENT_F_IO_V4L);
    CONST(MEDIA_ENT_F_PROC_VIDEO_STATISTICS);
    CONST(MEDIA_LNK_FL_ENABLED);
    CONST(MEDIA_LNK_FL_IMMUTABLE);
    CONST(MEDIA_LNK_FL_DYNAMIC);
    CONST(MEDIA_LNK_FL_INTERFACE_LINK);
    CONST(MEDIA_LNK_FL_ANCILLARY_LINK);
    CONST(MEDIA_PAD_FL_SINK);
    CONST(MEDIA_PAD_FL_SOURCE);
    CONST(MEDIA_PAD_FL_MUST_CONNECT);
    CONST(MEDIA_INTF_T_V4L_VIDEO);
    CONST(MEDIA_INTF_T_V4L_SUBDEV);
    CONST(MEDIA_BUS_FMT_Y10_1X10);
    CONST(V4L2_PIX_FMT_IPU3_Y10);
    CONST(V4L2_PIX_FMT_IPU3_SBGGR10);
    CONST(V4L2_PIX_FMT_IPU3_SGBRG10);
    CONST(V4L2_PIX_FMT_IPU3_SGRBG10);
    CONST(V4L2_PIX_FMT_IPU3_SRGGB10);
    CONST(MEDIA_BUS_FMT_SBGGR10_1X10);
    CONST(MEDIA_BUS_FMT_SGBRG10_1X10);
    CONST(MEDIA_BUS_FMT_SGRBG10_1X10);
    CONST(MEDIA_BUS_FMT_SRGGB10_1X10);
    CONST(V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE);
    CONST(V4L2_CAP_VIDEO_CAPTURE_MPLANE);
    CONST(V4L2_CAP_STREAMING);
    CONST(V4L2_CAP_DEVICE_CAPS);
    CONST(V4L2_BUF_FLAG_MAPPED);
    CONST(V4L2_BUF_FLAG_QUEUED);
    CONST(V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC);
    CONST(V4L2_BUF_FLAG_TSTAMP_SRC_EOF);
    CONST32(MEDIA_LNK_FL_LINK_TYPE);
    CONST(MEDIA_LNK_FL_DATA_LINK);

    IOCTL(VIDIOC_QUERYCAP);
    IOCTL(VIDIOC_G_FMT);
    IOCTL(VIDIOC_S_FMT);
    IOCTL(VIDIOC_TRY_FMT);
    IOCTL(VIDIOC_REQBUFS);
    IOCTL(VIDIOC_QUERYBUF);
    IOCTL(VIDIOC_QBUF);
    IOCTL(VIDIOC_DQBUF);
    IOCTL(VIDIOC_STREAMON);
    IOCTL(VIDIOC_STREAMOFF);
    IOCTL(VIDIOC_QUERYCTRL);
    IOCTL(VIDIOC_G_CTRL);
    IOCTL(VIDIOC_S_CTRL);
    IOCTL(VIDIOC_SUBDEV_QUERYCAP);
    IOCTL(VIDIOC_SUBDEV_G_FMT);
    IOCTL(VIDIOC_SUBDEV_S_FMT);
    IOCTL(VIDIOC_SUBSCRIBE_EVENT);
    IOCTL(MEDIA_IOC_DEVICE_INFO);
    IOCTL(MEDIA_IOC_G_TOPOLOGY);
    IOCTL(MEDIA_IOC_SETUP_LINK);
    return 0;
}
