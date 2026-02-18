#
# The Qubes OS Project, https://www.qubes-os.org/
#
# Copyright (C) 2010-2015  Joanna Rutkowska <joanna@invisiblethingslab.com>
# Copyright (C) 2014-2015  Wojtek Porczyk <woju@invisiblethingslab.com>
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.
#
# This library is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
# Lesser General Public License for more details.
#
# You should have received a copy of the GNU Lesser General Public
# License along with this library; if not, see <https://www.gnu.org/licenses/>.
#

#
# THIS FILE SHOULD BE CONFIGURED PER PRODUCT
# or better, once first custom product arrives,
# make a real /etc/qubes/master.conf or whatever
#

"""Constants which can be configured in one place"""

import os
import os.path
import platform

from typing import TypedDict, Dict


def detect_hypervisor() -> str:
    """Detect the active hypervisor: 'xen' or 'kvm'.

    Checks (in order):
      1. QUBES_BACKEND_VMM environment variable (override)
      2. /sys/hypervisor/type == 'xen'
      3. Device tree hypervisor node (ARM64)
      4. DMI sys_vendor (x86, may not exist on ARM64)
      5. Presence of virtio bus devices -> 'kvm'
      6. Default: 'kvm' on aarch64, 'xen' on x86_64
    """
    env_vmm = os.environ.get("QUBES_BACKEND_VMM", "").lower()
    if env_vmm in ("xen", "kvm"):
        return env_vmm

    try:
        with open("/sys/hypervisor/type", "r") as f:
            if f.read().strip() == "xen":
                return "xen"
    except (FileNotFoundError, PermissionError, OSError):
        pass

    # ARM64: check device tree for hypervisor info
    try:
        with open(
            "/sys/firmware/devicetree/base/hypervisor/compatible", "rb"
        ) as f:
            dt_compat = f.read().replace(b"\x00", b" ").decode().strip()
            if "kvm" in dt_compat:
                return "kvm"
            if "xen" in dt_compat:
                return "xen"
    except (FileNotFoundError, PermissionError, OSError):
        pass

    try:
        with open("/sys/devices/virtual/dmi/id/sys_vendor", "r") as f:
            vendor = f.read().strip()
            if vendor in ("QEMU", "Red Hat", "Amazon EC2"):
                return "kvm"
    except (FileNotFoundError, PermissionError, OSError):
        pass

    if os.path.isdir("/sys/bus/virtio/devices"):
        if os.listdir("/sys/bus/virtio/devices"):
            return "kvm"

    # Default: aarch64 has no Xen support, assume KVM
    if platform.machine() == "aarch64":
        return "kvm"

    return "xen"


#: The detected backend VMM for this installation
backend_vmm: str = detect_hypervisor()

#: Host CPU architecture ('x86_64', 'aarch64', etc.)
host_arch: str = platform.machine()


class PoolConfig(TypedDict, total=False):
    dir_path: str
    name: str
    driver: str


class Defaults(TypedDict):
    libvirt_uri: str
    memory: int
    hvm_memory: int
    kernelopts: str
    kernelopts_pcidevs: str
    kernelopts_common: str
    private_img_size: int
    root_img_size: int
    pool_configs: Dict[str, PoolConfig]


qubes_base_dir = "/var/lib/qubes"

system_path = {
    "qrexec_daemon_path": "/usr/sbin/qrexec-daemon",
    "qrexec_client_path": "/usr/bin/qrexec-client",
    "qrexec_rpc_multiplexer": "/usr/lib/qubes/qubes-rpc-multiplexer",
    "qubesdb_daemon_path": "/usr/sbin/qubesdb-daemon",
    # Relative to qubes_base_dir
    "qubes_appvms_dir": "appvms",
    "qubes_templates_dir": "vm-templates",
    "qubes_store_filename": "qubes.xml",
    "qubes_kernels_base_dir": "vm-kernels",
    # qubes_icon_dir is obsolete
    # use QIcon.fromTheme() where applicable
    "qubes_icon_dir": "/usr/share/icons/hicolor/128x128/devices",
    "dom0_services_dir": "/var/run/qubes-service",
}

def _default_kernelopts_common() -> str:
    """Return default VM kernel options based on backend and architecture."""
    base = "root=/dev/mapper/dmroot ro nomodeset "
    postfix = "rd_NO_PLYMOUTH rd.plymouth.enable=0 plymouth.enable=0 "
    if backend_vmm == "kvm" and host_arch == "aarch64":
        return base + "console=ttyAMA0 console=tty0 " + postfix
    elif backend_vmm == "kvm":
        return base + "console=ttyS0 " + postfix
    else:
        return base + "console=hvc0 " + postfix


defaults: Defaults = {
    "libvirt_uri": "qemu:///system" if backend_vmm == "kvm" else "xen:///",
    "memory": 400,
    "hvm_memory": 400,
    "kernelopts": "swiotlb=2048",
    "kernelopts_pcidevs": "",
    "kernelopts_common": _default_kernelopts_common(),
    "private_img_size": 2 * 1024 * 1024 * 1024,
    "root_img_size": 10 * 1024 * 1024 * 1024,
    "pool_configs": {
        # create file(-reflink) pool even when the default one is LVM
        "varlibqubes": {"dir_path": qubes_base_dir, "name": "varlibqubes"},
        "linux-kernel": {
            "dir_path": os.path.join(
                qubes_base_dir, system_path["qubes_kernels_base_dir"]
            ),
            "driver": "linux-kernel",
            "name": "linux-kernel",
        },
    },
}

max_qid = 10000
max_dispid = 10000

#: built-in standard labels, if creating new one, allocate them above this
# number, at least until label index is removed from API
max_default_label = 8

#: profiles for admin.backup.* calls
backup_profile_dir = "/etc/qubes/backup"

#: site-local prefix for all VMs
qubes_ipv6_prefix = "fd09:24ef:4179:0000"

suspend_timeout = 60

#: amount of available memory on the system. Beware that the use of a file is
# subject to change.
qmemman_avail_mem_file = "/var/run/qubes/qmemman-avail-mem"
