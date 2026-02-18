#
# The Qubes OS Project, https://www.qubes-os.org/
#
# KVM balloon memory management mixin
# Replaces Xen qmemman xenstore-based memory management with
# libvirt balloon API (virtio-balloon / virtio-mem).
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

"""KVM memory management mixin using libvirt balloon API."""

import logging

import libvirt  # pylint: disable=import-error

log = logging.getLogger(__name__)

# 200 MB headroom for the guest OS overhead (same constant as qmemman)
_OVERHEAD_MB = 200

# Minimum memory a VM should have (MiB)
_MIN_MEM_MB = 256


class KvmMemoryMixin:
    """Mixin for KVM-based VMs to manage memory via the virtio-balloon
    device through libvirt, replacing the Xen qmemman + xenstore path.

    Assumes that ``self.libvirt_domain``, ``self.memory``,
    ``self.maxmem``, and ``self.untrusted_qdb`` are available.
    """

    def kvm_set_memory(self, target_mb: int) -> None:
        """Set the VM's balloon target to *target_mb* MiB.

        Clamps to [_MIN_MEM_MB, maxmem].
        """
        target_mb = max(_MIN_MEM_MB, min(target_mb, self.maxmem or target_mb))
        target_kb = target_mb * 1024
        try:
            self.libvirt_domain.setMemory(target_kb)
            log.debug(
                "%s: balloon target set to %d MiB", self.name, target_mb
            )
        except libvirt.libvirtError as e:
            log.warning(
                "%s: failed to set balloon target: %s", self.name, e
            )

    def kvm_get_memory_stats(self) -> dict:
        """Return balloon statistics from the guest via libvirt.

        Returns a dict with keys (all in KiB):
         - actual: current balloon size
         - rss: resident set size of the QEMU process
         - unused: memory not used by the guest
         - available: total memory available to the guest
        """
        defaults = {
            "actual": 0,
            "rss": 0,
            "unused": 0,
            "available": 0,
        }
        try:
            raw = self.libvirt_domain.memoryStats()
            return {
                "actual": raw.get("actual", 0),
                "rss": raw.get("rss", 0),
                "unused": raw.get("unused", 0),
                "available": raw.get("available", 0),
            }
        except libvirt.libvirtError as e:
            log.debug(
                "%s: cannot read memory stats: %s", self.name, e
            )
            return defaults

    def kvm_create_memory_qdb_entries(self) -> None:
        """Write balloon/memory configuration to QubesDB.

        Called from ``create_qdb_entries()`` on the KVM path in place
        of the xenstore qmemman block.
        """
        self.untrusted_qdb.write(
            "/qubes-memory-maxmem", str(self.maxmem)
        )
        self.untrusted_qdb.write(
            "/qubes-memory-current", str(self.memory)
        )
        stats = self.kvm_get_memory_stats()
        if stats["actual"]:
            self.untrusted_qdb.write(
                "/qubes-memory-actual-kb", str(stats["actual"])
            )
        if stats["rss"]:
            self.untrusted_qdb.write(
                "/qubes-memory-rss-kb", str(stats["rss"])
            )

    def kvm_get_pref_mem(self) -> int:
        """Return the preferred memory for this VM (MiB) based on
        balloon stats.  Falls back to ``self.memory`` when stats are
        unavailable.

        The algorithm mirrors qmemman's ``pref_mem``: used memory
        plus an overhead constant, clamped to the static max.
        """
        stats = self.kvm_get_memory_stats()
        actual_kb = stats["actual"]
        unused_kb = stats["unused"]

        if actual_kb <= 0:
            return self.memory

        used_mb = max((actual_kb - unused_kb) // 1024, 0)
        preferred = used_mb + _OVERHEAD_MB
        static_max = self.maxmem if self.maxmem else self.memory
        return min(preferred, static_max)

    def kvm_request_memory(self, new_target_mb: int) -> None:
        """Request a memory change for this VM via the balloon.

        Higher-level wrapper that validates and applies the target.
        """
        if new_target_mb < _MIN_MEM_MB:
            log.warning(
                "%s: requested %d MiB < minimum %d MiB; clamping",
                self.name,
                new_target_mb,
                _MIN_MEM_MB,
            )
            new_target_mb = _MIN_MEM_MB

        static_max = self.maxmem if self.maxmem else self.memory
        if new_target_mb > static_max:
            log.warning(
                "%s: requested %d MiB > static max %d MiB; clamping",
                self.name,
                new_target_mb,
                static_max,
            )
            new_target_mb = static_max

        self.kvm_set_memory(new_target_mb)
