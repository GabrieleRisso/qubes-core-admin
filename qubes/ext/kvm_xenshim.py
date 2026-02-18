# -*- encoding: utf-8 -*-
#
# KVM Xen-shim auto-configuration extension
#
# When running on KVM, automatically sets the 'xen-shim' feature on
# security-critical VMs (those that provide_network or have the
# 'servicevm' feature) so they use the QEMU Xen HVM emulation template.
#
# This can be overridden by explicitly setting the feature to '0'.
#
# This library is free software; you can redistribute it and/or
# modify it under the terms of the GNU Lesser General Public
# License as published by the Free Software Foundation; either
# version 2.1 of the License, or (at your option) any later version.

import qubes.config
import qubes.ext


class KvmXenShimExtension(qubes.ext.Extension):
    """Auto-enable xen-shim for security VMs on KVM."""

    @qubes.ext.handler("domain-pre-start", system=True)
    async def on_domain_pre_start(self, vm, event, **kwargs):
        if qubes.config.backend_vmm != "kvm":
            return

        explicit = vm.features.get("xen-shim", None)
        if explicit is not None:
            return

        if self._is_security_vm(vm):
            vm.log.info(
                "KVM xen-shim: auto-enabling for security VM %s",
                vm.name,
            )
            vm.features["xen-shim"] = "1"

    @staticmethod
    def _is_security_vm(vm):
        """Heuristic: a VM is security-critical if it provides network
        services, is a servicevm, or has the 'security-vm' tag."""
        if getattr(vm, "provides_network", False):
            return True
        if vm.features.get("servicevm", False):
            return True
        if "security-vm" in getattr(vm, "tags", ()):
            return True
        return False
