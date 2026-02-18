#
# The Qubes OS Project, https://www.qubes-os.org/
#
# Copyright (C) 2024-2026  Qubes OS KVM Contributors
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

"""vhost-user networking mixin for Qubes KVM VMs.

Implements Spectrum OS-style network isolation where:
  - sys-net gets the physical NIC via VFIO passthrough
  - sys-net runs a vhost-user-net backend
  - Other VMs connect via vhost-user Unix sockets
  - sys-firewall sits between with nftables filtering

This replaces Xen's netback/netfront (and the default virtio-net tap
approach) with a KVM-native data path that never touches dom0's kernel
networking stack.

Activation is controlled by the ``net-backend`` VM feature:
    qvm-features sys-net net-backend vhost-user

When the feature is absent or set to any other value the legacy
virtio-net tap path is used, so this is fully opt-in.
"""

import errno
import logging
import os
import stat

import lxml.etree

import qubes.events
import qubes.exc

log = logging.getLogger(__name__)

VHOST_SOCKET_DIR = "/var/run/qubes/vhost"
VHOST_SOCKET_MODE = 0o660
VHOST_SOCKET_GROUP = "libvirt-qemu"


def _vhost_socket_path(vm):
    """Return the vhost-user socket path for *vm*."""
    return os.path.join(VHOST_SOCKET_DIR, "{}.sock".format(vm.name))


def _vhost_socket_path_for_peer(netvm, client_vm):
    """Return the per-client vhost-user socket path.

    The netvm (or firewall VM) creates one socket per connected client VM.
    """
    return os.path.join(
        VHOST_SOCKET_DIR,
        "{}-to-{}.sock".format(netvm.name, client_vm.name),
    )


def _is_vhost_user_enabled(vm):
    """Check whether *vm*'s netvm chain uses vhost-user networking."""
    netvm = getattr(vm, "netvm", None)
    if netvm is None:
        return False
    return netvm.features.get("net-backend", "") == "vhost-user"


def _ensure_socket_dir():
    """Create the vhost socket directory if it doesn't exist."""
    try:
        os.makedirs(VHOST_SOCKET_DIR, mode=0o750, exist_ok=True)
    except OSError as exc:
        if exc.errno != errno.EEXIST:
            raise


def _cleanup_socket(path):
    """Remove a Unix socket file if it exists."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISSOCK(st.st_mode):
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass


class VhostUserNetMixin(qubes.events.Emitter):
    """Mixin that adds vhost-user networking support to VMs.

    This mixin hooks into the domain lifecycle events to manage vhost-user
    socket creation/teardown and overrides the network attach/detach path
    when the ``net-backend=vhost-user`` feature flag is set on the netvm.
    """

    # ------------------------------------------------------------------
    # Socket lifecycle management
    # ------------------------------------------------------------------

    def vhost_create_sockets(self):
        """Create vhost-user sockets needed by this VM.

        Called during domain-pre-spawn for VMs whose netvm has the
        vhost-user backend enabled.

        For a **provides_network** VM (sys-net, sys-firewall) we create:
          - An upstream socket (this VM's own network ingress)
          - Per-client downstream sockets for each connected VM

        For a regular AppVM we only need the upstream socket that it
        connects to (created by its netvm).
        """
        _ensure_socket_dir()

        if self.provides_network:
            # Create downstream sockets for every client VM that will
            # connect through this netvm.
            for client_vm in self.connected_vms:
                sock_path = _vhost_socket_path_for_peer(self, client_vm)
                _cleanup_socket(sock_path)
                self.log.info(
                    "Prepared vhost-user socket: %s", sock_path
                )

        # If we have a netvm, our netvm should already have created our
        # per-client socket.  Just make sure the directory exists.
        if self.netvm is not None and _is_vhost_user_enabled(self):
            sock_path = _vhost_socket_path_for_peer(self.netvm, self)
            _cleanup_socket(sock_path)
            self.log.info(
                "Cleaned stale vhost-user socket (if any): %s", sock_path
            )

    def vhost_destroy_sockets(self):
        """Tear down vhost-user sockets for this VM.

        Called on domain-shutdown.
        """
        # Downstream sockets we manage as a netvm
        if self.provides_network:
            for client_vm in self.connected_vms:
                _cleanup_socket(
                    _vhost_socket_path_for_peer(self, client_vm)
                )

        # Our own upstream socket created by our netvm
        if self.netvm is not None:
            _cleanup_socket(
                _vhost_socket_path_for_peer(self.netvm, self)
            )

        # Generic per-vm socket
        _cleanup_socket(_vhost_socket_path(self))

    # ------------------------------------------------------------------
    # Network attach / detach overrides
    # ------------------------------------------------------------------

    def vhost_attach_network(self):
        """Attach this VM to its netvm via a vhost-user interface.

        Renders the ``net-vhost-kvm.xml`` libvirt device template and
        hot-plugs it.
        """
        if not self.is_running():
            raise qubes.exc.QubesVMNotRunningError(self)
        if self.netvm is None:
            raise qubes.exc.QubesVMError(
                self, "netvm should not be {}".format(self.netvm)
            )
        if not self.netvm.is_running():
            self.log.info("Starting NetVM (%s)", self.netvm.name)
            self.netvm.start()

        self.netvm.set_mapped_ip_info_for_vm(self)

        if self.is_paused():
            self.log.warning(
                "Deferred attaching vhost-user net device because "
                "qube is paused"
            )
            return

        sock_path = _vhost_socket_path_for_peer(self.netvm, self)
        xml = self.app.env.get_template(
            "libvirt/devices/net-vhost-kvm.xml"
        ).render(vm=self, vhost_socket_path=sock_path)
        self.libvirt_domain.attachDevice(xml)
        self.log.info(
            "Attached vhost-user network (socket=%s)", sock_path
        )

    def vhost_detach_network(self):
        """Detach the vhost-user network interface from this VM."""
        if not self.is_running():
            raise qubes.exc.QubesVMNotRunningError(self)

        root = lxml.etree.fromstring(self.libvirt_domain.XMLDesc())

        # Look for vhostuser interface first, then fall back to ethernet
        iface = root.find(".//interface[@type='vhostuser']")
        if iface is None:
            iface = root.find(".//interface[@type='ethernet']")

        if self.is_paused():
            self.log.warning(
                "Deferred detaching vhost-user net device because "
                "qube is paused"
            )
            if iface is None:
                return
            deferred_from = self.features.get(
                "deferred-netvm-original", None
            )
            if deferred_from is not None:
                return
            # Record netvm name for deferred handling
            self.features["deferred-netvm-original"] = str(
                self.netvm.name if self.netvm else ""
            )
            return

        if iface is None:
            return
        self.libvirt_domain.detachDevice(
            lxml.etree.tostring(iface).decode()
        )

    # ------------------------------------------------------------------
    # Query helpers
    # ------------------------------------------------------------------

    @staticmethod
    def is_vhost_user_backend(vm):
        """Return True if *vm* advertises itself as a vhost-user network
        backend."""
        return vm.features.get("net-backend", "") == "vhost-user"

    @staticmethod
    def get_vhost_socket_dir():
        """Return the base directory for vhost-user sockets."""
        return VHOST_SOCKET_DIR

    @staticmethod
    def vhost_socket_for_vm(vm):
        """Return the primary vhost-user socket path for *vm*."""
        return _vhost_socket_path(vm)

    @staticmethod
    def vhost_socket_for_peer(netvm, client_vm):
        """Return the per-client vhost-user socket path."""
        return _vhost_socket_path_for_peer(netvm, client_vm)

    # ------------------------------------------------------------------
    # Lifecycle event handlers
    # ------------------------------------------------------------------

    @qubes.events.handler("domain-pre-spawn")
    def on_vhost_domain_pre_spawn(self, event, **kwargs):
        """Prepare vhost-user sockets before the domain is created."""
        # pylint: disable=unused-argument
        if not _is_vhost_user_enabled(self) and not (
            self.provides_network
            and self.features.get("net-backend", "") == "vhost-user"
        ):
            return
        self.vhost_create_sockets()

    @qubes.events.handler("domain-start")
    async def on_vhost_domain_start(self, event, **kwargs):
        """When a netvm with vhost-user starts, ensure downstream VMs
        that are already running get reconnected."""
        # pylint: disable=unused-argument
        if not self.provides_network:
            return
        if self.features.get("net-backend", "") != "vhost-user":
            return

        _ensure_socket_dir()
        for client_vm in self.connected_vms:
            if not client_vm.is_running() or client_vm.is_paused():
                continue
            # Recreate the per-client socket
            sock_path = _vhost_socket_path_for_peer(self, client_vm)
            _cleanup_socket(sock_path)
            try:
                client_vm.vhost_attach_network()
            except (qubes.exc.QubesException, Exception):
                client_vm.log.warning(
                    "Cannot re-attach vhost-user network",
                    exc_info=True,
                )

    @qubes.events.handler("domain-shutdown")
    def on_vhost_domain_shutdown(self, event, **kwargs):
        """Clean up vhost-user sockets when domain shuts down."""
        # pylint: disable=unused-argument
        self.vhost_destroy_sockets()

    @qubes.events.handler("domain-pre-shutdown")
    def on_vhost_domain_pre_shutdown(self, event, force=False):
        """Before shutting down a vhost-user netvm, detach connected VMs."""
        # pylint: disable=unused-argument
        if not self.provides_network:
            return
        if self.features.get("net-backend", "") != "vhost-user":
            return

        for client_vm in self.connected_vms:
            if not client_vm.is_running():
                continue
            try:
                client_vm.vhost_detach_network()
            except (qubes.exc.QubesException, Exception):
                if not force:
                    raise
                client_vm.log.warning(
                    "Failed to detach vhost-user network (forced)",
                    exc_info=True,
                )

    @qubes.events.handler("net-domain-connect")
    def on_vhost_net_domain_connect(self, event, vm):
        """When a new VM connects to this netvm and vhost-user is active,
        prepare its socket."""
        # pylint: disable=unused-argument
        if self.features.get("net-backend", "") != "vhost-user":
            return
        _ensure_socket_dir()
        sock_path = _vhost_socket_path_for_peer(self, vm)
        _cleanup_socket(sock_path)
        self.log.info(
            "Prepared vhost-user socket for new client %s: %s",
            vm.name,
            sock_path,
        )

    @qubes.events.handler("feature-set:net-backend")
    def on_vhost_feature_set(self, event, name, newvalue, oldvalue=None):
        """Validate the net-backend feature value."""
        # pylint: disable=unused-argument
        if newvalue not in ("", "vhost-user", "virtio-net"):
            raise qubes.exc.QubesValueError(
                "Invalid net-backend value '{}'. "
                "Allowed: 'vhost-user', 'virtio-net', or empty.".format(
                    newvalue
                )
            )
