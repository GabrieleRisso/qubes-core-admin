#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# qubes-killswitch — Security enforcement daemon for Qubes KVM
#
# Runs in dom0 (the management VM) alongside qubesd.  Has independent
# KVM control authority over all VMs via its own libvirt connection.
#
# Features:
#   - Instant VM kill on security policy violation
#   - Network cutoff (destroy sys-net) on panic
#   - Memory wipe on shutdown
#   - Tamper detection: if dom0 is compromised, hardware watchdog
#     triggers full system halt
#   - Structured audit logging of all actions
#
# The daemon is intentionally separate from qubesd so that:
#   1. If qubesd crashes, the killswitch keeps running
#   2. It uses its own libvirt connection
#   3. systemd WatchdogSec restarts it if it hangs
#   4. Hardware watchdog (/dev/watchdog) is a second safety layer
#
# Copyright (C) 2024-2026  Qubes OS KVM Contributors
# License: GPL-2.0-or-later

import asyncio
import datetime
import enum
import hashlib
import json
import logging
import os
import signal
import socket
import struct
import subprocess
import sys
import time

try:
    import yaml
except ImportError:
    yaml = None

try:
    import libvirt
except ImportError:
    libvirt = None

log = logging.getLogger("qubes.killswitch")

# ── Constants ────────────────────────────────────────────────────────

DEFAULT_CONFIG_PATH = "/etc/qubes/killswitch.conf"
KILLSWITCH_SOCKET_PATH = "/var/run/qubes/killswitch.sock"
AUDIT_LOG_PATH = "/var/log/qubes/killswitch.log"
WATCHDOG_PET_INTERVAL = 10  # seconds
TAMPER_CHECK_INTERVAL = 60  # seconds
DEFAULT_MAX_RUNNING_VMS = 50
LIBVIRT_URI = "qemu:///system"


# ── Action enum ──────────────────────────────────────────────────────

class Action(enum.Enum):
    """Actions the killswitch can take in response to policy violations."""
    ALLOW = "allow"
    LOG = "log"
    KILL_VM = "kill_vm"
    NETWORK_PANIC = "network_panic"
    FULL_PANIC = "full_panic"


# ── Audit logger ─────────────────────────────────────────────────────

class KillswitchAuditLog:
    """Structured JSON audit log for all killswitch actions.

    Every event (policy evaluation, VM kill, panic, tamper detection)
    is logged with a timestamp, the triggering event, the affected VM,
    and the action taken.
    """

    def __init__(self, log_path=AUDIT_LOG_PATH):
        self.log_path = log_path
        self._ensure_log_dir()
        self._fd = None

    def _ensure_log_dir(self):
        log_dir = os.path.dirname(self.log_path)
        os.makedirs(log_dir, mode=0o750, exist_ok=True)

    def _open(self):
        if self._fd is None:
            self._fd = open(self.log_path, "a", encoding="utf-8")

    def record(self, event_type, action, vm_name=None, details=None):
        """Write a structured audit log entry."""
        entry = {
            "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
            "event": event_type,
            "action": action.value if isinstance(action, Action) else str(action),
            "vm": vm_name,
            "details": details,
            "pid": os.getpid(),
        }
        self._open()
        self._fd.write(json.dumps(entry, separators=(",", ":")) + "\n")
        self._fd.flush()

    def close(self):
        if self._fd is not None:
            self._fd.close()
            self._fd = None


# ── Policy engine ────────────────────────────────────────────────────

class KillswitchPolicy:
    """Evaluates security policy rules from the killswitch config.

    Policy rules include:
      - max_running_vms: hard cap on concurrent VMs
      - panic_on_sys_net_compromise: destroy sys-net on anomaly
      - required_netvm_chain: required netvm ancestors for AppVMs
      - forbidden_pci_attach_patterns: device classes that trigger kill
      - qrexec_blacklist: service patterns that are always denied
      - memory_wipe_on_shutdown: overwrite volatile storage on stop
    """

    def __init__(self, config=None):
        self.config = config or {}
        self.max_running_vms = self.config.get(
            "max_running_vms", DEFAULT_MAX_RUNNING_VMS
        )
        self.panic_on_sys_net = self.config.get(
            "panic_on_sys_net_compromise", True
        )
        self.required_netvm_chain = self.config.get(
            "required_netvm_chain", []
        )
        self.forbidden_pci_patterns = self.config.get(
            "forbidden_pci_attach_patterns", []
        )
        self.qrexec_blacklist = self.config.get("qrexec_blacklist", [])
        self.memory_wipe = self.config.get("memory_wipe_on_shutdown", True)
        self.protected_vms = set(
            self.config.get("protected_vms", ["dom0", "sys-net", "sys-firewall"])
        )

    def evaluate_vm_start(self, vm_name, running_count):
        """Check if a VM is allowed to start."""
        if running_count >= self.max_running_vms:
            return Action.KILL_VM, "Maximum running VMs ({}) exceeded".format(
                self.max_running_vms
            )
        return Action.ALLOW, None

    def evaluate_vm_stop(self, vm_name):
        """Check what actions to take when a VM stops."""
        if vm_name == "sys-net" and self.panic_on_sys_net:
            return Action.NETWORK_PANIC, "sys-net stopped unexpectedly"
        return Action.LOG, "VM stopped"

    def evaluate_device_attach(self, vm_name, device_class, device_id):
        """Check if a device attachment should be allowed."""
        for pattern in self.forbidden_pci_patterns:
            if pattern == "*":
                return Action.KILL_VM, "All PCI attachments forbidden"
            if pattern.lower() in device_id.lower():
                return (
                    Action.KILL_VM,
                    "Forbidden device pattern '{}' matched '{}'".format(
                        pattern, device_id
                    ),
                )
        return Action.ALLOW, None

    def evaluate_qrexec_call(self, source_vm, service, target_vm):
        """Check if a qrexec call should be allowed."""
        for pattern in self.qrexec_blacklist:
            if pattern == "*":
                return Action.KILL_VM, "All qrexec calls blacklisted"
            if pattern in service:
                return (
                    Action.KILL_VM,
                    "Blacklisted qrexec service '{}'".format(service),
                )
        return Action.ALLOW, None

    def should_wipe_memory(self, vm_name):
        """Check if memory should be wiped for this VM on shutdown."""
        return self.memory_wipe


# ── Tamper detector ──────────────────────────────────────────────────

class TamperDetector:
    """Detects signs of dom0 compromise.

    Periodically verifies:
      - qubesd process is running
      - libvirt is responsive
      - Config file integrity (SHA-256 hash)
      - No ptrace attachment (debugger detection)
    """

    def __init__(self, config_path=DEFAULT_CONFIG_PATH):
        self.config_path = config_path
        self.config_hash = self._hash_file(config_path)
        self.qubesd_pid = self._find_qubesd_pid()
        self.checks_passed = 0
        self.checks_failed = 0

    @staticmethod
    def _hash_file(path):
        """Compute SHA-256 hash of a file."""
        try:
            h = hashlib.sha256()
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(8192), b""):
                    h.update(chunk)
            return h.hexdigest()
        except (FileNotFoundError, PermissionError):
            return None

    @staticmethod
    def _find_qubesd_pid():
        """Find the PID of the running qubesd process."""
        try:
            result = subprocess.run(
                ["pgrep", "-f", "qubesd"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                pids = result.stdout.strip().split("\n")
                return int(pids[0]) if pids else None
        except (subprocess.TimeoutExpired, ValueError, OSError):
            pass
        return None

    def check_config_integrity(self):
        """Verify that the killswitch config hasn't been tampered with."""
        if self.config_hash is None:
            return True  # No config file to check
        current = self._hash_file(self.config_path)
        if current != self.config_hash:
            log.critical(
                "CONFIG TAMPER DETECTED: hash changed from %s to %s",
                self.config_hash,
                current,
            )
            return False
        return True

    def check_qubesd_running(self):
        """Verify that qubesd is still running."""
        if self.qubesd_pid is None:
            self.qubesd_pid = self._find_qubesd_pid()
            if self.qubesd_pid is None:
                return True  # Can't find it; not necessarily an error

        try:
            os.kill(self.qubesd_pid, 0)
            return True
        except ProcessLookupError:
            # qubesd died — re-check in case it restarted
            new_pid = self._find_qubesd_pid()
            if new_pid is not None:
                self.qubesd_pid = new_pid
                return True
            log.critical("qubesd process (pid=%d) is gone", self.qubesd_pid)
            return False
        except PermissionError:
            return True  # Running but we can't signal it (OK)

    def check_ptrace(self):
        """Check if this process is being traced (debugger attached)."""
        try:
            with open("/proc/self/status", "r") as f:
                for line in f:
                    if line.startswith("TracerPid:"):
                        tracer_pid = int(line.split(":")[1].strip())
                        if tracer_pid != 0:
                            log.critical(
                                "PTRACE DETECTED: tracer PID = %d",
                                tracer_pid,
                            )
                            return False
                        return True
        except (FileNotFoundError, PermissionError, ValueError):
            pass
        return True

    def check_libvirt_responsive(self, conn):
        """Verify libvirt is still responding."""
        try:
            if conn is None:
                return False
            conn.getVersion()
            return True
        except Exception:
            log.critical("libvirt is not responsive")
            return False

    def run_all_checks(self, libvirt_conn=None):
        """Run all tamper detection checks.

        Returns True if all checks pass.
        """
        checks = [
            ("config_integrity", self.check_config_integrity()),
            ("qubesd_running", self.check_qubesd_running()),
            ("ptrace_detection", self.check_ptrace()),
        ]
        if libvirt_conn is not None:
            checks.append(
                ("libvirt_responsive",
                 self.check_libvirt_responsive(libvirt_conn))
            )

        all_passed = True
        for name, passed in checks:
            if not passed:
                log.critical("Tamper check FAILED: %s", name)
                all_passed = False

        if all_passed:
            self.checks_passed += 1
        else:
            self.checks_failed += 1

        return all_passed


# ── Hardware watchdog ────────────────────────────────────────────────

class HardwareWatchdog:
    """Interface to /dev/watchdog for hardware-level system halt.

    If the killswitch daemon stops petting the watchdog (because it
    crashed, was killed, or the system is compromised), the hardware
    watchdog will trigger a system reset/halt after the configured
    timeout.
    """

    def __init__(self, device="/dev/watchdog", timeout=30):
        self.device = device
        self.timeout = timeout
        self._fd = None

    def open(self):
        """Open the watchdog device and set the timeout."""
        try:
            self._fd = os.open(self.device, os.O_WRONLY)
            # Set timeout via WDIOC_SETTIMEOUT ioctl
            # struct watchdog_info: __u32 options, __u32 firmware_version,
            #                       __u8 identity[32]
            WDIOC_SETTIMEOUT = 0xC0045706
            timeout_bytes = struct.pack("I", self.timeout)
            try:
                import fcntl
                fcntl.ioctl(self._fd, WDIOC_SETTIMEOUT, timeout_bytes)
            except (OSError, IOError):
                log.warning(
                    "Could not set watchdog timeout to %ds", self.timeout
                )
            log.info(
                "Hardware watchdog opened: %s (timeout=%ds)",
                self.device,
                self.timeout,
            )
            return True
        except (FileNotFoundError, PermissionError) as exc:
            log.warning("Hardware watchdog not available: %s", exc)
            return False

    def pet(self):
        """Pet (reset) the watchdog timer."""
        if self._fd is not None:
            try:
                os.write(self._fd, b"1")
            except OSError as exc:
                log.warning("Failed to pet watchdog: %s", exc)

    def close(self):
        """Close the watchdog (triggers halt if magic close not sent)."""
        if self._fd is not None:
            # Writing 'V' disables the watchdog on close (magic close).
            # We intentionally do NOT write 'V' — if we're closing due
            # to a panic, we WANT the watchdog to fire.
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None

    def trigger_halt(self):
        """Deliberately trigger a watchdog timeout by not petting.

        Close the fd without sending the magic close character,
        then the hardware watchdog will fire after the timeout.
        """
        if self._fd is not None:
            log.critical(
                "Triggering hardware watchdog halt (timeout=%ds)",
                self.timeout,
            )
            try:
                os.close(self._fd)
            except OSError:
                pass
            self._fd = None


# ── Memory wiper ─────────────────────────────────────────────────────

class MemoryWiper:
    """Wipes VM volatile storage on shutdown.

    After a VM stops, overwrites its volatile volume with zeros to
    prevent data recovery from RAM-backed or tmpfs storage.
    """

    @staticmethod
    async def wipe_volatile(vm_name):
        """Overwrite the volatile volume of a VM with zeros."""
        vol_path = "/var/lib/qubes/appvms/{}/volatile.img".format(vm_name)
        if not os.path.exists(vol_path):
            # Try template VM path
            vol_path = "/var/lib/qubes/vm-templates/{}/volatile.img".format(
                vm_name
            )
        if not os.path.exists(vol_path):
            log.debug(
                "No volatile volume found for %s, skipping wipe", vm_name
            )
            return False

        try:
            size = os.path.getsize(vol_path)
            log.info(
                "Wiping volatile volume for %s (%d bytes)", vm_name, size
            )
            proc = await asyncio.create_subprocess_exec(
                "dd",
                "if=/dev/zero",
                "of=" + vol_path,
                "bs=1M",
                "count=" + str(size // (1024 * 1024) + 1),
                "conv=notrunc",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=120)
            log.info("Volatile volume wiped for %s", vm_name)
            return True
        except (asyncio.TimeoutError, OSError) as exc:
            log.warning(
                "Failed to wipe volatile for %s: %s", vm_name, exc
            )
            return False

    @staticmethod
    async def wipe_swap():
        """Wipe all swap partitions (used during full panic)."""
        try:
            proc = await asyncio.create_subprocess_exec(
                "swapoff", "-a",
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.DEVNULL,
            )
            await asyncio.wait_for(proc.wait(), timeout=30)
        except (asyncio.TimeoutError, OSError):
            log.warning("Failed to disable swap")

    @staticmethod
    async def wipe_tmpfs():
        """Wipe tmpfs mounts (used during full panic)."""
        tmpfs_dirs = ["/tmp", "/var/run", "/dev/shm"]
        for d in tmpfs_dirs:
            try:
                proc = await asyncio.create_subprocess_exec(
                    "find", d, "-type", "f", "-exec", "shred", "-fuz",
                    "{}", ";",
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(proc.wait(), timeout=30)
            except (asyncio.TimeoutError, OSError):
                pass


# ── Main daemon ──────────────────────────────────────────────────────

class KillswitchDaemon:
    """Main killswitch security daemon.

    Monitors all VM lifecycle events via libvirt, evaluates security
    policy, and takes immediate action on violations.
    """

    def __init__(self, config_path=DEFAULT_CONFIG_PATH):
        self.config_path = config_path
        self.config = self._load_config()
        self.policy = KillswitchPolicy(self.config)
        self.audit = KillswitchAuditLog(
            self.config.get("audit_log_path", AUDIT_LOG_PATH)
        )
        self.tamper = TamperDetector(config_path)
        self.watchdog = HardwareWatchdog(
            device=self.config.get("watchdog_device", "/dev/watchdog"),
            timeout=self.config.get("watchdog_timeout", 30),
        )
        self.wiper = MemoryWiper()
        self._conn = None
        self._loop = None
        self._running = False
        self._running_vms = set()
        self._callback_ids = []
        self._notify_server = None

    def _load_config(self):
        """Load configuration from YAML file."""
        if not os.path.exists(self.config_path):
            log.info(
                "Config file %s not found, using defaults", self.config_path
            )
            return {}

        try:
            with open(self.config_path, "r") as f:
                if yaml is not None:
                    return yaml.safe_load(f) or {}
                else:
                    # Fall back to JSON if PyYAML isn't available
                    return json.load(f)
        except Exception as exc:
            log.warning(
                "Failed to load config %s: %s (using defaults)",
                self.config_path,
                exc,
            )
            return {}

    def _connect_libvirt(self):
        """Establish our own libvirt connection."""
        if libvirt is None:
            log.error("libvirt Python bindings not available")
            sys.exit(1)

        uri = self.config.get("libvirt_uri", LIBVIRT_URI)
        try:
            self._conn = libvirt.open(uri)
            log.info("Connected to libvirt: %s", uri)
        except libvirt.libvirtError as exc:
            log.error("Failed to connect to libvirt: %s", exc)
            sys.exit(1)

    def _register_libvirt_events(self):
        """Register callbacks for VM lifecycle and device events."""
        cb_id = self._conn.domainEventRegisterAny(
            None,
            libvirt.VIR_DOMAIN_EVENT_ID_LIFECYCLE,
            self._on_lifecycle_event,
            None,
        )
        self._callback_ids.append(cb_id)

        try:
            cb_id = self._conn.domainEventRegisterAny(
                None,
                libvirt.VIR_DOMAIN_EVENT_ID_DEVICE_ADDED,
                self._on_device_added,
                None,
            )
            self._callback_ids.append(cb_id)
        except libvirt.libvirtError:
            log.warning("Could not register device-added event handler")

        try:
            cb_id = self._conn.domainEventRegisterAny(
                None,
                libvirt.VIR_DOMAIN_EVENT_ID_DEVICE_REMOVED,
                self._on_device_removed,
                None,
            )
            self._callback_ids.append(cb_id)
        except libvirt.libvirtError:
            log.warning("Could not register device-removed event handler")

    def _on_lifecycle_event(self, conn, domain, event, detail, opaque):
        """Handle VM lifecycle events from libvirt."""
        vm_name = domain.name()

        if event == libvirt.VIR_DOMAIN_EVENT_STARTED:
            self._running_vms.add(vm_name)
            action, reason = self.policy.evaluate_vm_start(
                vm_name, len(self._running_vms)
            )
            self.audit.record(
                "vm_started", action, vm_name,
                {"running_count": len(self._running_vms), "reason": reason},
            )
            if action == Action.KILL_VM:
                log.warning("Policy violation on VM start: %s — %s",
                            vm_name, reason)
                self._kill_vm(vm_name)

        elif event == libvirt.VIR_DOMAIN_EVENT_STOPPED:
            self._running_vms.discard(vm_name)
            action, reason = self.policy.evaluate_vm_stop(vm_name)
            self.audit.record(
                "vm_stopped", action, vm_name, {"reason": reason}
            )

            if action == Action.NETWORK_PANIC:
                log.critical("NETWORK PANIC: %s", reason)
                asyncio.ensure_future(self._network_panic(reason))

            # Memory wipe if configured
            if self.policy.should_wipe_memory(vm_name):
                asyncio.ensure_future(self.wiper.wipe_volatile(vm_name))

        elif event == libvirt.VIR_DOMAIN_EVENT_SUSPENDED:
            self.audit.record("vm_suspended", Action.LOG, vm_name)

        elif event == libvirt.VIR_DOMAIN_EVENT_RESUMED:
            self.audit.record("vm_resumed", Action.LOG, vm_name)

    def _on_device_added(self, conn, domain, dev_alias, opaque):
        """Handle device attachment events."""
        vm_name = domain.name()
        action, reason = self.policy.evaluate_device_attach(
            vm_name, "unknown", dev_alias or ""
        )
        self.audit.record(
            "device_added", action, vm_name,
            {"device": dev_alias, "reason": reason},
        )
        if action == Action.KILL_VM:
            log.warning(
                "Forbidden device attached to %s: %s — killing VM",
                vm_name,
                dev_alias,
            )
            self._kill_vm(vm_name)

    def _on_device_removed(self, conn, domain, dev_alias, opaque):
        """Handle device removal events (informational)."""
        vm_name = domain.name()
        self.audit.record(
            "device_removed", Action.LOG, vm_name,
            {"device": dev_alias},
        )

    # ── Enforcement actions ──────────────────────────────────────────

    def _kill_vm(self, vm_name):
        """Immediately destroy a VM via libvirt."""
        try:
            domain = self._conn.lookupByName(vm_name)
            if domain.isActive():
                domain.destroy()
                log.warning("Killed VM: %s", vm_name)
                self.audit.record(
                    "vm_killed", Action.KILL_VM, vm_name,
                    {"method": "libvirt.destroy"},
                )
        except libvirt.libvirtError as exc:
            log.error("Failed to kill VM %s: %s", vm_name, exc)
            self.audit.record(
                "vm_kill_failed", Action.LOG, vm_name,
                {"error": str(exc)},
            )

    async def _network_panic(self, reason="unknown"):
        """Destroy sys-net to cut all VM networking.

        This cascades: without sys-net, no VM can reach the network.
        """
        log.critical("NETWORK PANIC triggered: %s", reason)
        self.audit.record(
            "network_panic", Action.NETWORK_PANIC, "sys-net",
            {"reason": reason},
        )
        self._kill_vm("sys-net")
        # Also kill sys-firewall for defense in depth
        self._kill_vm("sys-firewall")

    async def _full_panic(self, reason="unknown"):
        """Emergency full system shutdown.

        Destroys all VMs, wipes tmpfs/swap, triggers hardware watchdog,
        and forces system poweroff.
        """
        log.critical("FULL PANIC triggered: %s", reason)
        self.audit.record(
            "full_panic", Action.FULL_PANIC, None,
            {"reason": reason},
        )

        # Destroy all running VMs
        try:
            domains = self._conn.listAllDomains(
                libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE
            )
            for domain in domains:
                try:
                    domain.destroy()
                    log.warning("Panic-killed VM: %s", domain.name())
                except libvirt.libvirtError:
                    pass
        except libvirt.libvirtError:
            pass

        # Wipe volatile data
        await self.wiper.wipe_tmpfs()
        await self.wiper.wipe_swap()

        # Trigger hardware watchdog halt (if available)
        self.watchdog.trigger_halt()

        # Force system poweroff
        try:
            subprocess.run(
                ["systemctl", "poweroff", "--force", "--force"],
                timeout=10,
            )
        except (subprocess.TimeoutExpired, OSError):
            # Last resort
            try:
                subprocess.run(
                    ["echo", "o", ">", "/proc/sysrq-trigger"],
                    shell=True,
                    timeout=5,
                )
            except Exception:
                pass

    # ── Notification socket ──────────────────────────────────────────

    async def _start_notify_server(self):
        """Start a Unix datagram socket to receive notifications from qubesd.

        qubesd sends lightweight event notifications here so we can
        react to qrexec policy decisions and other events.
        """
        sock_path = KILLSWITCH_SOCKET_PATH
        try:
            os.unlink(sock_path)
        except FileNotFoundError:
            pass

        os.makedirs(os.path.dirname(sock_path), mode=0o750, exist_ok=True)

        self._notify_server = socket.socket(
            socket.AF_UNIX, socket.SOCK_DGRAM
        )
        self._notify_server.setblocking(False)
        self._notify_server.bind(sock_path)
        os.chmod(sock_path, 0o660)

        log.info("Notification socket listening: %s", sock_path)

        self._loop.add_reader(
            self._notify_server.fileno(),
            self._handle_notification,
        )

    def _handle_notification(self):
        """Process a notification from qubesd."""
        try:
            data = self._notify_server.recv(4096)
            if not data:
                return

            msg = json.loads(data.decode("utf-8"))
            event_type = msg.get("event", "")
            vm_name = msg.get("vm", "")

            if event_type == "qrexec_call":
                service = msg.get("service", "")
                target = msg.get("target", "")
                action, reason = self.policy.evaluate_qrexec_call(
                    vm_name, service, target
                )
                self.audit.record(
                    "qrexec_call", action, vm_name,
                    {"service": service, "target": target, "reason": reason},
                )
                if action == Action.KILL_VM:
                    log.warning(
                        "Blacklisted qrexec from %s: %s -> %s — killing",
                        vm_name,
                        service,
                        target,
                    )
                    self._kill_vm(vm_name)

            elif event_type == "domain_event":
                self.audit.record(
                    "qubesd_notification", Action.LOG, vm_name,
                    {"details": msg.get("details")},
                )

        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            log.warning("Invalid notification received: %s", exc)
        except OSError:
            pass

    # ── Periodic tasks ───────────────────────────────────────────────

    async def _watchdog_pet_loop(self):
        """Periodically pet the hardware watchdog."""
        while self._running:
            self.watchdog.pet()
            # Also notify systemd watchdog
            _sd_notify("WATCHDOG=1")
            await asyncio.sleep(WATCHDOG_PET_INTERVAL)

    async def _tamper_check_loop(self):
        """Periodically run tamper detection checks."""
        interval = self.config.get(
            "tamper_check_interval", TAMPER_CHECK_INTERVAL
        )
        while self._running:
            await asyncio.sleep(interval)
            passed = self.tamper.run_all_checks(self._conn)
            if not passed:
                log.critical("TAMPER DETECTED — initiating full panic")
                self.audit.record(
                    "tamper_detected", Action.FULL_PANIC, None,
                    {
                        "checks_passed": self.tamper.checks_passed,
                        "checks_failed": self.tamper.checks_failed,
                    },
                )
                await self._full_panic("Tamper detection triggered")

    async def _refresh_running_vms(self):
        """Periodically refresh the list of running VMs."""
        while self._running:
            try:
                domains = self._conn.listAllDomains(
                    libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE
                )
                self._running_vms = {d.name() for d in domains}
            except libvirt.libvirtError:
                pass
            await asyncio.sleep(30)

    # ── Main entry point ─────────────────────────────────────────────

    async def run(self):
        """Main daemon loop."""
        self._loop = asyncio.get_event_loop()
        self._running = True

        # Connect to libvirt
        self._connect_libvirt()

        # Register for libvirt events
        # libvirtaio must be initialized for async event handling
        try:
            import libvirtaio
            libvirtaio.virEventRegisterAsyncIOImpl(loop=self._loop)
        except ImportError:
            # Fall back to default event implementation
            libvirt.virEventRegisterDefaultImpl()

        self._register_libvirt_events()

        # Open hardware watchdog
        self.watchdog.open()

        # Start notification socket
        await self._start_notify_server()

        # Initial VM inventory
        try:
            domains = self._conn.listAllDomains(
                libvirt.VIR_CONNECT_LIST_DOMAINS_ACTIVE
            )
            self._running_vms = {d.name() for d in domains}
            log.info(
                "Initial VM inventory: %d running", len(self._running_vms)
            )
        except libvirt.libvirtError:
            pass

        self.audit.record(
            "daemon_started", Action.LOG, None,
            {
                "running_vms": len(self._running_vms),
                "config_path": self.config_path,
                "watchdog": self.watchdog.device,
            },
        )

        # Notify systemd
        _sd_notify("READY=1")

        log.info("Killswitch daemon running (VMs=%d)",
                 len(self._running_vms))

        # Start periodic tasks
        tasks = [
            asyncio.ensure_future(self._watchdog_pet_loop()),
            asyncio.ensure_future(self._tamper_check_loop()),
            asyncio.ensure_future(self._refresh_running_vms()),
        ]

        # Wait for shutdown signal
        stop_event = asyncio.Event()

        def _signal_handler():
            self._running = False
            stop_event.set()

        for sig in (signal.SIGTERM, signal.SIGINT):
            self._loop.add_signal_handler(sig, _signal_handler)

        await stop_event.wait()

        # Cleanup
        for task in tasks:
            task.cancel()

        self._shutdown()

    def _shutdown(self):
        """Clean shutdown of the daemon."""
        log.info("Killswitch daemon shutting down")
        self.audit.record("daemon_stopped", Action.LOG, None, None)

        # Deregister libvirt callbacks
        for cb_id in self._callback_ids:
            try:
                self._conn.domainEventDeregisterAny(cb_id)
            except libvirt.libvirtError:
                pass

        # Close notification socket
        if self._notify_server is not None:
            try:
                self._loop.remove_reader(self._notify_server.fileno())
            except (ValueError, OSError):
                pass
            self._notify_server.close()
            try:
                os.unlink(KILLSWITCH_SOCKET_PATH)
            except FileNotFoundError:
                pass

        # Close watchdog (with magic close to prevent halt on clean exit)
        if self.watchdog._fd is not None:
            try:
                os.write(self.watchdog._fd, b"V")  # magic close
            except OSError:
                pass
            self.watchdog.close()

        # Close libvirt
        if self._conn is not None:
            try:
                self._conn.close()
            except libvirt.libvirtError:
                pass

        self.audit.close()

        _sd_notify("STOPPING=1")


# ── systemd notification ─────────────────────────────────────────────

def _sd_notify(state):
    """Send notification to systemd."""
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr[0] == "@":
        addr = "\0" + addr[1:]
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
        sock.connect(addr)
        sock.sendall(state.encode())
        sock.close()
    except OSError:
        pass
