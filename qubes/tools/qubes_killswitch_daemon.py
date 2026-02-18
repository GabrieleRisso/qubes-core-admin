#!/usr/bin/env python3
# -*- coding: utf-8 -*-
#
# qubes-killswitch-daemon — Entry point for the killswitch security daemon
#
# This is the CLI wrapper that setup.py auto-discovers and installs
# as /usr/bin/qubes-killswitch-daemon (via get_console_scripts()).
#
# Copyright (C) 2024-2026  Qubes OS KVM Contributors
# License: GPL-2.0-or-later

import argparse
import asyncio
import logging
import logging.handlers
import os
import sys

import qubes.killswitch


def main(args=None):
    parser = argparse.ArgumentParser(
        description="Qubes OS killswitch security daemon",
        prog="qubes-killswitch-daemon",
    )
    parser.add_argument(
        "--config",
        "-c",
        metavar="FILE",
        default=qubes.killswitch.DEFAULT_CONFIG_PATH,
        help="Path to killswitch config file (default: %(default)s)",
    )
    parser.add_argument(
        "--foreground",
        "-f",
        action="store_true",
        default=False,
        help="Run in foreground with stderr logging",
    )
    parser.add_argument(
        "--debug",
        "-d",
        action="store_true",
        default=False,
        help="Enable debug-level logging",
    )
    opts = parser.parse_args(args)

    # Setup logging
    log_level = logging.DEBUG if opts.debug else logging.INFO

    # Always log to syslog
    ha_syslog = logging.handlers.SysLogHandler("/dev/log")
    ha_syslog.setFormatter(
        logging.Formatter("qubes-killswitch[%(process)d]: %(message)s")
    )
    logging.root.addHandler(ha_syslog)
    logging.root.setLevel(log_level)

    if opts.foreground:
        ha_stderr = logging.StreamHandler(sys.stderr)
        ha_stderr.setFormatter(
            logging.Formatter(
                "%(asctime)s %(name)s [%(levelname)s] %(message)s"
            )
        )
        logging.root.addHandler(ha_stderr)

    log = logging.getLogger("qubes.killswitch")
    log.info("Starting killswitch daemon (config=%s)", opts.config)

    daemon = qubes.killswitch.KillswitchDaemon(config_path=opts.config)

    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)

    try:
        loop.run_until_complete(daemon.run())
    except KeyboardInterrupt:
        log.info("Interrupted by keyboard")
    except Exception:
        log.exception("Fatal error in killswitch daemon")
        return 1
    finally:
        loop.close()

    return 0


if __name__ == "__main__":
    sys.exit(main())
