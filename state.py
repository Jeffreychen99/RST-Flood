"""Shared mutable state for all modules."""

from config import MODE_RST


class State:
    """One instance, imported everywhere. Main() fills it in."""

    def __init__(self):
        # attack control
        self.running = True
        self.attack_mode = MODE_RST   # rst / takeover / both

        # us
        self.my_ip = None
        self.my_mac = None
        self.iface = None

        # gateway
        self.gw_ip = None
        self.gw_mac = None
        self.gw_v6 = None              # IPv6 link-local, or None

        # victim
        self.target_ip = None
        self.target_mac = None
        self.v6_addrs = set()          # victim's IPv6 addresses
        self.killed_conns = set()       # conns already logged to console


state = State()
