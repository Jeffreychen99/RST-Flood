"""Network discovery: who are we, where's the gateway, who's on the LAN."""

import socket
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

from scapy.all import ARP, Ether, srp, sr1

from state import state

# Vendor lookup database — import path varies across Scapy versions/installs.
ManufDB = None
try:
    from scapy.manufdb import ManufDB
except ImportError:
    try:
        from scapy.utils import ManufDB
    except ImportError:
        pass


# ------------------------------------------------------------ us & gateway

def get_local_ip():
    """Get this machine's LAN IP without touching Scapy's route table."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))  # doesn't actually send anything
        return s.getsockname()[0]
    finally:
        s.close()


def get_gateway_ip():
    """Get the default gateway by parsing the OS routing table."""
    try:
        out = subprocess.check_output(
            ["netstat", "-rn"], universal_newlines=True
        )
        for line in out.splitlines():
            if line.startswith("default"):
                return line.split()[1]
    except Exception:
        pass
    return None


def get_iface():
    """Which interface routes to the internet (e.g. en0)."""
    try:
        out = subprocess.check_output(
            ["route", "get", "8.8.8.8"], universal_newlines=True
        )
        for line in out.splitlines():
            if "interface:" in line:
                return line.split("interface:")[1].strip()
    except Exception:
        pass
    return None


def get_my_mac(iface):
    """Our own MAC, from ifconfig."""
    try:
        out = subprocess.check_output(["ifconfig", iface], universal_newlines=True)
        for line in out.splitlines():
            if "ether" in line:
                return line.split()[1].lower()
    except Exception:
        pass
    return None


def get_ipv6_gateway():
    """Parse the IPv6 default route (e.g. fe80::1%en0)."""
    try:
        out = subprocess.check_output(
            ["netstat", "-rn", "-f", "inet6"], universal_newlines=True
        )
        for line in out.splitlines():
            if line.startswith("default"):
                return line.split()[1].split("%")[0]  # strip %iface
    except Exception:
        pass
    return None


def find_our_ifaces():
    """Populate state with our iface, MAC, and IP."""
    state.my_ip = get_local_ip()
    state.iface = get_iface()
    if state.iface:
        state.my_mac = get_my_mac(state.iface)
        print(f"[*] Interface: {state.iface} ({state.my_mac or 'MAC unknown'})")


def get_mac(ip):
    """Resolve an IPv4 address to a MAC address."""
    pkt = sr1(ARP(op=1, pdst=ip), timeout=2, verbose=0)
    return pkt[ARP].hwsrc if pkt else None


# ------------------------------------------------------------ neighbors

def get_v6_for_mac(mac):
    """Find IPv6 addresses owned by a given MAC via the OS neighbor table."""
    addrs = set()
    try:
        out = subprocess.check_output(["ndp", "-a"], universal_newlines=True)
        for line in out.splitlines():
            fields = line.split()
            if len(fields) < 2:
                continue
            addr = fields[0].split("%")[0]
            entry_mac = fields[1].strip("()").lower()
            if entry_mac == mac.lower() and ":" in addr:
                addrs.add(addr.lower())
    except Exception:
        pass
    return addrs


# ------------------------------------------------- device-name resolution

_name_cache = {}   # ip -> best name found (or "" if none, to avoid retry)


def lookup_hostname(ip):
    """Reverse DNS + mDNS (macOS resolves .local names via the OS)."""
    try:
        return socket.gethostbyaddr(ip)[0]
    except (socket.herror, socket.gaierror):
        return None


def lookup_netbios(ip):
    """Ask NetBIOS for the device's name (Windows, TVs, IoT gear)."""
    try:
        out = subprocess.run(
            ["smbutil", "lookup", ip],
            timeout=2, capture_output=True, universal_newlines=True,
        )
        for line in out.stdout.splitlines():
            if "Got a name" in line and ":" in line:
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None


def lookup_vendor(mac):
    """Look up the manufacturer of a MAC (e.g. 'Apple, Inc.'), or None."""
    try:
        if ManufDB is not None:
            db = ManufDB()
            return db.get_long(mac) or db.get_short(mac) or None
    except Exception:
        pass
    try:
        from scapy.all import conf
        if hasattr(conf, "manufdb") and conf.manufdb:
            return conf.manufdb.get_long(mac) or None
    except Exception:
        pass
    return None


def resolve_name(ip, mac):
    """Chain of name lookups, cached. Best match wins."""
    if ip in _name_cache:
        return _name_cache[ip]

    name = lookup_hostname(ip)          # DNS + mDNS (Apple devices)
    if not name:
        name = lookup_netbios(ip)     # NetBIOS (Windows / IoT)
    if name:
        name = name.rstrip(".")        # strip trailing dot from FQDNs
    _name_cache[ip] = name
    return name


# ------------------------------------------------------------ host scanning

def fast_ping(ip):
    """One quick ping via the OS (used to populate the ARP cache)."""
    try:
        subprocess.run(
            ["ping", "-c", "1", "-W", "300", ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
    except Exception:
        pass


def read_arp_cache(prefix):
    """Parse `arp -a` for entries in our subnet -> {ip: mac}."""
    hosts = {}
    try:
        out = subprocess.check_output(["arp", "-a"], universal_newlines=True)
    except Exception:
        return hosts
    for line in out.splitlines():
        fields = line.split()
        if len(fields) < 4:
            continue
        ip = fields[1].strip("()")
        mac = fields[3]
        if not ip.startswith(prefix + "."):
            continue
        if mac.count(":") == 5 and mac != "ff:ff:ff:ff:ff:ff":
            hosts[ip] = mac.lower()
    return hosts


def scan_lan(prefix):
    """Find live hosts: ARP sweep + ping sweep, merged with arp cache."""
    found = {}

    print(f"[*] ARP-sweeping {prefix}.1-254 ...")
    try:
        from scapy.all import conf
        ans, _ = srp(
            Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(op=1,
                                                pdst=f"{prefix}.1-254"),
            timeout=2, verbose=0, iface=state.iface or conf.iface,
        )
        for _, rcv in ans:
            found[rcv[ARP].psrc] = rcv[ARP].hwsrc.lower()
    except Exception as e:
        print(f"[!] ARP sweep failed: {e}")

    # Ping sweep first: it wakes up devices AND warms the ARP/NDP caches,
    # which makes the name lookups below far more likely to succeed
    # (mDNS-registered phones answer while they're fresh on the network).
    print(f"[*] Ping-sweeping {prefix}.1-254 ...")
    ips = [f"{prefix}.{i}" for i in range(1, 255)]
    with ThreadPoolExecutor(max_workers=64) as ex:
        list(ex.map(fast_ping, ips))

    for ip, mac in read_arp_cache(prefix).items():
        found.setdefault(ip, mac)
    found.pop(state.my_ip, None)
    if state.gw_ip:
        found.pop(state.gw_ip, None)

    return sorted(found.items(),
                 key=lambda h: tuple(int(p) for p in h[0].split(".")))


def list_targets():
    """Scan the LAN, show a numbered menu, return (ip, mac)."""
    prefix = ".".join(state.my_ip.split(".")[:3])

    while True:
        hosts = scan_lan(prefix)

        if not hosts:
            print("\n[-] No hosts found even after ping sweep + ARP cache.")
            if input("[?] Re-scan? [Y/n] ").strip().lower().startswith("n"):
                sys.exit(0)
            continue

        # Resolve names and vendors in parallel, in ONE pool — one device's
        # lookup timeout shouldn't stall the whole menu.
        print("[*] Resolving device names ...")
        with ThreadPoolExecutor(max_workers=16) as ex:
            names = list(ex.map(lambda hm: resolve_name(hm[0], hm[1]), hosts))
            vendors = list(ex.map(lambda hm: lookup_vendor(hm[1]), hosts))

        print("\n   #   IP Address       MAC Address        Device Name / Vendor")
        print("   " + "-" * 72)
        for i, ((ip, mac), name, vendor) in enumerate(zip(hosts, names, vendors), start=1):
            label = " / ".join(x for x in (name, vendor) if x) or "-"
            print(f"   {i:<3} {ip:<15} {mac:<17} {label}")
        print("   0   <rescan>")

        choice = input("\n[?] Select target #: ").strip()

        if choice == "0":
            continue
        if choice.isdigit() and 1 <= int(choice) <= len(hosts):
            return hosts[int(choice) - 1]

        print("[!] Invalid choice, try again.")
