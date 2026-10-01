"""Tunables for friend_jammer."""

# What the victim's plain-HTTP requests see in takeover mode.
REDIRECT_PAGE = b"""<!doctype html>
<html><head><meta charset="utf-8">
<title>Welcome</title>
<style>
body { font-family: -apple-system, sans-serif; background:#0a66c2;
       color:#fff; display:flex; align-items:center; justify-content:center;
       height:100vh; margin:0; text-align:center; }
h1 { font-size: 3em; }
</style></head>
<body><div>
<h1>Is this Bloomberg?</h1>
<h1>No. It's LinkedIn. It's always LinkedIn.</h1>
<p>You have 47 new connection requests. Go network.</p>
</div></body></html>
"""

# Attack modes
MODE_RST = "rst"
MODE_TAKEOVER = "takeover"
MODE_BOTH = "both"

# How often (seconds) we re-poison ARP / ND
SPOOF_INTERVAL_V4 = 2
SPOOF_INTERVAL_V6 = 3

# DNS TTL (seconds) for our forged replies
DNS_TTL = 300
