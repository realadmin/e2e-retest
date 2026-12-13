# e2e-retest — 优选地址端到端复测

Clone a real proxy node, swap only the dial address (preferred domain/IP + port),
and measure the full path you will actually use after importing the node:
client → preferred entrance → Cloudflare edge → origin node → exit → target.

This differs from edge-only speed tests (which measure client → edge with an
edge-served file and never backhaul to your origin).

## Method

1. **Gates first.** DIRECT traffic must exit from the local access network and
   node traffic must exit elsewhere; otherwise the run stops instead of
   producing fake numbers (e.g. when a TUN proxy hijacks the test core).
2. **Coarse screen** — one delay probe per candidate, 10 concurrent, no retry.
3. **Full probes** — survivors get 3 sequential delay probes; loss rate is the
   probe failure rate.
4. **Download** — finalists are tested one at a time, single connection,
   through the node against fast.com (Netflix OCA assigned by exit location),
   max 8 s / 30 MB each, first 2 s (slow start) excluded from the rate.
5. **Ranking** — loss ascending → download descending → delay ascending.
   Copy dialog supports row range, copy-all, and qualified-only filters with
   editable thresholds; output is clean `domain:port` lines.

Preferred-address results are access-network specific: a list measured on
home broadband does not transfer to mobile data. Measure on the network you
will use.

## Desktop (Windows)

Requires Python 3 and a local mihomo core. Double-click `desktop/gui.bat`
to open the local page at `http://127.0.0.1:18765`, or use the CLI:

```bat
run --node-link "vless://..." --candidates candidates.txt
```

The node link is required; empty input is an error, never a silent default.
Node links are stored locally only (Windows DPAPI-encrypted
`nodes.local.json`), masked on screen, shown as remark summaries.
Results CSV is written next to the program.

On Windows the test core runs under a process name you can exclude in your
proxy client's DIRECT rules, and binds the physical interface so traffic
bypasses TUN and can take the native IPv6 path.

## Android

Pure-black OLED UI. Embeds a mihomo arm64 core (not included in this repo;
download `mihomo-android-arm64` from MetaCubeX/mihomo releases and place it at
`android/lib/arm64-v8a/libmihomo.so`), foreground service keepalive.
Exclude this app in your proxy client's access-control list once, then test
with the proxy still on: test traffic exits directly through mobile data
while other apps keep using the proxy.

Node links are stored locally only, encrypted with an AndroidKeyStore key,
masked on screen with remark summaries. No cloud sync.

Build (JDK 17 + Android SDK 35):

```bash
cd android && ./build.sh
```

## Privacy

No node links, credentials, or personal candidate lists are included.
`candidates.example.txt` and the bundled Android candidate pool are generic
public examples. Your own node library and results never leave the device.
