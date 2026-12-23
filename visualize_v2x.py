#!/usr/bin/env python3
"""Build an HTML report (map + charts) from a v2x2map recording.

Usage (see README.md for setup):
  python visualize_v2x.py V2X2MAP-Diagnose-*.zip   # extracts to <name>/, writes <name>_report.html
  python visualize_v2x.py some_folder              # writes some_folder/v2x_report.html
  python visualize_v2x.py a.zip b.zip              # one report per zip
  python visualize_v2x.py --combine a.zip b.zip extra_folder -o trip.html   # one report for all
Options: -o/--out report path (single input), --force to re-extract a zip,
         --privacy-zone METERS to hide positions near where GPS logs start/stop.

Only pycrate is needed beyond the standard library, for SPaT/MAP decoding
(pip install -r requirements.txt); without it the report skips the intersections.
Leaflet/Plotly load from CDN when the HTML opens.

Formats (reverse-engineered from this capture; not officially documented):

PCAP  libpcap, linktype 127 (radiotap) with an empty 8-byte radiotap header. The
      "802.11" frame after it is really a C-V2X (LTE PC5) SL-SCH MAC PDU:
        byte 0      0x30 (MAC version 3)
        bytes 1-3   source Layer-2 ID (identifies the transmitter)
        bytes 4-6   destination Layer-2 ID
        ...         MAC/PDCP headers, then WSMP (IEEE 1609.3), IEEE 1609.2 secured
                    data, and a SAE J2735 MessageFrame (UPER). Wireshark shows it
                    as malformed 802.11.

ITSQ  sequence of records, each = 44-byte header + IQ payload (little-endian):
        0  4s  magic "ITSQ"
        4  u8  header length (44)
        5  u8  version (1)
        6  u16 flags: 0x10 = 4-bit packed IQ (1 byte/sample, I=high nibble,
               Q=low nibble, signed), else int8 interleaved I,Q (2 bytes/sample)
        8  u32 record sequence number
       12  u32 timestamp, microseconds since recording start (file-name epoch)
       16  u32 reserved (0)
       20  u16 centre frequency, MHz (5915 = C-V2X channel 183)
       22  u8  decimation (sample rate = 20 MHz / this)
       23  i8  unknown (gain/AGC?)
       24  u32 sample rate, Hz
       28  i32 unknown (multiples of 78125 Hz - trigger frequency offset?)
       32  u16 number of samples
       34  u16 payload bytes
       36  8 bytes unknown (checksum/metadata)

GPS CSV  t (unix s), lat, lon, alt (m), hAcc (m), speed_mps, course_deg, lag_s
"""
import calendar, cmath, csv, glob, json, math, os, re, struct, sys, time
from bisect import bisect_left
from collections import Counter

J2735 = {18: "MAP", 19: "SPaT", 20: "BSM", 27: "RSA", 28: "RTCM", 29: "SRM",
         30: "SSM", 31: "TIM", 32: "PSM"}


# ---------- GPS ----------
def load_gps(paths):
    rows = set()
    for path in paths:
        with open(path) as f:
            for r in csv.DictReader(f):
                rows.add((float(r["t"]), float(r["lat"]), float(r["lon"]), float(r["hAcc"])))
    return sorted(rows)


_gps_ts = {}


def gps_at(gps, t):
    if not gps:
        return None
    ts = _gps_ts.setdefault(id(gps), [g[0] for g in gps])
    i = bisect_left(ts, t)
    cands = [g for g in gps[max(0, i - 1):i + 1]]
    g = min(cands, key=lambda g: abs(g[0] - t))
    return g if abs(g[0] - t) < 10 else None


# ---------- PCAP ----------
def read_pcap(path):
    d = open(path, "rb").read()
    lt = struct.unpack("<I", d[20:24])[0]
    off, out = 24, []
    while off + 16 <= len(d):
        s, us, il, _ = struct.unpack("<IIII", d[off:off + 16])
        off += 16
        pkt = d[off:off + il]
        off += il
        if lt == 127:
            pkt = pkt[struct.unpack("<H", pkt[2:4])[0]:]
        out.append((s + us / 1e6, pkt))
    return out


def frame_start(pkt):
    """Offset of the J2735 MessageFrame inside a packet and whether it is signed.

    The frame follows IEEE 1609.2 unsecuredData, either wrapped in signedData or
    sent bare (some RSUs don't sign). Returns (-1, signed) if no frame is found."""
    i = pkt.find(b"\x03\x81\x00\x40\x03\x80")  # 1609.2 signedData -> unsecuredData
    signed = i >= 0
    j = i + 6 if signed else -1
    if j < 0:
        k = pkt.find(b"\x03\x80")                  # 1609.2 unsecuredData
        j = k + 2 if k >= 0 else -1
    if j <= 0 or j + 3 >= len(pkt):
        return -1, signed
    ln = pkt[j]
    return j + 1 + (ln & 0x7F if ln & 0x80 else 0), signed  # skip the 1609.2 (COER) length


def classify(pkt):
    j, signed = frame_start(pkt)
    msg = "unknown"
    if j >= 0 and j + 2 <= len(pkt):
        mid = struct.unpack(">H", pkt[j:j + 2])[0]
        msg = J2735.get(mid, f"id{mid}")
    return pkt[1:4].hex(), msg, signed


# ---------- ITSQ ----------
def fft(x):
    n = len(x)
    if n == 1:
        return x
    e, o = fft(x[0::2]), fft(x[1::2])
    tw = [cmath.exp(-2j * math.pi * k / n) * o[k] for k in range(n // 2)]
    return [e[k] + tw[k] for k in range(n // 2)] + [e[k] - tw[k] for k in range(n // 2)]


def read_itsq(path, nfft=64, max_segs=24):
    d = open(path, "rb").read()
    off, recs = 0, []
    while off + 44 <= len(d) and d[off:off + 4] == b"ITSQ":
        hl = d[off + 4]
        flags, = struct.unpack("<H", d[off + 6:off + 8])
        seq, tus = struct.unpack("<II", d[off + 8:off + 16])
        fc, dec = struct.unpack("<HB", d[off + 20:off + 23])
        fs, = struct.unpack("<I", d[off + 24:off + 28])
        ns, nb = struct.unpack("<HH", d[off + 32:off + 36])
        p = d[off + hl:off + hl + nb]
        off += hl + nb
        if flags & 0x10:
            s4 = lambda v: v - 16 if v > 7 else v
            iq = [complex(s4(b >> 4), s4(b & 15)) / 8 for b in p]
        else:
            v = struct.unpack(f"{len(p)}b", p)
            iq = [complex(v[k], v[k + 1]) / 128 for k in range(0, len(v) - 1, 2)]
        if not iq:
            continue
        mean = sum(iq) / len(iq)
        pw = sum(abs(z - mean) ** 2 for z in iq) / len(iq)
        nseg = min(max_segs, len(iq) // nfft)
        step = max(1, (len(iq) - nfft) // max(1, nseg - 1))
        psd = [0.0] * nfft
        for s in range(nseg):
            seg = [z - mean for z in iq[s * step:s * step + nfft]]
            for k, X in enumerate(fft(seg)):
                psd[k] += abs(X) ** 2
        psd = psd[nfft // 2:] + psd[:nfft // 2]
        psd = [round(10 * math.log10(v / max(1, nseg) / nfft + 1e-12), 1) for v in psd]
        recs.append(dict(seq=seq, t=tus / 1e6, fc=fc, fs=fs, n=len(iq),
                         bits=4 if flags & 0x10 else 8,
                         pwr=round(10 * math.log10(pw + 1e-12), 2), psd=psd,
                         mag=[round(abs(z), 3) for z in iq[:4000]]))
    return recs


# ---------- J2735 SPaT / MAP (needs pycrate: .venv/bin/pip install pycrate) ----------
# pycrate ships the ISO TS 19091 "DSRC" module, whose SPAT and MapData types share
# J2735's structure, so it decodes the US messages in this capture.
MANEUVERS = ["straight", "left", "right", "U-turn", "left on red", "right on red",
             "lane change", "no stopping", "yield", "go with halt", "caution"]


def j2735_frame(pkt):
    """Return (messageId, value bytes) of the J2735 MessageFrame inside a packet."""
    j, _ = frame_start(pkt)
    if j < 0 or j + 3 > len(pkt):
        return None, None
    mid = struct.unpack(">H", pkt[j:j + 2])[0]
    j += 2
    L = pkt[j]
    j += 1
    if L & 0x80:                                       # UPER open-type length
        L = ((L & 0x3F) << 8) | pkt[j]
        j += 1
    return mid, pkt[j:j + L]


def setbits(bs):
    v, n = bs
    return [k for k in range(n) if v >> (n - 1 - k) & 1]


def man_names(bs):
    return [MANEUVERS[b] for b in setbits(bs) if b < len(MANEUVERS)]


def decode_map(v):
    out = []
    for it in v.get("intersections", []):
        ref = it["refPoint"]
        lat0, lon0 = ref["lat"] / 1e7, ref["long"] / 1e7
        lanes = []
        for l in it.get("laneSet", []):
            kind, nl = l["nodeList"]
            if kind != "nodes":
                continue  # computed lanes not handled
            lat, lon, pts = lat0, lon0, []
            for n in nl:
                k, d = n["delta"]
                if k == "node-LatLon":
                    lat, lon = d["lat"] / 1e7, d["lon"] / 1e7
                else:  # node-XY1..6: offsets in cm from the previous node
                    lat += d["y"] / 100 / 111320
                    lon += d["x"] / 100 / (111320 * math.cos(math.radians(lat)))
                pts.append([round(lat, 7), round(lon, 7)])
            du = setbits(l["laneAttributes"]["directionalUse"])
            lanes.append(dict(
                id=l["laneID"], pts=pts, type=l["laneAttributes"]["laneType"][0],
                ingress=0 in du, egress=1 in du,
                approach=l.get("ingressApproach", l.get("egressApproach")),
                man=man_names(l["maneuvers"]) if "maneuvers" in l else [],
                conn=[dict(lane=c["connectingLane"]["lane"], sg=c.get("signalGroup"),
                           man=man_names(c["connectingLane"]["maneuver"])
                           if "maneuver" in c["connectingLane"] else [])
                      for c in l.get("connectsTo", [])]))
        out.append(dict(id=it["id"]["id"], region=it["id"].get("region", 0),
                        rev=it.get("revision"), lat=lat0, lon=lon0, lanes=lanes))
    return out


def decode_spat(v, t):
    out, hour_s = [], t % 3600
    for it in v.get("intersections", []):
        sgs = {}
        for s in it.get("states", []):
            e = s["state-time-speed"][0]
            tm = e.get("timing", {})

            def rem(k):  # TimeMark = 1/10 s since the start of the UTC hour
                x = tm.get(k)
                if x is None or x >= 36000:
                    return None
                r = x / 10 - hour_s
                return round(r + 3600 if r < -1800 else r, 1)
            sgs[s["signalGroup"]] = [e["eventState"], rem("minEndTime"), rem("maxEndTime")]
        out.append(dict(t=t, id=it["id"]["id"], region=it["id"].get("region", 0), sg=sgs))
    return out


def decode_j2735(pkts_raw):
    try:
        from pycrate_asn1dir.ITS_IS import DSRC
    except ImportError:
        print("pycrate not installed - skipping SPaT/MAP decoding")
        return [], []
    maps, spat, bad = {}, [], 0
    for t, src, pkt in pkts_raw:
        mid, b = j2735_frame(pkt)
        T = {18: DSRC.MapData, 19: DSRC.SPAT}.get(mid)
        if T is None:
            continue
        try:
            T.from_uper(b)
            v = T.get_val()
        except Exception:
            bad += 1
            continue
        if mid == 18:
            for m in decode_map(v):
                m["src"] = src
                maps[(m["region"], m["id"])] = m  # keep latest MAP per intersection
        else:
            for s in decode_spat(v, t):
                s["src"] = src
                spat.append(s)
    if bad:
        print(f"{bad} SPaT/MAP messages failed to decode")
    return list(maps.values()), spat


# ---------- app diagnostic log (diag.log from the V2X2MAP diagnose zip) ----------
EVENTS = [("Auto-Log gestartet", "pcap recording started"),
          ("IQ-Mitschnitt gestartet", "IQ recording started"),
          ("IQ-Mitschnitt gestoppt", "IQ recording stopped"),
          ("IQ-Mitschnitt leer", "IQ recording empty - discarded"),
          ("Fahrt beginnt", "Drive started (receiver connected)"),
          ("Fahrt beendet", "Drive ended"),
          ("CarPlay verbunden", "CarPlay connected"),
          ("CarPlay getrennt", "CarPlay disconnected"),
          ("Automatische Aufnahme beendet", "Automatic recording ended"),
          ("Auto-Log gestoppt", "pcap recording stopped"),
          ("Empfänger weg", "Receiver lost"),
          ("GPS-Log gestartet", "GPS log started"),
          ("Wiedergabe beendet", "Replay/demo playback ended"),
          ("🏷 Kreuzung", "Intersection identified")]


ANCHOR = re.compile(r"gestartet: [a-z]+_(\d{9,11})\.\w+")  # "... started: gps_<unix>.csv"


def diag_offsets(lines):
    """UTC offset (s) of each diag.log line.

    The log is written in the phone's local time, which changes when a trip crosses
    a time zone. Every "... gestartet: <kind>_<unix>.<ext>" line pairs a local time
    with the true start time, so it fixes the offset there. Between two such lines
    with different offsets the switch goes where the clock steps back (moving west)
    or, failing that, at the longest pause in the log."""
    anchors = []
    for i, (naive, msg) in enumerate(lines):
        a = ANCHOR.search(msg)
        if a:
            anchors.append((i, round((naive - int(a.group(1))) / 900) * 900))
    if not anchors:  # no recordings named: assume this computer's time zone
        return [naive - time.mktime(time.gmtime(naive)) for naive, _ in lines]
    offs = [anchors[0][1]] * len(lines)
    for (ia, oa), (ib, ob) in zip(anchors, anchors[1:] + [(len(lines), anchors[-1][1])]):
        split = ia + 1
        if ob != oa and ib > ia + 1:
            steps = [(lines[k][0] - lines[k - 1][0], k) for k in range(ia + 1, ib + 1)]
            back = [k for d, k in steps if d < -60]
            split = back[0] if ob < oa and back else max(steps)[1]
        for k in range(ia, ib):
            offs[k] = oa if k < split else ob
    return offs


def read_diag(path, year, since):
    """Names, receiver stats and events from diag.log, from `since` (unix s) on.
    `year` is the year of the newest line; earlier months roll back a year."""
    names, stats, events, lines = {}, [], [], []
    last_month = None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"(\d\d)\.(\d\d)\. (\d\d):(\d\d):(\d\d\.\d+)\s+(.*)", line)
        if m:
            d, mo, h, mi, s, msg = m.groups()
            lines.append(((int(d), int(mo), int(h), int(mi), float(s)), msg))
            last_month = int(mo)
    stamped = []
    for (d, mo, h, mi, s), msg in lines:
        y = year - (mo > last_month)
        stamped.append((calendar.timegm((y, mo, d, h, mi, 0, 0, 0, 0)) + s, msg))
    for (naive, msg), off in zip(stamped, diag_offsets(stamped)):
        t = naive - off
        n = re.match(r"🏷 Kreuzung (\d+):(\d+): (.*)", msg)
        if n:
            names[f"{n.group(1)}:{n.group(2)}"] = n.group(3).strip()
        if t < since:
            continue
        st = re.match(r"📊 CV2X ([\d.]+)s rec=(\d+) \(([\d.]+)/s.*?caught=(\d+).*?"
                      r"snrEsp=(\d+)/(\d+)/(\d+)", msg)
        if st:
            stats.append(dict(t=t, rate=float(st.group(3)), caught=int(st.group(4)),
                              snr=[int(st.group(k)) for k in (5, 6, 7)]))
        for de, en in EVENTS:
            if de in msg:
                events.append([t, en, msg.strip()])
                break
    return names, stats, events


def find_files(folders, pattern):
    """Find files recursively in each folder (incl. extracted diagnose zips), one per
    file name, so a recording shared in several packages counts once. A recording
    still running when a package was made grows in later ones, so the largest copy
    wins."""
    found = {}
    for folder in folders:
        for p in sorted(glob.glob(os.path.join(folder, "**", pattern), recursive=True)):
            if f"{os.sep}.venv{os.sep}" not in p:
                b = os.path.basename(p)
                if b not in found or os.path.getsize(p) > os.path.getsize(found[b]):
                    found[b] = p
    return sorted(found.values())


# ---------- privacy ----------
def dist_m(a, b):
    dlat = math.radians(b[0] - a[0])
    dlon = math.radians(b[1] - a[1]) * math.cos(math.radians(a[0]))
    return 6371000 * math.hypot(dlat, dlon)


def apply_privacy(tracks, pkts, iq, radius):
    """Hide every position within `radius` m of where a GPS log starts or stops
    (typically home/work), so a report can be shared."""
    zones = [p for t in tracks for p in (t["pts"][0], t["pts"][-1])]
    near = lambda lat, lon: any(dist_m(z, (lat, lon)) < radius for z in zones)
    kept = []
    for t in tracks:
        pts = [p for p in t["pts"] if not near(*p)]
        if len(pts) > 1:
            kept.append(dict(t, pts=pts))
    hidden = 0
    for r in pkts + iq:
        if r.get("lat") is not None and near(r["lat"], r["lon"]):
            r["lat"] = r["lon"] = None
            hidden += 1
    print(f"Privacy zone {radius:.0f} m around {len(zones)} start/stop points: "
          f"{len(tracks) - len(kept)} GPS logs removed, {hidden} packet/IQ positions hidden")
    return kept


# ---------- main ----------
def main(folders, out, privacy_m=0):
    """Build one report from every recording in `folders`."""
    gps = load_gps(find_files(folders, "gps_*.csv"))
    seen, pkts, raw = set(), [], []
    for p in find_files(folders, "*.pcap"):  # auto_*.pcap and v2x_*.pcap may be duplicates
        for t, pkt in read_pcap(p):
            if (t, pkt) in seen:
                continue
            seen.add((t, pkt))
            src, msg, signed = classify(pkt)
            raw.append((t, src, pkt))
            g = gps_at(gps, t)
            pkts.append(dict(t=t, src=src, msg=msg, signed=signed, len=len(pkt),
                             lat=g[1] if g else None, lon=g[2] if g else None))
    pkts.sort(key=lambda p: p["t"])
    maps, spat = decode_j2735(sorted(raw))

    iq = []
    for f in find_files(folders, "*.itsq"):
        t0 = int(os.path.basename(f).split("_")[-1].split(".")[0])
        for r in read_itsq(f):
            r["t"] += t0
            g = gps_at(gps, r["t"])
            r["lat"], r["lon"] = (g[1], g[2]) if g else (None, None)
            iq.append(r)
    strongest = max(iq, key=lambda r: r["pwr"]) if iq else None
    for r in iq:
        if r is not strongest:
            r.pop("mag")

    times = [p["t"] for p in pkts] + [r["t"] for r in iq] + ([gps[-1][0]] if gps else [])
    tmin = min(times + ([gps[0][0]] if gps else [])) if times else time.time()
    tmax = max(times) if times else time.time()
    names, stats, events = {}, [], []
    # diag.log keeps the app's whole history, so the longest copy has every line
    logs = [p for f in folders for p in glob.glob(os.path.join(f, "**", "diag.log"), recursive=True)]
    if logs:
        names, stats, events = read_diag(max(logs, key=os.path.getsize),
                                         time.gmtime(tmax).tm_year, tmin)

    print(f"GPS fixes: {len(gps)}" + (f"  span {gps[0][0]:.0f}-{gps[-1][0]:.0f}" if gps else ""))
    print(f"Packets: {len(pkts)}  types {dict(Counter(p['msg'] for p in pkts))}")
    print(f"Sources: {dict(Counter(p['src'] for p in pkts))}")
    print(f"Decoded: {len(maps)} intersections (MAP), {len(spat)} SPaT states")
    for m in maps:
        k = "%s:%s" % (m["region"], m["id"])
        print(f"  {k}  {names.get(k, '?')}"
              f"  {len(m['lanes'])} lanes  ({m['lat']:.5f}, {m['lon']:.5f})")
    print(f"IQ records: {len(iq)}  rates {dict(Counter(r['fs'] for r in iq))}")
    print(f"Log: {len(stats)} receiver-stat lines, {len(events)} events")

    tracks, prev = [], None  # split the line where the log has gaps > 60 s
    for g in gps:
        if prev is None or g[0] - prev > 60:
            tracks.append(dict(t0=g[0], pts=[]))
        tracks[-1]["pts"].append([g[1], g[2]])
        tracks[-1]["t1"] = prev = g[0]
    if privacy_m:
        tracks = apply_privacy(tracks, pkts, iq, privacy_m)
    data = json.dumps(dict(tracks=tracks, pkts=pkts, iq=iq, maps=maps, spat=spat,
                           names=names, stats=stats, events=events))
    html = TEMPLATE.replace("__DATA__", data)
    open(out, "w", encoding="utf-8").write(html)
    print("Wrote", out)


TEMPLATE = r"""<!doctype html><html><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>V2X Capture Report</title>
<meta name="claude:search" content="Interactive report of a V2X radio capture: a map of where traffic-signal messages were received, decoded intersection lanes coloured by live signal state with a replay slider, and charts of packets, radio power and spectrum. Similar to a drive-test or signal-timing analysis dashboard.">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="https://cdn.jsdelivr.net/npm/plotly.js-dist-min@2.35.2/plotly.min.js"></script>
<style>body{font-family:system-ui,sans-serif;margin:0 16px 40px;background:#fafafa;color:#222}
h1{font-size:22px}h2{font-size:17px;margin-top:28px}#map{height:520px;border-radius:8px}
.plot{height:380px;background:#fff;border-radius:8px}.note{color:#666;font-size:13px}
table{border-collapse:collapse;font-size:13px}td,th{padding:3px 10px;border-bottom:1px solid #ddd;text-align:left}
h3{font-size:15px}.ctl{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin:8px 0}#slider{flex:1 1 240px}
.row{display:flex;gap:12px;flex-wrap:wrap}#imap{height:480px;flex:2 1 420px;border-radius:8px}.side{flex:1 1 300px;overflow-x:auto}
.imark{font-size:18px;line-height:22px;text-align:center}.leaflet-container{background:#e8ecef}
.sw{display:inline-block;width:12px;height:12px;border-radius:3px;vertical-align:middle;margin-right:4px}</style>
</head><body>
<h1>V2X capture report</h1><div id="summary" class="note"></div>
<h2>Where messages were heard</h2>
<div class="note">Dark line = drive with V2X recording, dashed blue = other GPS logs (click a line for its times). Dots = packets at the receiver's position, coloured by J2735 type. Small black dots = IQ snapshots. Lanes = intersections decoded from MAP.</div>
<div id="tilenote" class="note" hidden>Street map tiles could not load in this viewer (it blocks external images); tracks, lanes and markers are still drawn. Open the HTML file in a browser for the street map.</div>
<div id="map"></div>
<h2>Intersection replay (decoded SPaT + MAP)</h2>
<div class="note">Lanes are drawn from the MAP message; each approach lane is coloured by the SPaT state of the signal group it connects to. The stop line is the dot at the lane end. "Ends in" is the SPaT min/max end time relative to when the message was received.</div>
<div class="ctl"><select id="isel"></select> <button id="play">▶ Play</button>
<input type="range" id="slider" min="0" value="0"> <span id="stime" class="note"></span></div>
<div class="row"><div id="imap"></div><div class="side"><table id="sgtab"></table></div></div>
<h3>Signal-group states over time</h3><div id="sgtl" class="plot"></div>
<h2>Packets over time</h2><div id="timeline" class="plot"></div>
<h2>Transmitters (source Layer-2 IDs)</h2><table id="srcs"></table>
<h2>IQ snapshots: received power</h2><div id="pwr" class="plot"></div>
<h2>IQ snapshots: spectrum waterfall</h2>
<div class="note">One row per record, 64-bin FFT, frequency normalised to each record's sample rate (rates vary from 2.5 to 20 MS/s). Centre 5915 MHz.</div>
<div id="wf" class="plot" style="height:520px"></div>
<h2>Strongest IQ record: magnitude vs time</h2><div id="mag" class="plot"></div>
<div id="logsec"><h2>Receiver statistics (app diagnostic log)</h2>
<div class="note">From the "📊 CV2X" lines in diag.log: decoded transport blocks per second and the receiver's SNR estimate (min/median/max).</div>
<div id="stats" class="plot"></div>
<h2>Recording events (diag.log, while recordings ran)</h2><table id="events"></table></div>
<script>
const D=__DATA__;
const COL={SPaT:'#e4572e',MAP:'#29335c',BSM:'#17bebb',TIM:'#f3a712',SRM:'#8e44ad',SSM:'#2ecc71',unknown:'#999'};
const col=m=>COL[m]||'#555';
const fmt=t=>new Date(t*1000).toLocaleString();
const types={};D.pkts.forEach(p=>types[p.msg]=(types[p.msg]||0)+1);
document.getElementById('summary').textContent=
 `${D.pkts.length} packets (${Object.entries(types).map(([k,v])=>k+': '+v).join(', ')}) · ${D.iq.length} IQ records · `+
 (D.pkts.length?`packets ${fmt(D.pkts[0].t)} – ${fmt(D.pkts.at(-1).t)}`:'');
const tiles=(m,o)=>L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png',Object.assign({maxZoom:19,attribution:'© OpenStreetMap'},o))
 .once('tileerror',()=>{document.getElementById('tilenote').hidden=false;}).addTo(m);
const map=L.map('map');tiles(map);
const t0p=D.pkts.length?D.pkts[0].t:0, t1p=D.pkts.length?D.pkts.at(-1).t:0;
let fitB=null;
D.tracks.forEach(tk=>{const v2x=tk.t0<=t1p&&tk.t1>=t0p;
 const ln=L.polyline(tk.pts,v2x?{color:'#333',weight:4}:{color:'#3a78c2',weight:3,dashArray:'6 6'}).addTo(map)
 .bindPopup(`${v2x?'<b>Drive with V2X recording</b>':'GPS log (no V2X packets)'}<br>${fmt(tk.t0)} – ${fmt(tk.t1)}<br>${tk.pts.length} fixes`);
 if(tk.pts.length>20){fitB=fitB?fitB.extend(ln.getBounds()):ln.getBounds();}});
const allPts=[...D.tracks.flatMap(t=>t.pts),...D.pkts.filter(p=>p.lat).map(p=>[p.lat,p.lon]),...D.maps.map(m=>[m.lat,m.lon])];
if(fitB)map.fitBounds(fitB);else if(allPts.length)map.fitBounds(L.latLngBounds(allPts));else map.setView([39,-77],8);
D.iq.filter(r=>r.lat).forEach(r=>L.circleMarker([r.lat,r.lon],{radius:2,color:'#000',weight:1}).bindPopup(`IQ #${r.seq}<br>${fmt(r.t)}<br>${(r.fs/1e6).toFixed(2)} MS/s, ${r.pwr} dBFS`).addTo(map));
const groups={};
D.pkts.filter(p=>p.lat).forEach(p=>{(groups[p.msg]=groups[p.msg]||L.layerGroup().addTo(map));
 L.circleMarker([p.lat,p.lon],{radius:6,color:col(p.msg),fillOpacity:.7,weight:1})
 .bindPopup(`<b>${p.msg}</b><br>${fmt(p.t)}<br>source ${p.src}<br>${p.len} bytes${p.signed?', signed':''}`).addTo(groups[p.msg]);});
L.control.layers(null,groups).addTo(map);
const srcs=[...new Set(D.pkts.map(p=>p.src))];
Plotly.newPlot('timeline',Object.keys(types).map(m=>{const ps=D.pkts.filter(p=>p.msg==m);
 return{type:'scatter',mode:'markers',name:m,x:ps.map(p=>new Date(p.t*1000)),y:ps.map(p=>p.src),marker:{color:col(m),size:7}}}),
 {margin:{t:10,l:80},yaxis:{title:'source ID',type:'category'},xaxis:{title:'time'}},{responsive:true});
const rows=srcs.map(s=>{const ps=D.pkts.filter(p=>p.src==s);const c={};ps.forEach(p=>c[p.msg]=(c[p.msg]||0)+1);
 return `<tr><td><code>${s}</code></td><td>${ps.length}</td><td>${Object.entries(c).map(([k,v])=>k+'×'+v).join(', ')}</td><td>${fmt(ps[0].t)}</td><td>${fmt(ps.at(-1).t)}</td></tr>`});
document.getElementById('srcs').innerHTML='<tr><th>Source</th><th>Packets</th><th>Types</th><th>First</th><th>Last</th></tr>'+rows.join('');
Plotly.newPlot('pwr',[{type:'scatter',mode:'markers',x:D.iq.map(r=>new Date(r.t*1000)),y:D.iq.map(r=>r.pwr),
 text:D.iq.map(r=>`#${r.seq} ${(r.fs/1e6).toFixed(2)} MS/s ${r.bits}-bit`),marker:{size:5,color:D.iq.map(r=>Math.log10(r.fs)),colorscale:'Viridis',
 colorbar:{title:'log10 fs'}}},
 {type:'scatter',mode:'markers',name:'packets',x:D.pkts.map(p=>new Date(p.t*1000)),y:D.pkts.map(_=>Math.max(...D.iq.map(r=>r.pwr))+2),
 marker:{symbol:'line-ns-open',size:10,color:D.pkts.map(p=>col(p.msg))}}],
 {margin:{t:10},showlegend:false,yaxis:{title:'power (dBFS)'},xaxis:{title:'time'}},{responsive:true});
const nb=D.iq.length?D.iq[0].psd.length:64;
Plotly.newPlot('wf',[{type:'heatmap',z:D.iq.map(r=>r.psd),x:[...Array(nb).keys()].map(k=>(k-nb/2)/nb),y:D.iq.map(r=>r.seq),colorscale:'Inferno',colorbar:{title:'dB'}}],
 {margin:{t:10},xaxis:{title:'frequency / sample rate'},yaxis:{title:'record #'}},{responsive:true});
const s=D.iq.find(r=>r.mag);
if(s)Plotly.newPlot('mag',[{type:'scatter',mode:'lines',x:s.mag.map((_,i)=>i/s.fs*1e6),y:s.mag,line:{width:1}}],
 {margin:{t:30},title:{text:`record #${s.seq} · ${fmt(s.t)} · ${(s.fs/1e6).toFixed(2)} MS/s · ${s.pwr} dBFS`,font:{size:13}},
 xaxis:{title:'µs'},yaxis:{title:'|IQ|'}},{responsive:true});

// ---------- intersections (MAP) + signal states (SPaT) ----------
const ST={'stop-And-Remain':['#d62728','Red'],'stop-Then-Proceed':['#d62728','Red (stop then go)'],
 'protected-Movement-Allowed':['#2ca02c','Green (protected)'],'permissive-Movement-Allowed':['#8fd18f','Green (permissive)'],
 'protected-clearance':['#ffb000','Yellow (protected)'],'permissive-clearance':['#ffd34d','Yellow (permissive)'],
 'pre-Movement':['#ff7f0e','Red-yellow'],'caution-Conflicting-Traffic':['#ffb000','Flashing yellow'],
 'dark':['#444','Dark'],'unavailable':['#999','Unavailable']};
const stc=s=>(ST[s]||['#999',s])[0], stl=s=>(ST[s]||['#999',s])[1];
const key=m=>`${m.region}:${m.id}`, iname=m=>D.names[key(m)]||`Intersection ${m.id}`;
const laneStyle=(l,state)=>l.ingress?{color:state?stc(state):'#666',weight:7,opacity:.9}:{color:'#9aa',weight:4,opacity:.7,dashArray:'4 6'};
const lanePopup=l=>`<b>Lane ${l.id}</b> (${l.ingress?'approach':'exit'}${l.approach!=null?', approach '+l.approach:''})<br>`+
 (l.man.length?'allowed: '+l.man.join(', ')+'<br>':'')+l.conn.map(c=>`→ lane ${c.lane}${c.sg!=null?' · signal group '+c.sg:''}${c.man.length?' ('+c.man.join(', ')+')':''}`).join('<br>');
// overview map: lanes + label per intersection
D.maps.forEach(m=>{m.lanes.forEach(l=>L.polyline(l.pts,laneStyle(l)).bindPopup(lanePopup(l)).addTo(map));
 const n=D.spat.filter(s=>key(s)==key(m)).length;
 L.marker([m.lat,m.lon],{icon:L.divIcon({className:'imark',html:'🚦',iconSize:[22,22]})}).bindPopup(`<b>${iname(m)}</b><br>ID ${key(m)} · ${m.lanes.length} lanes · ${n} SPaT messages<br>transmitter ${m.src}`).addTo(map);});
// replay
const imap=L.map('imap');tiles(imap,{maxZoom:21,maxNativeZoom:19});
const isel=document.getElementById('isel'), slider=document.getElementById('slider');
D.maps.forEach((m,i)=>isel.add(new Option(`${iname(m)} (${D.spat.filter(s=>key(s)==key(m)).length} SPaT)`,i)));
let cur=null, lanesL=[], frames=[], timer=null;
function sgState(sg,sgs){const v=sgs[sg];return v?v[0]:null;}
function showFrame(i){const f=frames[i];if(!f)return;
 document.getElementById('stime').textContent=`${fmt(f.t)} · message ${i+1}/${frames.length} · transmitter ${f.src}`;
 lanesL.forEach(([l,pl,dot])=>{const sg=(l.conn.find(c=>c.sg!=null)||{}).sg;const st=sg!=null?sgState(sg,f.sg):null;
  pl.setStyle(laneStyle(l,st));if(dot)dot.setStyle({color:st?stc(st):'#666',fillColor:st?stc(st):'#666'});});
 const rows=Object.entries(f.sg).sort((a,b)=>a[0]-b[0]).map(([sg,[st,mn,mx]])=>{
  const ls=cur.lanes.filter(l=>l.conn.some(c=>c.sg==sg));
  const mv=[...new Set(ls.flatMap(l=>l.conn.filter(c=>c.sg==sg).flatMap(c=>c.man)))];
  const ends=mn==null?'':(mx!=null&&mx!=mn?`${Math.max(0,mn).toFixed(0)}–${Math.max(0,mx).toFixed(0)} s`:`${Math.max(0,mn).toFixed(0)} s`);
  return `<tr><td>${sg}</td><td><span class="sw" style="background:${stc(st)}"></span>${stl(st)}</td><td>${ends}</td><td>${ls.map(l=>l.id).join(', ')}</td><td>${mv.join(', ')}</td></tr>`;});
 document.getElementById('sgtab').innerHTML='<tr><th>Signal group</th><th>State</th><th>Ends in</th><th>Lanes</th><th>Movements</th></tr>'+rows.join('');
 Plotly.relayout('sgtl',{shapes:[{type:'line',x0:new Date(f.t*1000),x1:new Date(f.t*1000),yref:'paper',y0:0,y1:1,line:{color:'#000',width:1}}]});}
function selectInt(i){cur=D.maps[i];frames=D.spat.filter(s=>key(s)==key(cur));
 lanesL.forEach(([,pl,dot])=>{pl.remove();dot&&dot.remove();});
 lanesL=cur.lanes.map(l=>[l,L.polyline(l.pts,laneStyle(l)).bindPopup(lanePopup(l)).addTo(imap),
  l.ingress?L.circleMarker(l.pts[0],{radius:4,weight:1,fillOpacity:1}).addTo(imap):null]);
 imap.fitBounds(L.latLngBounds(cur.lanes.flatMap(l=>l.pts)),{padding:[10,10]});
 const sgs=[...new Set(frames.flatMap(f=>Object.keys(f.sg)))].sort((a,b)=>a-b), byState={};
 frames.forEach(f=>sgs.forEach(sg=>{const v=f.sg[sg];if(!v)return;(byState[v[0]]=byState[v[0]]||{x:[],y:[]});
  byState[v[0]].x.push(new Date(f.t*1000));byState[v[0]].y.push('SG '+sg);}));
 Plotly.newPlot('sgtl',Object.entries(byState).map(([st,v])=>({type:'scatter',mode:'markers',name:stl(st),x:v.x,y:v.y,
  marker:{symbol:'square',size:10,color:stc(st)}})),{margin:{t:10,l:60},yaxis:{type:'category',categoryorder:'array',
  categoryarray:sgs.map(s=>'SG '+s)},xaxis:{title:'time'}},{responsive:true});
 slider.max=Math.max(0,frames.length-1);slider.value=0;showFrame(0);}
isel.onchange=()=>selectInt(+isel.value);slider.oninput=()=>showFrame(+slider.value);
document.getElementById('play').onclick=e=>{if(timer){clearInterval(timer);timer=null;e.target.textContent='▶ Play';return;}
 e.target.textContent='❚❚ Pause';timer=setInterval(()=>{slider.value=(+slider.value+1)%frames.length;showFrame(+slider.value);},400);};
if(D.maps.length)selectInt(0);else document.querySelector('.row').innerHTML='<p class="note">No MAP messages decoded (install pycrate into .venv and run with .venv/bin/python).</p>';

// ---------- diagnostic log ----------
if(D.stats.length){Plotly.newPlot('stats',[
 {type:'scatter',mode:'lines+markers',name:'decoded/s',x:D.stats.map(s=>new Date(s.t*1000)),y:D.stats.map(s=>s.rate),line:{color:'#29335c'}},
 {type:'scatter',mode:'lines',name:'SNR max',yaxis:'y2',x:D.stats.map(s=>new Date(s.t*1000)),y:D.stats.map(s=>s.snr[2]),line:{color:'#e4572e'}},
 {type:'scatter',mode:'lines',name:'SNR median',yaxis:'y2',x:D.stats.map(s=>new Date(s.t*1000)),y:D.stats.map(s=>s.snr[1]),line:{color:'#f3a712',dash:'dot'}}],
 {margin:{t:10},yaxis:{title:'decoded per second'},yaxis2:{title:'SNR (dB, receiver estimate)',overlaying:'y',side:'right'},xaxis:{title:'time'},legend:{orientation:'h'}},{responsive:true});}
else document.getElementById('stats').remove();
if(D.events.length)document.getElementById('events').innerHTML='<tr><th>Time</th><th>Event</th><th>Log line (German)</th></tr>'+
 D.events.map(([t,en,de])=>`<tr><td>${fmt(t)}</td><td>${en}</td><td class="note">${de.replace(/</g,'&lt;')}</td></tr>`).join('');
if(!D.stats.length&&!D.events.length)document.getElementById('logsec').remove();
</script></body></html>"""

MAX_UNZIPPED = 2 * 1024 ** 3  # refuse archives that expand beyond 2 GB


def extract_zip(zpath, dest, force=False):
    """Extract a V2X2MAP diagnose zip into dest, refusing unsafe member paths."""
    import zipfile
    marker = os.path.join(dest, ".extracted")
    if os.path.exists(marker) and not force:
        print(f"Using existing extraction in {dest} (--force to redo)")
        return dest
    with zipfile.ZipFile(zpath) as z:
        members = [m for m in z.infolist() if not m.is_dir()]
        if sum(m.file_size for m in members) > MAX_UNZIPPED:
            sys.exit(f"{zpath}: uncompressed size exceeds {MAX_UNZIPPED >> 30} GB, refusing")
        root, n = os.path.realpath(dest), 0
        for m in members:
            target = os.path.realpath(os.path.join(root, m.filename))
            if not target.startswith(root + os.sep) or (m.external_attr >> 16) & 0o170000 == 0o120000:
                print(f"  skipping unsafe entry: {m.filename}")
                continue
            os.makedirs(os.path.dirname(target), exist_ok=True)
            with z.open(m) as src, open(target, "wb") as dst:
                dst.write(src.read())
            n += 1
    open(marker, "w").write(os.path.basename(zpath) + "\n")
    print(f"Extracted {n} files from {os.path.basename(zpath)} to {dest}")
    return dest


def cli():
    import argparse
    ap = argparse.ArgumentParser(description="Build an HTML report from V2X2MAP recordings.")
    ap.add_argument("inputs", nargs="*",
                    help="diagnose .zip file(s) or recording folder(s)")
    ap.add_argument("-o", "--out", help="output HTML path (single input, or with --combine)")
    ap.add_argument("--combine", action="store_true",
                    help="build one report from all inputs (e.g. several days' packages "
                         "plus recordings shared from the phone)")
    ap.add_argument("--force", action="store_true", help="re-extract zips that were extracted before")
    ap.add_argument("--privacy-zone", type=float, default=0, metavar="METERS",
                    help="hide GPS positions within METERS of where each GPS log starts/stops "
                         "(e.g. 1000 before sharing a report)")
    a = ap.parse_args()
    if not a.inputs:
        ap.print_help()
        sys.exit(1)
    if a.out and len(a.inputs) > 1 and not a.combine:
        ap.error("--out works with a single input only (or add --combine)")
    jobs = []  # (folder, default report path)
    for inp in map(os.path.abspath, a.inputs):
        if os.path.isfile(inp) and inp.lower().endswith(".zip"):
            stem = os.path.splitext(inp)[0]
            jobs.append((extract_zip(inp, stem, a.force), stem + "_report.html"))  # <name>/
        elif os.path.isdir(inp):
            jobs.append((inp, os.path.join(inp, "v2x_report.html")))
        else:
            ap.error(f"{inp}: not a .zip file or folder")
    if a.combine:
        out = a.out or os.path.join(os.path.dirname(jobs[0][1]), "v2x_combined_report.html")
        print("== " + ", ".join(f for f, _ in jobs))
        main([f for f, _ in jobs], out, a.privacy_zone)
        return
    for folder, out in jobs:
        print(f"== {folder}")
        main([folder], a.out or out, a.privacy_zone)


if __name__ == "__main__":
    cli()
