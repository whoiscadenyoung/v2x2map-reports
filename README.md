# v2x2map-reports

Turns a **V2X2MAP diagnostic package** (`.zip`) into a single interactive HTML report:

- Map of your drive with every received V2X message placed where you heard it
- Decoded **MAP** intersections (lane geometry) and **SPaT** signal states, with a replay slider and a per-signal-group timeline
- Packets per transmitter, IQ snapshot power, spectrum waterfall
- Receiver statistics and recording events from the app's diagnostic log

## Sample

[`samples/montgomery-county-md-2026-12-10.html`](samples/montgomery-county-md-2026-12-10.html):
a drive through Gaithersburg / North Potomac, Montgomery County, MD on 2026-12-10 with an
ESP32-C5 receiver on C-V2X channel 183 (5915 MHz). 359 messages from 3 signalized intersections
(Tschiffely Square Rd / Darnestown Rd, McDonald Chapel Dr / Quince Orchard Rd,
Longdraft Rd / Sandberry Ct). **[Open the live sample report](https://whoiscadenyoung.github.io/v2x2map-reports/samples/montgomery-county-md-2026-12-10.html)**.
GPS positions within 1 km of
where recordings started or stopped were removed (`--privacy-zone 1000`).

## 1. Get the diagnostic package

In the V2X2MAP app open **Settings → Share Diagnostic Package**. This creates a
`V2X2MAP-Diagnose-<date>-<time>.zip`; save or AirDrop it to your computer.

## 2. Install

Python 3.9 or newer. Pick one:

**pip**

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

**uv**

```bash
uv sync
```

## 3. Run

```bash
python visualize_v2x.py ~/Downloads/V2X2MAP-Diagnose-20261210-1706.zip
# or with uv:
uv run v2x2map-report ~/Downloads/V2X2MAP-Diagnose-20261210-1706.zip
```

The zip is extracted next to itself (`V2X2MAP-Diagnose-…/`) and the report is written to
`V2X2MAP-Diagnose-…_report.html`. Open it in any browser (internet needed for the map tiles
and chart libraries).

Options:

| | |
|---|---|
| `a.zip b.zip` | one report per zip |
| `--combine a.zip b.zip folder` | one report from all inputs, e.g. several days' packages plus recordings shared from the phone (`-o` names it, default `v2x_combined_report.html`) |
| `some_folder` | build a report from a folder of recordings instead of a zip |
| `-o report.html` | choose the output path (single input) |
| `--force` | re-extract a zip that was extracted before |
| `--privacy-zone 1000` | hide GPS positions within 1000 m of where each GPS log starts or stops (use before sharing) |

Without `pycrate` installed the report still builds, just without the decoded intersections.

## Notes

- The file formats (C-V2X pcap, `.itsq` IQ records, GPS CSV) were reverse-engineered; the
  layouts are documented at the top of `visualize_v2x.py`. Some `.itsq` header fields are
  still unknown.
- SPaT/MAP are decoded with the ISO TS 19091 schema bundled in `pycrate`, which matches
  SAE J2735's structure. US-specific regional extensions are not decoded.
- Every GPS fix in the package is kept, so long trips show the whole route.
- SPaT/MAP are decoded whether or not the RSU signs them (IEEE 1609.2 signedData or bare unsecuredData).
- `diag.log` is written in the phone's local time, which changes when a trip crosses a time zone. Each
  "recording started" line names the recording's Unix start time, so the report uses those lines to put
  every log line on the right clock. The app keeps its whole log history, so with several packages the
  longest `diag.log` is used.
- **Privacy:** reports and packages contain your GPS track, including where recordings
  start and stop. `.gitignore` keeps them out of the repo; use `--privacy-zone` before
  sharing a report.

## License

MIT, see [LICENSE](LICENSE).
