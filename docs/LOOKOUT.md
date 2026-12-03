# LOOKOUT: BEAST > THREAT DETECT

LOOKOUT listens for the radios of surveillance gear and trackers around you and
shows, on the POOM screen, one row per device type it has heard with a count
next to it. A type that has not been heard has no row. Every type has its own
RGB LED color and pattern and its own buzzer sound, and any heard device can be
fox-hunted with the screen, LEDs and buzzer guiding you closer.

LOOKOUT only listens. It never connects, never pairs and never sends a Wi-Fi
frame (Wi-Fi runs in promiscuous receive mode only). With **BLE SCAN** left at
**PASSIVE** it transmits nothing at all.

A match is broadcast evidence. It never proves that a device is recording, who
owns it or what it is used for. Names, addresses and identifiers can be spoofed.

## Opening it

**BEAST > THREAT DETECT** opens the hub (it sits just above BLE DETECT). The
BEAST menu gained an item, so a custom BEAST order saved before this update is
reset once to the default order.

| Hub item | Scans for | Lowest grade counted | Radios |
|---|---|---|---|
| LOOKOUT | every type ticked in TARGETS | SETTINGS > MIN MATCH | SETTINGS > RADIOS |
| FLOCK WATCH | Flock, ALPR, Raven | WEAK | SETTINGS > RADIOS |
| AXON WATCH | Axon body cameras | WEAK | SETTINGS > RADIOS |
| TRACKER WATCH | AirTag, SmartTag, Tile, Google tags | MEDIUM | BLE |
| DRONE WATCH | Remote ID broadcasts and drone makers | WEAK | SETTINGS > RADIOS |
| GLASSES WATCH | Meta and other camera glasses | WEAK | BLE |
| TARGETS | choose the types LOOKOUT counts | | |
| SETTINGS | radios, alerts, SD log | | |

The WATCH presets work like single-purpose tools such as Flock-You and AXEOFF:
they ignore TARGETS and count every match of their types, weak ones included.
TRACKER WATCH stays at MEDIUM so that ordinary Apple accessories are not counted
as AirTags.

## Screens and buttons

| Screen | What it shows | Buttons |
|---|---|---|
| Hub | modes, TARGETS, SETTINGS; a hint line for the selected item | UP/DOWN pick, A or RIGHT start/open, B back to BEAST |
| Listening | radar, BLE advertisements and Wi-Fi frames heard, `SD n` when the SD watch list added rules, `BAD Ln` for the first watch-list line it skipped, `BLE ERR` / `WIFI ERR` if a radio failed | LEFT mute/unmute, B stop |
| Live list | one row per type heard: icon, label, device count and a dot (filled = heard in the last 15 s); highest priority first; a row flashes when a new device of that type is found | UP/DOWN pick, A device list, RIGHT hunt the strongest of that type, LEFT mute, B stop |
| Device list | the type's devices (live first, then best signal): name or address, RSSI, B (BLE) or W (Wi-Fi), live dot | UP/DOWN pick, A details, RIGHT hunt this device, B back |
| Details | name, full address, radio, channel, RSSI and best RSSI, public/random BLE address, how long ago it was heard, hits, the match grade and the evidence (for an address-prefix match, the vendor); `GONE` once the device left the table | A or RIGHT hunt, B back |
| Hunt | see Fox hunt below | A reset peak, LEFT mute, B back |
| TARGETS | SELECT ALL, CLEAR ALL and a box per type, with its description | A/LEFT/RIGHT toggle, B save and back |
| SETTINGS | see Settings below | A/RIGHT next value, LEFT previous, B save and back |

The header shows the radio phase and the scan time: `BLE 1:05` while BLE
listens, `W149 1:05` while Wi-Fi listens on channel 149. While a radio keeps
failing to start it shows `BLE ERR`, `WIFI ERR` or `RADIO ERR` (both) instead,
and `LOG ERR` once the SD log has stopped. Held UP/DOWN scrolls. A new detection
shows a toast such as `NEW FLOCK / PENGUIN-1234 -61DBM` over the lower rows
only, so the top rows and the button bar stay readable.

## Device types

| Row label | Type | Priority | LED color | Alert |
|---|---|---|---|---|
| FLOCK | Flock Safety camera, accessory or battery | 100 | red | two-tone alarm, full strobe |
| ALPR | other ALPR vendors (Genetec, Motorola Solutions) | 100 | orange-red | double flash, low tail |
| AXON BWC | Axon / TASER, WatchGuard, Digital Ally body cameras | 95 | blue and red | AXEOFF-style arpeggio, police left/right flash |
| RING | Ring doorbell or camera | 90 | sky blue | doorbell ding-dong |
| CAMERA | other security camera vendors | 90 | white | flash and shutter click |
| CAM GLASS | Meta Ray-Ban / Oakley, Snap Spectacles, Vuzix | 90 | pink | wipe across, chirp |
| DRONE | Remote ID broadcast or drone maker | 85 | green | rising buzz, spinning dot |
| FLIPPER | Flipper Zero | 75 | orange | 8-bit blips |
| RAVEN | acoustic gunshot sensor | 50 | purple | ripple out from the center |
| HACK TOOL | Pineapple, Pwnagotchi, Biscuit, Nyanbox, HaleHound | 50 | lime | glitch |
| SKIMMER | HC-05/HC-06 style serial module | 50 | yellow | low warning buzz |
| AIRTAG | Apple Find My / DULT tracker | 10 | pale blue | soft double chirp |
| SMARTTAG | Samsung Galaxy SmartTag | 10 | violet | two rising notes |
| TILE | Tile tracker | 10 | mint | two-note chime |
| GOOGLE TAG | Google Find Hub / Chipolo tag | 10 | Google blue | three notes, four color bands |
| IBEACON | iBeacon proximity beacon | 5 | dim navy | single tick |
| WATCHLIST | match from your SD watch list | 99 | magenta | triple high beep |

Built-in signatures live in flash, so LOOKOUT works with no SD card.

## Match grades

Every match is graded **STRONG**, **MEDIUM** or **WEAK** with Dragon Detector's
grades (its Low is WEAK here). STRONG is a protocol signature (for example a decoded Remote ID
message, or Axon's company ID together with an Axon service). MEDIUM is a
vendor-specific identifier (for example a Ring or Axon address prefix, or the
Find My payload). WEAK is a clue that other devices share (a name, a shared
radio-chip vendor, an Apple pairing advertisement).

**MIN MATCH** (default MEDIUM) is the lowest grade LOOKOUT counts. Matches below
it are not counted, do not alert and never take over a type hunt. A device is
kept at the best grade it has shown; weaker packets never downgrade it. SD watch
list hits count as MEDIUM.

## Alerts

- A newly heard device whose type has not alerted recently plays that type's
  LED pattern and sound together and shows the toast. A type alerts again only
  after its cooldown: 5 s for priority 85 and up, 8 s for priority 50 to 84,
  20 s for trackers and beacons, which tend to arrive in crowds.
- Several new types are announced one after another, highest priority first,
  1.2 s apart, so each keeps its own color and sound.
- While scanning, each LED glows (breathing) in the color of one type heard in
  the last 15 s. With nothing live, a dim sweep shows LOOKOUT is listening.
- **HEARTBEAT**: while a Flock, ALPR, Raven, Axon or watch-list device stays in
  range, a soft double blip in its color plays every 10 s, like Flock-You.
- LEFT mutes or unmutes the buzzer from the live screens. SETTINGS turns sound,
  LEDs and the heartbeat on or off and sets volume and LED brightness.

## Fox hunt

RIGHT on a live row hunts the **strongest device of that type**; RIGHT in a
device list, or A in details, hunts **that device**.

- Only the target's radio runs: BLE scans continuously for a BLE target. For a
  Wi-Fi device the radio locks to its channel and follows it if it is heard on
  another one. A Wi-Fi type hunt hops the channels where devices of that type
  were heard, plus the channel of the device it follows; the list is rebuilt
  every 2 s, and every 4th hop visits the next channel of the full list, so a
  member on another channel is found too. After 12 s without a sample, a Wi-Fi
  hunt sweeps every channel again until the target is heard. A type hunt runs on
  the radio of the type's strongest recent device.
- A type hunt follows the strongest member graded like the list. Another member
  takes over only when it is at least 4 dB stronger, or when the current one has
  been quiet for 1.5 s, so the target does not flap between similar devices.
  The screen shows the member's name once one is known.
- The big number is the smoothed RSSI. FREEZING / COLD / WARM / HOT / BOILING and
  the bar show how close you are on a scale suited to the radio (BLE -90 to
  -45 dBm, Wi-Fi -85 to -40 dBm). The arrow shows the trend, PEAK the best
  reading (A resets it), and `LIVE` or `3S AGO` the age of the last sample.
- When a type hunt moves to another device, the smoothed RSSI, PEAK and the
  trend arrow start over, because readings of two devices do not compare.
- The LEDs fill up in the type's color as you get closer and a lub-dub
  heartbeat speeds up from every 2 s to every 250 ms. After 6 s (BLE) or 9 s
  (Wi-Fi) without a sample the screen shows LOST with a falling tone; a rising
  tone plays when the target is found and whenever it comes back. If the hunt's
  radio cannot start, the screen says `RADIO FAILED  RETRYING` and the header
  names the radio.

New-device alerts stay quiet during a hunt, so the hunt has the LEDs and buzzer
to itself. B returns to the screen the hunt started from.

## Settings

Saved in NVS (namespace `lookout`) when you leave SETTINGS or TARGETS with B,
and when you leave THREAT DETECT, which also keeps a mute set with LEFT.

| Setting | Values | Default | Notes |
|---|---|---|---|
| RADIOS | BLE+WIFI, BLE, WIFI | BLE+WIFI | BLE+WIFI takes turns every 6 s |
| 5 GHZ | ON, OFF | ON | also hop the common 5 GHz channels |
| BLE SCAN | PASSIVE, ACTIVE | PASSIVE | ACTIVE sends scan requests to collect more names |
| MIN MATCH | WEAK, MEDIUM, STRONG | MEDIUM | lowest grade counted in LOOKOUT mode |
| SOUND | ON, OFF | ON | buzzer alerts |
| LEDS | ON, OFF | ON | RGB alerts and live glow |
| HEARTBEAT | ON, OFF | ON | presence blip for Flock/ALPR/Raven/Axon/watch list |
| VOLUME | 20 to 100 % | 60 % | |
| LED BRIGHT | 20 to 100 % | 60 % | |
| SD LOG | ON, OFF | OFF | append every new detection to the SD card |
| TARGETS | any of the 17 types | all | used by LOOKOUT only |

## Radios

The ESP32-C5 shares one front end between BLE and Wi-Fi, so with BLE+WIFI
LOOKOUT alternates 6 s windows, BLE first. Each radio is fully stopped before
the other starts. In the Wi-Fi window it hops every 220 ms through channels 1 to
13 with extra visits to 1, 6 and 11, plus 36, 40, 44, 48, 149, 153, 157, 161 and
165 when 5 GHz is on. If a radio fails to start, its window goes to the other
radio and it is tried again on its next turn (every 3 s when it is the only radio
selected); the header and the listening screen show `BLE ERR` or `WIFI ERR`
until it starts.

A Wi-Fi device's channel is the one its beacon announces when that is within 4
channels of the channel LOOKOUT was tuned to (neighbouring 2.4 GHz channels
overlap, so a beacon is often heard next door), otherwise the tuned channel.

The device table holds 192 devices. When it is full, the device to make room is
picked by lowest priority first, then by the longest silence; a new device that
ranks below every device in a full table is not tracked. A device list shows
the best 48 devices of a type.

Every timer counts time since an event, so LOOKOUT keeps working after any
uptime, including past 24.8 days and across the 49.7-day wrap of the
millisecond clock.

Stopping (B, leaving THREAT DETECT, or a CLI radio command) waits up to 8 s
for the radios to come down. If they have not, THREAT DETECT stays in the scan
and shows `RADIO BUSY`; B tries again, and the next start finishes the job. A
CLI radio command is refused until LOOKOUT has let go of the radios.

## SD card

Both files live under `/lookout` on the card (`sd_card_resources/lookout` in
this repository holds the starter file). If the card is not mounted already,
LOOKOUT mounts it when a scan starts and unmounts it when the scan stops.

**Watch list, `/lookout/targets.csv`.** Read each time a scan starts. One rule
per line, `kind,value,category[,label]`:

| kind | value |
|---|---|
| `oui` | 3-byte address prefix, `00:25:DF` |
| `mac` | full address, `AA:BB:CC:DD:EE:FF` |
| `name` | text anywhere in a BLE name, any case |
| `ssid` | text anywhere in the SSID an access point announces (beacons and probe responses), any case |
| `company` | BLE manufacturer company ID, `0x034D` |
| `uuid16` | BLE 16-bit service UUID, `0xFD5A` |

`category` is one of the type keys `FLOCK ALPR RAVEN AXON RING CAMERA GLASSES
DRONE AIRTAG SMARTTAG TILE GOOGLE FLIPPER HACKTOOL SKIMMER IBEACON WATCH`. The
optional label is shown as the evidence (the value is used when it is left
out); labels and name/SSID texts hold up to 23 characters and no commas. Up to
64 rules and 127 characters per line, and only the first 16 KB of the file is
read. A line whose first character is `#` or `;` is a comment; a comment cannot
follow a rule on the same line. The `kind,value,...` header line is skipped and
a UTF-8 byte-order mark (Excel's "CSV UTF-8") is fine. Names and SSIDs are
compared after every character outside printable ASCII has become `?`, in the
rule and in what was received alike, so a rule copied from a name with accents
or emoji still matches it. `company` and `uuid16` rules see every company ID
and 16-bit service UUID of the advertisement and the scan response.

The first rule that matches makes the device a MEDIUM match of its category,
replacing a built-in WEAK or MEDIUM match; a built-in STRONG match always wins.
A bad line is skipped and the rest still load; the listening screen shows
`SD n` for the rules loaded and `BAD Ln` for the first line skipped. The shipped
file has only commented-out examples, so it changes nothing until you enable a
line.

**Log, `/lookout/lookout_log.csv`.** With SD LOG on, every new detection
(a new device, or a device that moved to another type) appends one row:

```
uptime_ms,session_ms,radio,address,category,confidence,rssi,channel,name,evidence
```

The header is written once, when the file is new or empty. Rows are committed
to the card about once a second, so a power cut or a pulled card loses at most
the last second. Names and evidence are quoted CSV fields; one that starts with
`=`, `+`, `-` or `@` gets a leading `'` so a spreadsheet shows it as text
instead of running it as a formula. For a Remote ID drone the name is its Basic
ID (UTM and session IDs as 40 hex digits; the details screen shows the first
21 characters). If the card cannot be mounted, or a write or commit fails, logging
stops for that scan: a toast says `SD LOG STOPPED`, the header shows `LOG ERR`,
and scanning carries on.

## Limits

- Detection depends on what devices broadcast. A camera that is off, wired, or
  not advertising is not seen, and a busy area can delay a match.
- BLE and Wi-Fi take turns, so a device that only speaks during the other
  window waits for the next one; pick one radio in SETTINGS to listen to it
  continuously.
- Random BLE addresses rotate, so one tracker can be counted more than once
  over a long scan.
- WEAK matches are clues shared with unrelated devices. Use the WATCH presets
  or MIN MATCH = WEAK knowingly.

## Provenance and licenses

LOOKOUT is MIT, like the rest of POOM. Its detection rules come only from MIT
licensed sources; nothing GPL is included.

- **Rules and vendor prefixes.** `applications/poom_lookout/src/poom_lookout_sig.c`
  is a C port of
  [Dragon Detector](https://github.com/valleytechsolutions/Dragon-Detector)
  `firmware/include/detection.h`, `axon.h` and `vendor_prefixes.h` at commit
  `b80165509e2d4b89e09aa2738bf224e118e80819`, MIT, Copyright (c) 2026
  Valleytech Custom Solutions; `tools/lookout/vendor_prefixes.csv` holds the
  same vendor prefixes with Dragon Detector's evidence texts. Dragon Detector's
  first four commits (`c4cc6e9` to `c947de3`) were GPL-3.0 and are not used;
  the repository is MIT from `28425db` through the ported commit.
- **Quartermaster.** The Recon classifier of
  [Quartermaster](https://github.com/valleytechsolutions/Quartermaster) 1.2.1
  (`quartermaster/recon.py`, `recon_vendors.py`, commit `531be55`, MIT,
  Copyright (c) 2026 Valleytech Solutions) uses the same grades and the same
  201 vendor prefixes and texts, and groups trackers and radio tools into fewer
  categories. It differs from Dragon Detector in a few address and
  malformed-payload rules (no local-address patterns, no random-address Axon
  clue, and malformed payloads are dropped); LOOKOUT follows Dragon Detector
  there. Quartermaster became GPL-3.0 in 1.2.2 (`6dbf318`); nothing from 1.2.2
  or later is used.
- **ESP32 Marauder.** Dragon Detector adapted part of its passive Wi-Fi and BLE
  detectors (the Pwnagotchi peer beacon, the DULT tracker UUID, the Flock name
  and manufacturer rule and the Pager address heuristic) from
  [ESP32 Marauder](https://github.com/justcallmekoko/ESP32Marauder), MIT,
  Copyright (c) 2020 Just Call Me Koko (Dragon Detector's reference commit
  `8ae4622abcc9c9c5729d4e97491907581d7f0c34`); LOOKOUT carries those
  adaptations. Marauder's MIT notice ships in this repository as
  `modules/poom_wifi_attacks/MARAUDER_LICENSE.txt`.
- **Where LOOKOUT differs from Dragon Detector on purpose.** Address and
  vendor-prefix evidence still counts when the rest of an advertisement is
  malformed or empty, and when one frame carries several Remote ID Basic IDs
  the first is shown (Dragon Detector keeps the last).
- **Scope.** LOOKOUT looks for device types. Dragon Detector's behaviour alarms
  (disconnect bursts, SSID conflicts, BLE advertising bursts), its own Dragon
  fox training beacon and its opt-in adult-device mode are not part of it. For
  deauth floods use DEAUTH DET; WIFI GUARD flags access points with many SSIDs.
- **Remote ID.** The ASTM F3411 decoder in `poom_lookout_sig.c` was written for
  POOM from the public wire layout. Dragon Detector links the Apache-2.0
  OpenDroneID decoder; LOOKOUT does not include it.
- **Colonel Panic.** [AXEOFF](https://github.com/colonelpanichacks/axeoff),
  [Flock-You](https://github.com/colonelpanichacks/flock-you) and
  [OUI-SPY Unified Blue](https://github.com/colonelpanichacks/oui-spy-unified-blue)
  (all MIT) are references: Dragon Detector checked its Axon signatures against
  AXEOFF as integrated in Unified Blue
  `6e5e2829540925ff1ab5fa6d0d365378818ed56e`, and LOOKOUT's hunt heartbeat and
  presence blip follow the AXEOFF and Flock-You workflows. No Colonel Panic
  code is included; the alert sounds, LED patterns and hunt logic are original
  POOM code.
- **Research credits carried over from Dragon Detector's credits:**
  Valleytech's Flock Noir (MIT, snapshot `0559417e4f5e96f615ca4c4b42c3e0f0d56e2337`)
  for the Flock prefix union, NitekryDPaul, DeFlockJoplin and Will Greenberg
  ([wgreenberg/flock-you](https://github.com/wgreenberg/flock-you)) for Flock
  research, jbohack's nyanBOX for the Apple pairing and Find My observations, the Samsung
  SmartTag research by pogen300, CodeHedge's Biscuit GATT reference and Flipper
  Devices' public service values. Dragon Detector used
  [SquachWatch-CYD](https://github.com/skizzophrenic/SquachWatch-CYD) (GPL-3.0)
  as a feature reference only, for public identifier facts; none of its code is
  in Dragon Detector or here.
- **Public facts.** Vendor prefixes are IEEE registry facts (checked by Dragon
  Detector against Wireshark's IEEE-derived manufacturer list on 2026-10-13).
  Company IDs and service UUIDs are Bluetooth SIG assigned numbers; Google tag
  framing follows Google's public Find Hub (FMDN) accessory specification.
  Brand names belong to their owners and do not imply endorsement.

Dragon Detector notice, as at commit `b80165509e2d4b89e09aa2738bf224e118e80819`:

```
MIT License

Copyright (c) 2026 Valleytech Custom Solutions ("Your Pal Kal", @valleytechsolutions)

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

Quartermaster notice, as at commit `531be55`:

```
MIT License

Copyright (c) 2026 Valleytech Solutions

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## Code map

| Path | Role |
|---|---|
| `applications/poom_lookout/src/poom_lookout_sig.c` | bounded BLE and 802.11 classifier, SD watch-list parser |
| `applications/poom_lookout/src/lookout_vendor_table.inc` | vendor prefix table, generated by `tools/lookout/gen_vendor_table.py` |
| `applications/poom_lookout/src/poom_lookout.c` | radio windows, device table, fox-hunt tracking, SD watch list and log |
| `applications/poom_app_pack/src/menu_lookout.c` | THREAT DETECT screens, buttons, LED and buzzer alerts, settings |

The radio receive callbacks only classify and queue; the engine task owns the
device table and the SD card. The screen task draws, and a separate effects
task owns the LEDs and the buzzer, so a long tone never stalls the screen.

## Host tests

No hardware is needed. From the repository root:

```sh
tests/host/run_lookout_tests.sh            # Linux/macOS/MSYS, uses ASan/UBSan when available
```

```powershell
.\tests\host\run_lookout_tests.ps1         # Windows, gcc/g++ on PATH
```

They run:

- the classifier: a fixture for every evidence text it can report (a check
  reads `poom_lookout_sig.c` and fails for any outcome no test produces, apart
  from a short list that a stronger rule always replaces), every vendor-prefix
  row, malformed payloads, Remote ID single messages, message packs and NAN
  frames, the watch-list parser, and 400,000 random inputs with every output
  string checked;
- the radio engine on a fake clock: window timing and overlap, BLE and Wi-Fi
  start failures, timers past 2^31 ms and across the 2^32 wrap, grading, both
  hunt kinds, the Wi-Fi channel lock, sweep and type-hunt channel discovery,
  eviction order, a stop that times out, the SD watch list (byte-order mark,
  long lines, the 16 KB limit) and the log on a fake card that behaves like
  FATFS (header once, commits about once a second, formula guard, a device that
  changes type, mount, write and commit failures), and the shipped `targets.csv`;
- every screen with the real display code, plus the real UI task driven by a
  key script: toasts that clear on still screens, TARGETS and SETTINGS by key,
  the alert task's buzzer level restored on exit, radio and SD log errors,
  `RADIO BUSY`, and timers at high uptimes.

`run_lookout_tests.sh` builds with AddressSanitizer and UBSan when the
compiler has them; `run_lookout_tests.ps1` runs the same tests without them.
Screen dumps land in `build/host-lookout/screens`, as PNG files too when Python
with Pillow is installed.
