# POOM SD-card resources

Copy the contents of this folder onto the POOM's microSD card so large data
files live on removable storage instead of in flash. This keeps the firmware
image small and lets you expand coverage without reflashing.

## NFC dictionaries — `nfc/dict/`

- `mf_classic_dict.dic` — MIFARE Classic key dictionary (one 12-hex key per
  line; `#` / `//` comments allowed). Auto-loaded by **ZEN > NFC > KEYS** when
  no dictionary has been loaded manually, and selectable from **ZEN > NFC >
  DICT**. The firmware's small built-in core key set is still tried as a
  fallback, so recovery works even with no card inserted.

  Add your own keys by appending lines to this file, or drop additional
  `*.dic` files in the same folder and pick them in the DICT scene.

Card path on the device: `/nfc/dict/mf_classic_dict.dic`.

## LOOKOUT watch list — `lookout/`

- `targets.csv` — your own detection rules for **BEAST > THREAT DETECT**
  (LOOKOUT and the WATCH presets). Each line is `kind,value,category[,label]`
  where kind is `oui`, `mac`, `name`, `ssid`, `company` or `uuid16`; the file
  header explains every field and limit (64 rules, 127 characters per line,
  the first 16 KB of the file, and a line starting with `#` or `;` is a
  comment). The examples ship commented out, so nothing extra is matched
  until you enable a line. Rules are read when a scan starts. While nothing
  is detected yet, the listening screen shows `SD <n>` with the number of
  rules in use, and `BAD L<n>` with the first line it skipped, if any.
- `lookout_log.csv` — written by LOOKOUT when **SETTINGS > SD LOG** is on:
  one CSV row per new detection (uptime, time into the scan, radio, address,
  type, grade, RSSI, channel, name, evidence). Rows reach the card about once
  a second. A name or evidence text that starts with `=`, `+`, `-` or `@` is
  written with a leading `'`, so a spreadsheet shows it as text instead of
  running it as a formula. Delete the file any time.

The built-in signatures and their classifier (about 17 KB of flash, of which
the vendor table is about 3 KB) stay in the firmware so LOOKOUT works with no
card inserted; the SD file only adds to them.

Card paths on the device: `/lookout/targets.csv`, `/lookout/lookout_log.csv`.
