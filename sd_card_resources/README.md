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
