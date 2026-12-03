#!/usr/bin/env sh
# SPDX-License-Identifier: MIT
# LOOKOUT host checks (Linux/macOS/MSYS): classifier, radio engine and the
# THREAT DETECT screens, with AddressSanitizer/UBSan where the compiler has
# them. Outputs go to build/host-lookout (screens in build/host-lookout/screens).
# Usage: tests/host/run_lookout_tests.sh [CC] [CXX]
set -eu
CC=${1:-cc}
CXX=${2:-c++}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
OUT="$ROOT/build/host-lookout"
mkdir -p "$OUT/screens"
SAN="-fsanitize=address,undefined"
if ! printf 'int main(void){return 0;}' | "$CC" $SAN -x c - -o "$OUT/.san" >/dev/null 2>&1; then SAN=""; fi
rm -f "$OUT/.san"
WARN="-std=c11 -Wall -Wextra -Werror -g -D_DEFAULT_SOURCE"
INC_LK="-I $ROOT/applications/poom_lookout/include -I $ROOT/applications/poom_lookout/src"
SIG="$ROOT/applications/poom_lookout/src/poom_lookout_sig.c"

echo "== classifier"
"$CC" $WARN $SAN $INC_LK "$SIG" "$ROOT/tests/host/test_lookout_sig.c" -o "$OUT/test_lookout_sig"
"$OUT/test_lookout_sig"

echo "== engine"
"$CC" $WARN $SAN -I "$ROOT/tests/host/lookout_engine" -I "$ROOT/tests/host/lookout_ui" $INC_LK \
    "$ROOT/tests/host/test_lookout_engine.c" "$SIG" -o "$OUT/test_lookout_engine"
(cd "$OUT" && ./test_lookout_engine)

echo "== screens"
"$CXX" -std=c++17 $SAN -g -c -I "$ROOT/tests/host/lookout_ui" -I "$ROOT/modules/poom_arduboy_display/include" \
    -I "$ROOT/board/include" "$ROOT/modules/poom_arduboy_display/poom_arduboy_display.cpp" -o "$OUT/display.o"
"$CC" $WARN $SAN -I "$ROOT/tests/host/lookout_ui" -I "$ROOT/board/include" \
    -I "$ROOT/drivers/button_driver/include" -I "$ROOT/drivers/buzzer/include" \
    -I "$ROOT/applications/poom_led_rainbow/include" $INC_LK -I "$ROOT/applications/poom_app_pack/include" \
    -I "$ROOT/modules/poom_arduboy_display/include" \
    "$ROOT/tests/host/test_lookout_ui.c" "$SIG" "$ROOT/modules/poom_arduboy_display/poom_arduboy_font5x7.c" \
    "$OUT/display.o" -lstdc++ -o "$OUT/test_lookout_ui"
(cd "$OUT" && ./test_lookout_ui "$OUT/screens")

if command -v python3 >/dev/null 2>&1; then
    python3 "$ROOT/tests/host/lookout_ui/render_screens.py" "$OUT/screens" 4 >/dev/null \
        && echo "screens: $OUT/screens/all_screens.png" \
        || echo "screen PNGs skipped (needs Pillow); raw dumps in $OUT/screens"
fi
