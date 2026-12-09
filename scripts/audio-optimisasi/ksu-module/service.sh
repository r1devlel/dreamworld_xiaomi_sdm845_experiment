#!/system/bin/sh
# Keep speaker compander/compressor switches off so dynamics are not clipped.
# Volume curves are intentionally untouched.
for c in "COMP7 Switch" "COMP8 Switch"; do
    tinymix -D 1 "$c" 0 >/dev/null 2>&1 || tinymix "$c" 0 >/dev/null 2>&1
done
