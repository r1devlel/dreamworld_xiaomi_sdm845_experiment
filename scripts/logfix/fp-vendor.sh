#!/system/bin/sh
# FIDOCA retries forever when persist.vendor.sys.fp.vendor=none.
# Dipper/dipper hardware exposes /dev/goodix_fp.
[ "$(getprop persist.vendor.sys.fp.vendor)" = "goodix" ] || \
    setprop persist.vendor.sys.fp.vendor goodix
