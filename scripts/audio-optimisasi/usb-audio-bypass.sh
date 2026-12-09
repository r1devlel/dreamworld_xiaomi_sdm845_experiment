#!/system/bin/sh
# audio-optimisasi: bypass the USB audio class at boot while keeping USB HID
# and the snd-usb-audio driver intact, so a good external DAC still works when
# this helper is switched off.
#
#   (no arg)  apply if enabled (called by KernelSU service.d)
#   on        enable + apply now
#   off       disable + re-bind the interfaces now
#   status    show current state
#
# Target: Yichip "USB-Audio-1.0" (vid 12d1 pid 3a06) on dipper.

set -u

FLAG=/data/local/tmp/usb-audio-bypass.enable
UNBIND=/sys/bus/usb/drivers/snd-usb-audio/unbind
BIND=/sys/bus/usb/drivers/snd-usb-audio/bind

apply_bypass() {
    [ -e "$UNBIND" ] || return 0
    for dev in /sys/bus/usb/devices/*; do
        [ -r "$dev/idVendor" ] || continue
        vid=$(cat "$dev/idVendor" 2>/dev/null)
        pid=$(cat "$dev/idProduct" 2>/dev/null)
        [ "$vid:$pid" = "12d1:3a06" ] || continue
        name=$(basename "$dev")
        for iface in "$dev"/"$name":1.*; do
            [ -d "$iface" ] || continue
            [ "$(cat "$iface/bInterfaceClass" 2>/dev/null)" = "01" ] || continue
            [ -e "$iface/driver" ] || continue
            case "$(readlink "$iface/driver" 2>/dev/null)" in
                *snd-usb-audio*) ;;
                *) continue ;;
            esac
            echo -n "$(basename "$iface")" > "$UNBIND" 2>/dev/null
        done
    done
}

restore_bypass() {
    [ -e "$BIND" ] || return 0
    for dev in /sys/bus/usb/devices/*; do
        [ -r "$dev/idVendor" ] || continue
        vid=$(cat "$dev/idVendor" 2>/dev/null)
        pid=$(cat "$dev/idProduct" 2>/dev/null)
        [ "$vid:$pid" = "12d1:3a06" ] || continue
        name=$(basename "$dev")
        for iface in "$dev"/"$name":1.*; do
            [ -d "$iface" ] || continue
            [ "$(cat "$iface/bInterfaceClass" 2>/dev/null)" = "01" ] || continue
            [ -e "$iface/driver" ] && continue
            echo -n "$(basename "$iface")" > "$BIND" 2>/dev/null
        done
    done
}

case "${1:-boot}" in
    boot)
        [ -e "$FLAG" ] && apply_bypass
        ;;
    on)
        : > "$FLAG"
        apply_bypass
        echo "usb-audio-bypass: ON (internal WCD9340 output active)"
        ;;
    off)
        rm -f "$FLAG"
        restore_bypass
        echo "usb-audio-bypass: OFF (USB DAC available again)"
        ;;
    status)
        if [ -e "$FLAG" ]; then
            echo "usb-audio-bypass: ON"
        else
            echo "usb-audio-bypass: OFF"
        fi
        cat /proc/asound/cards 2>/dev/null
        ;;
    *)
        echo "usage: $0 [boot|on|off|status]"
        exit 1
        ;;
esac
