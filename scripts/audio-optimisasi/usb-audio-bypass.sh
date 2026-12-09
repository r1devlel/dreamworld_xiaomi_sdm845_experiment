#!/system/bin/sh
# audio-optimisasi: prefer the internal WCD9340 speaker for media instead of
# the USB DAC.  This uses AudioManager's preferred-output-device API, so the
# USB sound card stays alive and there is no "no sound" race at boot.
#
#   (no arg)  apply if enabled (called by KernelSU service.d)
#   on        enable + apply now
#   off       disable + restore AUTO (USB DAC available again)
#   status    show current state

set -u

FLAG=/data/local/tmp/usb-audio-bypass.enable

apply_bypass() {
    cmd audio set-preferred-output-device BUILTIN_SPEAKER >/dev/null 2>&1
}

restore_bypass() {
    cmd audio set-preferred-output-device AUTO >/dev/null 2>&1
}

case "${1:-boot}" in
    boot)
        [ -e "$FLAG" ] && apply_bypass
        ;;
    on)
        : > "$FLAG"
        apply_bypass
        echo "speaker-preferred: ON (internal WCD9340 speaker active)"
        ;;
    off)
        rm -f "$FLAG"
        restore_bypass
        echo "speaker-preferred: OFF (output back to AUTO / USB DAC)"
        ;;
    status)
        if [ -e "$FLAG" ]; then
            echo "speaker-preferred: ON"
        else
            echo "speaker-preferred: OFF"
        fi
        cmd audio get-current-output-device 2>/dev/null
        cat /proc/asound/cards 2>/dev/null
        ;;
    *)
        echo "usage: $0 [boot|on|off|status]"
        exit 1
        ;;
esac
