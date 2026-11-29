#!/system/bin/sh
# Dipper cool-60 gaming profile.
# Installed by AnyKernel to /data/adb/service.d/99-game-profile.sh so it runs
# on every boot through KernelSU service.d.
#
#   (no arg)  apply boot defaults (called by service.d)
#   on|off    apply / revert the full gaming profile
#   status    show current values
#
# Safe defaults: capped CPU/GPU for stable ~60 fps and lower heat, touch input
# boost kept short, headphone DAC in high-fidelity mode (clearer output).

set -u

STATE=/data/local/tmp/dipper-game-profile.state
AUDIO_STATE=/data/local/tmp/dipper-game-profile.audio
FLAG=/data/local/tmp/dipper-game-profile.active
TAB=$(printf '\t')

TINYMIX=$(command -v tinymix 2>/dev/null || echo /vendor/bin/tinymix)

save_write() {
    path="$1"
    value="$2"
    [ -e "$path" ] || return 0
    cur=$(cat "$path" 2>/dev/null | tr -d '\r' | sed 's/[[:space:]]*$//')
    printf '%s\t%s\n' "$path" "$cur" >> "$STATE"
    printf '%s\n' "$value" > "$path" 2>/dev/null
}

save_tinymix() {
    ctrl="$1"
    [ -x "$TINYMIX" ] || return 0
    raw=$($TINYMIX "$ctrl" 2>/dev/null | sed -n 's/^[^:]*: *//p')
    [ -n "$raw" ] || return 0
    case "$raw" in
        [0-9-]*) cur=$(printf '%s\n' "$raw" | awk '{print $1}') ;;
        *) cur=$(printf '%s\n' "$raw" | tr ' ' '\n' | sed -n 's/^>//p') ;;
    esac
    [ -n "$cur" ] || return 0
    printf '%s\t%s\n' "$ctrl" "$cur" >> "$AUDIO_STATE"
}

apply_audio() {
    [ -x "$TINYMIX" ] || return 0
    if [ ! -e "$AUDIO_STATE" ]; then
        : > "$AUDIO_STATE"
        save_tinymix "RX HPH Mode"
        for c in "RX0 Digital Volume" "RX1 Digital Volume" "RX2 Digital Volume" \
                 "RX3 Digital Volume" "RX4 Digital Volume" "RX7 Digital Volume" \
                 "RX8 Digital Volume"; do
            save_tinymix "$c"
        done
    fi
    # CLS_H_HIFI gives a cleaner output than the boot default CLS_H_ULP.
    $TINYMIX "RX HPH Mode" CLS_H_HIFI >/dev/null 2>&1
    # Keep volume moderate: 84 is the stock value, 87 tends to raise the noise floor.
    for c in "RX0 Digital Volume" "RX1 Digital Volume" "RX2 Digital Volume" \
             "RX3 Digital Volume" "RX4 Digital Volume" "RX7 Digital Volume" \
             "RX8 Digital Volume"; do
        $TINYMIX "$c" 84 >/dev/null 2>&1
    done
}

apply_perf() {
    if [ ! -e "$STATE" ]; then
        : > "$STATE"
    else
        # Already applied (or restored); do not overwrite original values.
        return 0
    fi

    # Little cluster: enough for UI + game audio, avoid needless high clocks.
    save_write /sys/devices/system/cpu/cpufreq/policy0/scaling_governor schedutil
    save_write /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 1056000
    save_write /sys/devices/system/cpu/cpufreq/policy0/scaling_max_freq 1420800
    save_write /sys/devices/system/cpu/cpufreq/policy0/schedutil/hispeed_freq 1420800
    save_write /sys/devices/system/cpu/cpufreq/policy0/schedutil/up_rate_limit_us 0

    # Big cluster: cap at 1.843 GHz for a stable 60 fps without extra heat.
    save_write /sys/devices/system/cpu/cpufreq/policy4/scaling_governor schedutil
    save_write /sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq 1209600
    save_write /sys/devices/system/cpu/cpufreq/policy4/scaling_max_freq 1843200
    save_write /sys/devices/system/cpu/cpufreq/policy4/schedutil/hispeed_freq 1843200
    save_write /sys/devices/system/cpu/cpufreq/policy4/schedutil/up_rate_limit_us 0

    # Short touch boost: responsive without keeping the big cluster pinned high.
    save_write /sys/module/cpu_boost/parameters/input_boost_freq \
        "0:1420800 1:1420800 2:1420800 3:1420800 4:1843200 5:1843200 6:1843200 7:1843200"
    save_write /sys/module/cpu_boost/parameters/input_boost_ms 300
    save_write /sys/module/cpu_boost/parameters/sched_boost_on_input 1

    # GPU: cap at 596 MHz. MLBB at 60 fps does not need the top bins, and the
    # lower ceiling keeps the SoC noticeably cooler.
    save_write /sys/class/kgsl/kgsl-3d0/devfreq/governor msm-adreno-tz
    save_write /sys/class/kgsl/kgsl-3d0/devfreq/min_freq 342000000
    save_write /sys/class/kgsl/kgsl-3d0/devfreq/max_freq 596000000
    save_write /sys/class/kgsl/kgsl-3d0/devfreq/idle_timer 80
    save_write /sys/class/kgsl/kgsl-3d0/throttling 1

    echo 1 > "$FLAG" 2>/dev/null
}

restore() {
    if [ -s "$STATE" ]; then
        while IFS="$TAB" read -r p v; do
            [ -n "$p" ] || continue
            [ -e "$p" ] && printf '%s\n' "$v" > "$p" 2>/dev/null
        done < "$STATE"
        rm -f "$STATE"
    fi
    if [ -s "$AUDIO_STATE" ] && [ -x "$TINYMIX" ]; then
        while IFS="$TAB" read -r c v; do
            [ -n "$c" ] || continue
            $TINYMIX "$c" "$v" >/dev/null 2>&1
        done < "$AUDIO_STATE"
        rm -f "$AUDIO_STATE"
    fi
    rm -f "$FLAG"
}

apply_boot() {
    apply_perf
    apply_audio
}

status() {
    echo "=== game profile ==="
    [ -e "$FLAG" ] && echo "active=yes" || echo "active=no"
    for p in policy0 policy4; do
        printf '%-8s min=%s max=%s\n' "$p" \
            "$(cat /sys/devices/system/cpu/cpufreq/$p/scaling_min_freq 2>/dev/null)" \
            "$(cat /sys/devices/system/cpu/cpufreq/$p/scaling_max_freq 2>/dev/null)"
    done
    printf 'gpu max=%s cur=%s\n' \
        "$(cat /sys/class/kgsl/kgsl-3d0/devfreq/max_freq 2>/dev/null)" \
        "$(cat /sys/class/kgsl/kgsl-3d0/devfreq/cur_freq 2>/dev/null)"
    printf 'input_boost_ms=%s\n' "$(cat /sys/module/cpu_boost/parameters/input_boost_ms 2>/dev/null)"
    [ -x "$TINYMIX" ] && $TINYMIX "RX HPH Mode" 2>/dev/null
}

case "${1:-boot}" in
    boot) apply_boot ;;
    on)   apply_boot ;;
    off)  restore ;;
    status) status ;;
    *) echo "usage: $0 [boot|on|off|status]"; exit 1 ;;
esac
