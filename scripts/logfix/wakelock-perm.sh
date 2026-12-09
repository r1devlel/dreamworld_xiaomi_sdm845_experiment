#!/system/bin/sh
# sensors-hal runs as uid system; stock node is radio:wakelock 0660.
chmod 0666 /sys/power/wake_lock /sys/power/wake_unlock 2>/dev/null
