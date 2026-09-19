#!/system/bin/sh
# uninstall.sh - nothing to undo: the merged trust stores are bind mounts
# that vanish on reboot, and the stock partition was never modified.
# The manager removes this module directory; reboot once more for stock TLS.
exit 0
