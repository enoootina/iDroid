#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
ulimit -c 0
java -Xmx2g -Djava.library.path="$PWD/build" -cp build/classes:/usr/share/java/com.android.json.jar \
  com.asoft.ios.ArmCheck "$PWD/build/check" "$GUEST" "$1" 2>build/errors || {
    python3 experimental/xnu/host/results.py
    exit 1
}
python3 experimental/xnu/host/results.py
