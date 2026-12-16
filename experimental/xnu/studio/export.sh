#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Export the exact staged app to a separate, editable Android Studio project.
set -euo pipefail
version=8.11.1
dist=f397b287023acdba1e9f6fc5ea72d22dd63669d59ed4a289a29b1a76eee151c6
wrapper=2db75c40782f5e8ba1fc278a5574bab070adccb2d21ca5a6e5ed840888448046
t=$(mktemp -d)
trap 'rm -rf -- "$t"' EXIT
curl -fsSL --retry 3 --max-time 240 "https://services.gradle.org/distributions/gradle-$version-bin.zip" -o "$t/gradle.zip"
echo "$dist  $t/gradle.zip" | sha256sum -c
unzip -q "$t/gradle.zip" -d "$t"
mkdir "$t/base"
touch "$t/base/settings.gradle"
"$t/gradle-$version/bin/gradle" -p "$t/base" --no-daemon wrapper --gradle-version "$version"
properties="$t/base/gradle/wrapper/gradle-wrapper.properties"
grep -q "gradle-$version-bin.zip" "$properties"
test "$(grep -c '^distributionSha256Sum=' "$properties")" = 0
printf '\ndistributionSha256Sum=%s\n' "$dist" >> "$properties"
echo "$wrapper  $t/base/gradle/wrapper/gradle-wrapper.jar" | sha256sum -c
mkdir "$t/tool"
javac --release 11 -encoding UTF-8 -d "$t/tool" experimental/xnu/desktop/{NetFixMonitor,MonitorTest}.java
java -cp "$t/tool" MonitorTest
(cd "$t/tool" && jar --create --file ../NetFix-USB.jar --main-class NetFixMonitor NetFixMonitor*.class)
python3 -B experimental/xnu/studio/export.py "$t"
