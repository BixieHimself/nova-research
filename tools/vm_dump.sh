#!/usr/bin/env bash
# Android VM 研究台：起 AVD -> 装包 -> 触发 -> root 内存 dump -> 抓包
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/vm
LOG=build/vm/vm.log
say(){ echo "[$(date +%T)] $*" | tee -a "$LOG"; }
say "== 环境 =="
id; ls -l /dev/kvm 2>&1 | tee -a "$LOG"
sudo chmod 666 /dev/kvm 2>/dev/null || true
export ANDROID_HOME=$HOME/android-sdk
export ANDROID_SDK_ROOT=$ANDROID_HOME
export PATH=$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH
if [ ! -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]; then
  say "安装 Android cmdline-tools"
  mkdir -p "$ANDROID_HOME/cmdline-tools"
  curl -sL -o /tmp/cmd.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip
  unzip -q /tmp/cmd.zip -d /tmp/cmd && mv /tmp/cmd/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
fi
say "安装 platform-tools / emulator / system-image"
yes | sdkmanager --licenses >/dev/null 2>&1 || true
sdkmanager "platform-tools" "emulator" "platforms;android-28" "system-images;android-28;google_apis;x86_64" 2>&1 | tail -5 | tee -a "$LOG"
say "创建 AVD"
echo no | avdmanager create avd -n nova -k "system-images;android-28;google_apis;x86_64" --force 2>&1 | tail -5 | tee -a "$LOG"
say "启动 emulator"
emulator -avd nova -no-window -no-audio -no-boot-anim -gpu swiftshader -no-snapshot -memory 3072 -partition-size 4096 -writable-system > build/vm/emulator.log 2>&1 &
EPID=$!
adb wait-for-device
for i in $(seq 1 60); do
  BOOT=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')
  [ "$BOOT" = "1" ] && break; sleep 3
done
say "boot_completed=$(adb shell getprop sys.boot_completed | tr -d '\r')"
adb shell getprop ro.product.cpu.abilist | tee -a "$LOG"
say "== 安装 =="
adb install -r -t build/目标.apk 2>&1 | tee -a "$LOG"
say "== 触发 =="
adb shell am start -n com.helper.nova/com.nova.client.MainActivity 2>&1 | tee -a "$LOG"
sleep 25
adb shell ps -A 2>/dev/null | grep -i -E 'nova|helper' | tee -a "$LOG"
say "== root / 内存 dump =="
adb root 2>&1 | tee -a "$LOG"; sleep 2; adb wait-for-device
PID=$(adb shell pidof com.helper.nova 2>/dev/null | tr -d '\r')
say "PID=$PID"
if [ -n "$PID" ]; then
  adb shell "cat /proc/$PID/maps" > build/vm/maps.txt 2>&1
  grep -iE 'libnova|libdanzai|libsecure|libapp|\.so' build/vm/maps.txt | tee -a "$LOG"
  python3 tools/dump_from_maps.py "$PID" build/vm/maps.txt build/vm/dumps 2>&1 | tee -a "$LOG"
fi
say "== 抓包 =="
adb shell "timeout 30 tcpdump -i any -s 0 -w /sdcard/nova.pcap host novaclient.net or host 72.249.206.178 or host 64.23.245.5 or host 70.39.205.92 or host 114514130.xyz" >/dev/null 2>&1 || true
adb pull /sdcard/nova.pcap build/vm/nova.pcap 2>/dev/null || true
kill $EPID 2>/dev/null || true
say "== 完成 =="
find build/vm -type f | head -40 | tee -a "$LOG"
