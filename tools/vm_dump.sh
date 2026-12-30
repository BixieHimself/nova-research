#!/usr/bin/env bash
# Android VM 研究台：起 AVD -> 装包 -> 触发 -> root 内存 dump -> 抓包 -> 重建 ELF
set -uo pipefail
cd "$(dirname "$0")/.."
mkdir -p build/vm build/result
LOG=build/vm/vm.log
say(){ echo "[$(date +%T)] $*" | tee -a "$LOG"; }
say "== 环境 =="; id; ls -l /dev/kvm 2>&1 | tee -a "$LOG"
sudo chmod 666 /dev/kvm 2>/dev/null || true
export ANDROID_HOME=$HOME/android-sdk ANDROID_SDK_ROOT=$HOME/android-sdk
export PATH=$ANDROID_HOME/cmdline-tools/latest/bin:$ANDROID_HOME/platform-tools:$ANDROID_HOME/emulator:$PATH
if [ ! -x "$ANDROID_HOME/cmdline-tools/latest/bin/sdkmanager" ]; then
  say "安装 cmdline-tools"; mkdir -p "$ANDROID_HOME/cmdline-tools"
  curl -sL -o /tmp/cmd.zip https://dl.google.com/android/repository/commandlinetools-linux-11076708_latest.zip
  unzip -q -o /tmp/cmd.zip -d /tmp/cmd && mv /tmp/cmd/cmdline-tools "$ANDROID_HOME/cmdline-tools/latest"
fi
yes | sdkmanager --licenses >/dev/null 2>&1 || true
IMG="system-images;android-28;google_apis;x86_64"
sdkmanager "platform-tools" "emulator" "platforms;android-28" "$IMG" 2>&1 | tail -6 | tee -a "$LOG"
echo no | avdmanager create avd -n nova -k "$IMG" --force 2>&1 | tail -4 | tee -a "$LOG"
say "启动 emulator"
emulator -avd nova -no-window -no-audio -no-boot-anim -gpu swiftshader -no-snapshot -memory 3072 -partition-size 4096 > build/vm/emulator.log 2>&1 &
EPID=$!
adb wait-for-device
for i in $(seq 1 90); do
  BOOT=$(adb shell getprop sys.boot_completed 2>/dev/null | tr -d '\r'); [ "$BOOT" = "1" ] && break; sleep 3
done
say "boot=$(adb shell getprop sys.boot_completed | tr -d '\r') abilist=$(adb shell getprop ro.product.cpu.abilist | tr -d '\r')"
adb shell getprop ro.product.cpu.abilist64 | tee -a "$LOG"
say "== 安装 =="
adb install -r -t build/目标.apk 2>&1 | tee -a "$LOG"
if ! adb shell pm list packages | grep -q com.helper.nova; then
  say "安装失败，尝试 --bypass-low-target-sdk-block"; adb install -r -t --bypass-low-target-sdk-block build/目标.apk 2>&1 | tee -a "$LOG"
fi
say "== 触发 =="
adb shell am start -n com.helper.nova/com.nova.client.MainActivity 2>&1 | tee -a "$LOG"
sleep 30
adb shell ps -A 2>/dev/null | grep -iE 'nova|helper' | tee -a "$LOG"
say "== root / dump =="
adb root 2>&1 | tee -a "$LOG"; sleep 3; adb wait-for-device
PID=$(adb shell pidof com.helper.nova 2>/dev/null | tr -d '\r'); say "PID=$PID"
if [ -n "$PID" ]; then
  adb shell "cat /proc/$PID/maps" > build/vm/maps.txt 2>&1
  grep -iE 'libnova|libdanzai|libsecure|libapp|\.so' build/vm/maps.txt | tee -a "$LOG"
  python3 tools/dump_from_maps.py "$PID" build/vm/maps.txt build/vm/dumps 2>&1 | tee -a "$LOG"
  python3 tools/rebuild_elf.py 2>&1 | tee -a "$LOG"
fi
say "== Frida（可选）=="
if command -v frida >/dev/null 2>&1; then
  (timeout 40 frida -U -f com.helper.nova -l tools/frida_hook.js --no-pause > build/vm/frida.log 2>&1 || true) | tee -a "$LOG" &
fi
say "== 抓包 =="
adb shell "timeout 25 tcpdump -i any -s 0 -w /sdcard/nova.pcap host novaclient.net or host 72.249.206.178 or host 64.23.245.5 or host 70.39.205.92 or host 114514130.xyz" >/dev/null 2>&1 || true
adb pull /sdcard/nova.pcap build/vm/nova.pcap 2>/dev/null || true
kill $EPID 2>/dev/null || true
say "== 完成 =="; find build/vm build/result -type f | head -60 | tee -a "$LOG"
