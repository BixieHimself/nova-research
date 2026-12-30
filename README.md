# nova-research

NovaClient 2.8.1（`com.helper.nova`）专属研究台。

## 目标
1. 还原 `assets/baselines/nova.bin` / `danzai.bin` 两份 ~29MB 加密 arm64 ELF 的明文
2. 还原 `/v1/secure/handshake` 与 `/v1/client/so-update` 的加密信封
3. 在可控 Android 虚拟机里跑样本，dump 自解密后的 native 内存、抓包

## 用法
Actions → `android-vm` → Run workflow
- `mode=static`：只跑静态段分析 + libsecure 反汇编
- `mode=vm`：只跑 AVD 动态研究
- `mode=all`：两者

## 结构
- `sample/` 两个分片（`assemble.sh` 拼成 `build/目标.apk`）
- `tools/extract.py` 抽出 8 个关键 ELF/配置
- `tools/static_decrypt.py` 段布局/熵/密钥候选/流加密爆破
- `tools/libsecure_keys.py` 反汇编 `secure_*` 系列找密钥与算法参数
- `tools/vm_dump.sh` AVD(API28 x86_64, KVM) → 装包 → root → `/proc/PID/mem` dump → tcpdump
- `tools/dump_from_maps.py` 按 maps 区间落盘
- `tools/frida_hook.js` Frida 17 兼容的 dlopen/mprotect/ptrace/openat 记录

## 已知静态事实
- 两份 ELF 的 PT_LOAD 与文件布局错位，DT_INIT 落在密文区（`nova 0x12cdf14` / `danzai` 对应偏移），系统 linker 无法直接加载
- 全部 section 头剥到 4 个；`.dynstr`/`.dynamic`/`.shstrtab` 明文，其余 ~26MB 为加密 blob
- `libnova_cache_loader.so`（8.6KB）通过 JNI 反射 `NovaLibraryUpdate.prepare` 部署/回滚 cache 里的 so
- `libsecure.so` 导出 `secure_handshake_payload` 等，内部 XXTEA / 魔改 MD5 / SHA256 / 请求签名
