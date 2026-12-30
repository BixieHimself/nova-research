#!/usr/bin/env python3
"""从 /proc/PID/mem 按 maps 区间 dump 解密后的 so 映射，并重建可分析 ELF 片段。"""
import sys,os,re,subprocess
pid,mapsf,outdir=sys.argv[1],sys.argv[2],sys.argv[3]
os.makedirs(outdir,exist_ok=True)
lines=open(mapsf,errors='replace').read().splitlines()
sel=[]
for l in lines:
    m=re.match(r'([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)\s+\S+\s+\S+\s*(.*)',l)
    if not m:continue
    a,b,perm,off,path=int(m.group(1),16),int(m.group(2),16),m.group(3),int(m.group(4),16),m.group(6)
    if re.search(r'lib(?:nova|danzai|secure|app)|libnova_cache_loader|\.so',path,re.I):
        sel.append((a,b,perm,off,path))
print('selected %d map entries'%len(sel))
# 用 adb shell dd 直接从 /proc/PID/mem 读（root 下可行）
for a,b,perm,off,path in sel:
    if b-a>64*1024*1024:continue
    fn=os.path.join(outdir,'%08x_%08x_%s.bin'%(a,b,os.path.basename(path).replace('/','_')))
    cmd="adb shell \"dd if=/proc/%s/mem bs=4096 skip=%d count=%d of=/sdcard/_dump.bin 2>/dev/null\""%(pid,a//4096,(b-a+4095)//4096)
    r=subprocess.run(cmd,shell=True,capture_output=True,text=True)
    if r.returncode==0:
        r2=subprocess.run("adb pull /sdcard/_dump.bin %s"%fn,shell=True,capture_output=True,text=True)
        if os.path.exists(fn) and os.path.getsize(fn)>0:
            print('  dumped',fn,os.path.getsize(fn),'bytes',perm,path,'mapoff',hex(off))
