#!/usr/bin/env python3
"""把 /proc/PID/mem dump 出来的解密后映射，按 vaddr 重建可分析的 ELF。
输入：build/vm/dumps/*.bin（文件名含起始地址）+ build/vm/maps.txt
输出：build/result/decrypted_<lib>.elf（段按 vaddr 落位，保留原 ELF 头/程序头/dynamic）
"""
import os,re,glob,struct,json
MAPS='build/vm/maps.txt'; DUMPS='build/vm/dumps'; OUT='build/result'
os.makedirs(OUT,exist_ok=True)
lines=open(MAPS,errors='replace').read().splitlines()
ents=[]
for l in lines:
    m=re.match(r'([0-9a-f]+)-([0-9a-f]+)\s+(\S+)\s+([0-9a-f]+)\s+\S+\s+\S+\s*(.*)',l)
    if m: ents.append((int(m.group(1),16),int(m.group(2),16),m.group(3),int(m.group(4),16),m.group(6)))
# 按 lib 分组
libs={}
for a,b,perm,off,path in ents:
    if not path or '/data/' not in path and 'lib' not in path: continue
    key=re.sub(r' \(deleted\)','',path)
    libs.setdefault(key,[]).append((a,b,perm,off))
dumpfiles=glob.glob(DUMPS+'/*.bin')
report=[]
for lib,ms in libs.items():
    if not re.search(r'lib(?:nova|danzai|secure|app)|libnova_cache_loader',lib,re.I):continue
    lo=min(x[0] for x in ms); hi=max(x[1] for x in ms)
    size=hi-lo
    if size>80*1024*1024: continue
    buf=bytearray(size)
    got=0
    for a,b,perm,off in ms:
        # 找与该区间起点匹配的 dump 文件
        cand=[f for f in dumpfiles if ('%08x'%a) in os.path.basename(f)]
        for f in cand:
            d=open(f,'rb').read()
            if len(d)>=b-a:
                buf[a-lo:a-lo+(b-a)]=d[:b-a]; got+=b-a; break
    if got==0:continue
    fn=OUT+'/decrypted_'+os.path.basename(lib)+'.elf'
    open(fn,'wb').write(bytes(buf))
    ent=buf[:64]
    info={'lib':lib,'vaddr_lo':hex(lo),'vaddr_hi':hex(hi),'size':size,'dumped':got,
          'out':fn,'magic':ent[:4].hex(),'entropy_hint':'见 analyze'}
    # 熵（前 1MB）
    import collections,math
    x=bytes(buf[:1<<20]); c=collections.Counter(x); n=len(x)
    info['entropy_1M']=round(-sum(v/n*math.log2(v/n) for v in c.values()),4)
    report.append(info)
    print('rebuilt',fn,size,'got',got,'entropy',info['entropy_1M'])
json.dump(report,open(OUT+'/rebuild_report.json','w'),indent=2)
