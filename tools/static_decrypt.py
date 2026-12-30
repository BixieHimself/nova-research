#!/usr/bin/env python3
"""静态侧：定位加密段、尝试从 libsecure 常量推导密钥、尝试 XXTEA/AES/流加密还原。"""
import json,struct,collections,math,os,sys,itertools,re
from elftools.elf.elffile import ELFFile
OUT='build/static'; os.makedirs(OUT,exist_ok=True)
meta=json.load(open('build/extract/meta.json'))
def ent(b):
    if not b:return 0
    c=collections.Counter(b);n=len(b);return -sum(v/n*math.log2(v/n) for v in c.values())
report=[]
for fn in ['nova.so','danzai.so']:
    p='build/extract/'+fn; f=open(p,'rb'); e=ELFFile(f); b=f.read()
    segs=[(s.header.p_vaddr,s.header.p_offset,s.header.p_filesz,s.header.p_memsz,s.header.p_flags) for s in e.iter_segments() if s.header.p_type=='PT_LOAD']
    dyn={t.entry.d_tag:t.entry.d_val for s in e.iter_segments() if s.header.p_type=='PT_DYNAMIC' for t in s.iter_tags()}
    def v2o(v):
        for va,off,fsz,msz,fl in segs:
            if va<=v<va+fsz:return off+(v-va)
    info={'file':fn,'size':len(b),'entropy':round(ent(b),4),'segments':[dict(vaddr=hex(a),off=hex(o),filesz=hex(fs),memsz=hex(ms),flags=fl) for a,o,fs,ms,fl in segs],
          'DT_INIT':hex(dyn['DT_INIT']),'DT_INIT_off':hex(v2o(dyn['DT_INIT'])),'DT_INIT_ARRAY':hex(dyn['DT_INIT_ARRAY']),'DT_INIT_ARRAYSZ':hex(dyn['DT_INIT_ARRAYSZ'])}
    # 逐 64KB 熵
    info['entropy_map']=[{'off':hex(o),'e':round(ent(b[o:o+0x10000]),3)} for o in range(0,len(b),0x10000)]
    # 尝试：密文段起点为第一个 PT_LOAD(filesz 最大) 的 off
    big=max(segs,key=lambda x:x[2]); info['big_segment']={'off':hex(big[1]),'filesz':hex(big[2]),'vaddr':hex(big[0])}
    blob=b[big[1]:big[1]+big[2]]
    # 常见块加密：XXTEA（16B key, 4B word 块）、AES-ECB/CBC（16B）、流 XOR
    # 用「解密后 4KB 熵 < 7.2 或出现 AArch64 常见指令编码」当 oracle
    def looks_code(x):
        # AArch64 常见：0xd1/0x91 (add/sub imm), 0xa9 (stp), 0x17/0x14 (b/bl), 0xd5, 0xf8/0xb9 (ldr/str)
        w=struct.unpack('<%dI'%(len(x)//4),x[:len(x)//4*4])
        good=sum(1 for v in w if (v&0xff) in (0x91,0xd1,0xa9,0xa8,0x17,0x14,0x54,0xb9,0xf8,0xf9,0xd5,0x90,0x10,0x11,0xaa,0x8b,0xcb,0xeb,0x72,0x35))
        return good/max(1,len(w))
    # 从 libsecure.so 与 APK 各处收集 16B/32B 常量当候选密钥
    cands=[]
    for src in ['libsecure.so','libapp.so','libnova_cache_loader.so']:
        d=open('build/extract/'+src,'rb').read()
        for o in range(0,len(d)-16,4):
            k=d[o:o+16]
            if ent(k)>3.0: cands.append((src+':'+hex(o),k))
    # 限量：优先 .rodata/文本附近
    cands=cands[:200000]
    info['key_candidates']=len(cands)
    best=[]
    sample=blob[:0x10000:0x1000] # 取若干块
    # 流 XOR 单字节/4字节 key 快速扫
    for klen in [1,4,8,16]:
        for src,base in cands[:4000]:
            key=base[:klen]
            out=bytes(blob[i]^key[i%klen] for i in range(0,min(len(blob),0x4000)))
            sc=looks_code(out); ee=ent(out)
            if sc>0.25 or ee<6.5: best.append(('xor%d'%klen,src,key.hex(),round(sc,3),round(ee,3)))
    info['xor_hits']=best[:20]
    report.append(info)
    print(fn,'entropy',info['entropy'],'big',info['big_segment'],'xor_hits',len(best))
json.dump(report,open(OUT+'/segments.json','w'),indent=2)
print('written',OUT+'/segments.json')
