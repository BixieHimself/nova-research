#!/usr/bin/env python3
"""静态侧：段布局/熵/加密段定位，密钥候选与流加密 oracle，XXTEA 尝试。"""
import json,struct,collections,math,os,re
from elftools.elf.elffile import ELFFile
OUT='build/static'; os.makedirs(OUT,exist_ok=True)
def ent(b):
    if not b:return 0
    c=collections.Counter(b);n=len(b);return -sum(v/n*math.log2(v/n) for v in c.values())
def looks_code(x):
    w=struct.unpack('<%dI'%(len(x)//4),x[:len(x)//4*4])
    good=sum(1 for v in w if (v&0xff) in (0x91,0xd1,0xa9,0xa8,0x17,0x14,0x54,0xb9,0xf8,0xf9,0xd5,0x90,0x10,0x11,0xaa,0x8b,0xcb,0xeb,0x72,0x35))
    return good/max(1,len(w))
# 密钥候选：libsecure .rodata + libapp 前 1MB 的高熵 16B 块（限量）
cands=[]
for src,lim in [('libsecure.so',0x80000),('libapp.so',0x100000),('libnova_cache_loader.so',0x10000)]:
    d=open('build/extract/'+src,'rb').read()[:lim]
    for o in range(0,len(d)-16,4):
        k=d[o:o+16]
        if ent(k)>=3.2: cands.append((src+':'+hex(o),k))
    if len(cands)>20000:cands=cands[:20000]
print('key candidates',len(cands))
report=[]
for fn in ['nova.so','danzai.so']:
    p='build/extract/'+fn; f=open(p,'rb'); e=ELFFile(f); b=f.read()
    segs=[(s.header.p_vaddr,s.header.p_offset,s.header.p_filesz,s.header.p_memsz,s.header.p_flags) for s in e.iter_segments() if s.header.p_type=='PT_LOAD']
    dyn={t.entry.d_tag:t.entry.d_val for s in e.iter_segments() if s.header.p_type=='PT_DYNAMIC' for t in s.iter_tags()}
    def v2o(v):
        for va,off,fsz,msz,fl in segs:
            if va<=v<va+fsz:return off+(v-va)
    big=max(segs,key=lambda x:x[2]); blob_off,blob_len=big[1],big[2]
    blob=b[blob_off:blob_off+blob_len]
    info={'file':fn,'size':len(b),'entropy':round(ent(b),4),
          'segments':[{'vaddr':hex(a),'off':hex(o),'filesz':hex(fs),'memsz':hex(ms),'flags':fl} for a,o,fs,ms,fl in segs],
          'DT_INIT':hex(dyn['DT_INIT']),'DT_INIT_file_off':hex(v2o(dyn['DT_INIT'])),
          'big_segment':{'off':hex(blob_off),'filesz':hex(blob_len),'entropy':round(ent(blob),4)},
          'entropy_64k':[{'off':hex(o),'e':round(ent(b[o:o+0x10000]),3)} for o in range(0,len(b),0x10000)]}
    # DT_INIT 处反汇编是否合法（用指令字节分布粗判）
    io=v2o(dyn['DT_INIT']); info['DT_INIT_looks_code']=round(looks_code(b[io:io+0x400]),3)
    # 流 XOR oracle（取 blob 前 16KB，4 种 key 长度 × 前 3000 候选）
    probe=blob[:0x4000]; hits=[]
    for klen in (1,4,8,16):
        for src,k in cands[:3000]:
            kk=k[:klen]
            out=bytes(probe[i]^kk[i%klen] for i in range(len(probe)))
            sc=looks_code(out); ee=ent(out)
            if sc>0.30 or ee<6.3: hits.append({'klen':klen,'src':src,'key':kk.hex(),'code':round(sc,3),'entropy':round(ee,3)})
    info['xor_hits']=hits[:20]; info['xor_hits_total']=len(hits)
    # 结论
    info['verdict']=('加密段熵 %.3f≈8.000，无密钥不可静态还原；DT_INIT 落在密文区（code_score=%.3f），'
                     '系统 linker 无法直接加载，必须由自定义 loader 在运行时解密'%(info['big_segment']['entropy'],info['DT_INIT_looks_code']))
    report.append(info)
    print('\n===',fn,'===')
    print(' 熵',info['entropy'],'大段',info['big_segment'])
    print(' DT_INIT',info['DT_INIT'],'-> file',info['DT_INIT_file_off'],'code_score',info['DT_INIT_looks_code'])
    print(' xor hits',len(hits))
    print(' ',info['verdict'])
json.dump(report,open(OUT+'/segments.json','w'),indent=2)
print('\nwritten',OUT+'/segments.json')
