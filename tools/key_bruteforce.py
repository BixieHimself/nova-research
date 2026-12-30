#!/usr/bin/env python3
"""本地已知明文/统计 oracle 爆破（受控规模）：AES-ECB、XXTEA、XOR16。"""
import os,struct,collections,math,json
from Crypto.Cipher import AES
OUT='build/static'; os.makedirs(OUT,exist_ok=True)
keys=[]
for s,lim,step in [('libsecure.so',0x80000,4),('libnova_cache_loader.so',0x10000,4),('libapp.so',0x80000,4)]:
    d=open('build/extract/'+s,'rb').read()[:lim]
    for o in range(0,len(d)-16,step):
        k=d[o:o+16]
        if len(set(k))>=8: keys.append(k)
keys=list(dict.fromkeys(keys))[:60000]
print('候选密钥',len(keys),flush=True)
OPS={0x91,0xd1,0xa9,0xa8,0x17,0x14,0x54,0xb9,0xf8,0xf9,0xd5,0x90,0x10,0x11,0xaa,0x8b,0xcb,0xeb,0x72,0x35,0xb4,0xb5,0x34,0x36,0x2a,0x4b,0x9a,0x9b,0x38,0x39,0x52,0x53,0x1f,0xd0,0xf0,0xb8,0x79,0x78,0x2d,0x0b}
def cs(x):
    w=struct.unpack('<%dI'%(len(x)//4),x[:len(x)//4*4])
    return sum(1 for v in w if (v&0xff) in OPS)/max(1,len(w))
def ent(x):
    c=collections.Counter(x);n=len(x);return -sum(v/n*math.log2(v/n) for v in c.values())
def xxtea_dec(v,k,n=4):
    DELTA=0x9E3779B9; rounds=6+52//n; s=0
    for _ in range(rounds):s=(s+DELTA)&0xffffffff
    for _ in range(rounds):
        e=(s>>2)&3
        for p in range(n-1,0,-1):
            z=v[p-1]; mx=(((z>>5)^(y<<2) if False else 0))
            # 内联完整式
            mx=(((z>>5)^(v[p]<<2 if False else 0)))
            y=v[p]; z=v[p-1]
            mx=(((z>>5)^(y<<2))+((y>>3)^(z<<4)))^((s^y)+(k[(p&3)^e]^z))
            v[p]=(v[p]-mx)&0xffffffff
        y=v[0]; z=v[n-1]
        mx=(((z>>5)^(y<<2))+((y>>3)^(z<<4)))^((s^y)+(k[(0&3)^e]^z))
        v[0]=(v[0]-mx)&0xffffffff
        s=(s-DELTA)&0xffffffff
    return v
report={}
DATA=[('nova.so',0x390,[('JNI_OnLoad',0x12a3f0c,328)]),
 ('danzai.so',0x390,[('danzai_command',0x18aede0,420),('danzai_ready',0x18aea60,104),('danzai_exec',0x18aeac8,140),
   ('danzai_module_toggle',0x18aec80,272),('danzai_module_list',0x18aef84,392),('danzai_eval',0x18aeb54,300),
   ('danzai_entry',0x1953fb4,156),('Java_nova_danzai_Boot_nativeBindUi',0x18c0dc4,60),('JNI_OnLoad',0x18c0e00,28)])]
for fn,base,funcs in DATA:
    b=open('build/extract/'+fn,'rb').read()
    probes=[(nm,base+addr,b[base+addr:base+addr+16]) for nm,addr,sz in funcs if base+addr+16<=len(b)]
    print('\n========',fn,'探针',len(probes),'基线cs',[round(cs(c),3) for _,_,c in probes],flush=True)
    blob=b''.join(c for _,_,c in probes); nblk=len(blob)//16
    hits={'AES-ECB':[],'XOR16':[],'XXTEA':[]}
    for idx,k in enumerate(keys):
        c=AES.new(k,AES.MODE_ECB); pt=c.decrypt(blob)
        for j in range(nblk):
            x=pt[j*16:j*16+16]; sc=cs(x)
            if sc>=0.75: hits['AES-ECB'].append({'fn':probes[j][0],'off':hex(probes[j][1]),'key':k.hex(),'cs':round(sc,3),'pt':x.hex()})
        for j,(nm,o,ct) in enumerate(probes):
            x=bytes(a^b for a,b in zip(ct,k)); sc=cs(x)
            if sc>=0.75: hits['XOR16'].append({'fn':nm,'off':hex(o),'key':k.hex(),'cs':round(sc,3),'pt':x.hex()})
        if idx<8000:
            kk=struct.unpack('<4I',k)
            for j,(nm,o,ct) in enumerate(probes[:3]):
                v=list(struct.unpack('<4I',ct)); x=struct.pack('<4I',*xxtea_dec(v,kk,4)); sc=cs(x)
                if sc>=0.75: hits['XXTEA'].append({'fn':nm,'off':hex(o),'key':k.hex(),'cs':round(sc,3),'pt':x.hex()})
        if idx%20000==0 and idx: print('  ...',idx,'/',len(keys),'hits',{a:len(v) for a,v in hits.items()},flush=True)
    print(' 结果',{a:len(v) for a,v in hits.items()},flush=True)
    report[fn]={a:v[:20] for a,v in hits.items()}
    report[fn]['totals']={a:len(v) for a,v in hits.items()}
    report[fn]['baseline']=[round(cs(c),3) for _,_,c in probes]
json.dump(report,open(OUT+'/key_bruteforce.json','w'),indent=2)
print('\nwritten',OUT+'/key_bruteforce.json')
