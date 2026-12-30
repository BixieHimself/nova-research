#!/usr/bin/env python3
"""对爆破命中做交叉验证：真密钥应在多个函数起点同时产出合法 AArch64 指令流。"""
import struct,collections,math,json
from Crypto.Cipher import AES
OUT='build/static'
OPS={0x91,0xd1,0xa9,0xa8,0x17,0x14,0x54,0xb9,0xf8,0xf9,0xd5,0x90,0x10,0x11,0xaa,0x8b,0xcb,0xeb,0x72,0x35,0xb4,0xb5,0x34,0x36,0x2a,0x4b,0x9a,0x9b,0x38,0x39,0x52,0x53,0x1f,0xd0,0xf0,0xb8,0x79,0x78,0x2d,0x0b}
def cs(x):
    w=struct.unpack('<%dI'%(len(x)//4),x[:len(x)//4*4])
    return sum(1 for v in w if (v&0xff) in OPS)/max(1,len(w))
keys=[]
for s,lim,step in [('libsecure.so',0x80000,4),('libnova_cache_loader.so',0x10000,4),('libapp.so',0x80000,4)]:
    d=open('build/extract/'+s,'rb').read()[:lim]
    for o in range(0,len(d)-16,step):
        k=d[o:o+16]
        if len(set(k))>=8:keys.append(k)
keys=list(dict.fromkeys(keys))[:60000]
DATA=[('nova.so',0x390,[('JNI_OnLoad',0x12a3f0c)]),
 ('danzai.so',0x390,[('danzai_command',0x18aede0),('danzai_ready',0x18aea60),('danzai_exec',0x18aeac8),
   ('danzai_module_toggle',0x18aec80),('danzai_module_list',0x18aef84),('danzai_eval',0x18aeb54),
   ('danzai_entry',0x1953fb4),('Java_nova_danzai_Boot_nativeBindUi',0x18c0dc4),('JNI_OnLoad',0x18c0e00)])]
out={}
for fn,base,funcs in DATA:
    b=open('build/extract/'+fn,'rb').read()
    offs=[base+a for _,a in funcs]
    # 每处取 256B 密文（AES 需 16 倍数），拼成一次 decrypt
    BLK=256
    cts=[b[o:o+BLK] for o in offs]
    blob=b''.join(cts)
    best=[]; passed=[]
    for k in keys:
        c=AES.new(k,AES.MODE_ECB); pt=c.decrypt(blob)
        scores=[cs(pt[i*BLK:(i+1)*BLK]) for i in range(len(offs))]
        # 真密钥期望：多处同时高；随机基线约 0.156
        mean=sum(scores)/len(scores)
        best.append((mean,k.hex(),scores))
        if len(offs)>=3 and mean>0.45 and sum(1 for s in scores if s>0.5)>=3:
            passed.append({'key':k.hex(),'mean':round(mean,3),'scores':[round(s,3) for s in scores]})
    best.sort(reverse=True)
    print('\n========',fn,'========')
    print(' 随机基线 code_score≈0.156；最佳 5 个候选:')
    for m,k,s in best[:5]:print('   mean=%.3f key=%s scores=%s'%(m,k,[round(x,3) for x in s]))
    print(' 通过交叉验证（mean>0.45 且 >=3 处 >0.5）:',len(passed))
    for p in passed[:5]:print('   ',p)
    out[fn]={'best':[{'mean':round(m,3),'key':k,'scores':[round(x,3) for x in s]} for m,k,s in best[:10]],
             'passed':passed[:20],'passed_total':len(passed),'random_baseline':0.156}
json.dump(out,open(OUT+'/cross_validate.json','w'),indent=2)
print('\nwritten',OUT+'/cross_validate.json')
