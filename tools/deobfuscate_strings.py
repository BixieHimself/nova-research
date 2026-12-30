#!/usr/bin/env python3
"""复现 com/helper/cuteui/* 的 a(I,[C) 字符串解密，批量还原 dex 层加密常量。"""
import re,json,os,warnings,logging
warnings.filterwarnings('ignore'); logging.disable(logging.CRITICAL)
from androguard.core.dex import DEX
OUT='build/static'; os.makedirs(OUT,exist_ok=True)
KEY=[90,84,49,60,73,34,101]
def dec(s,k):
    return ''.join(chr(ord(c)^(KEY[i%7]^k)) for i,c in enumerate(s))
def printable(s):
    return sum(1 for c in s if 32<=ord(c)<127 or c in '\n\r\t')/max(1,len(s))
# 从所有 dex 里收集 const-string 原始值（含控制字符）
d=DEX(open('/data/workspace/目标逆向/dex/classes3.dex','rb').read())
# 取 <clinit> 的指令流，提取 const-string 输出
cl=None
for c in d.get_classes():
    if c.get_name()=='Lcom/helper/cuteui/NovaLibraryUpdate;':
        for m in c.get_methods():
            if m.get_name()=='<clinit>':cl=m
raws=[]
for i in cl.get_instructions():
    if i.get_name()=='const-string':
        o=i.get_output()
        m=re.search(r'const-string\s+\w+,\s*"(.*)"',o,re.S)
        if m:raws.append(m.group(1))
        else:
            # 回退：取引号后全部
            p=o.find('"');raws.append(o[p+1:].rstrip('"') if p>=0 else '')
print('提取 const-string 数',len(raws))
res=[]
for idx,s in enumerate(raws):
    best=None
    for k in range(0,256):
        p=dec(s,k); sc=printable(p)
        if sc>0.92 and (best is None or sc>best[0]):best=(sc,k,p)
    if best:res.append({'idx':idx,'raw_len':len(s),'key':best[1],'score':round(best[0],3),'plain':best[2]})
    else:res.append({'idx':idx,'raw_len':len(s),'key':None,'plain':'<no-printable-solution>'})
print('\n=== 还原结果 ===')
for r in res:print('  [%02d] key=%-4s %s'%(r['idx'],r['key'],repr(r['plain'])[:300]))
json.dump(res,open(OUT+'/dex_strings_decrypted.json','w'),indent=2)
print('\nwritten',OUT+'/dex_strings_decrypted.json')
