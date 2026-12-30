#!/usr/bin/env python3
"""反汇编 libsecure 导出加密函数，提取硬编码常量/密钥/算法参数。"""
import os,re,struct,json
from elftools.elf.elffile import ELFFile
from capstone import *
p='build/extract/libsecure.so'; f=open(p,'rb'); e=ELFFile(f); b=f.read()
syms={}
for s in e.get_section_by_name('.dynsym').iter_symbols():
    if s.name and s['st_value']: syms[s['st_value']]=s.name
text=e.get_section_by_name('.text'); code=text.data(); base=text['sh_addr']; fsize=text['sh_size']
ro=e.get_section_by_name('.rodata'); rodata=ro.data(); robase=ro['sh_addr']
md=Cs(CS_ARCH_ARM64,CS_MODE_LITTLE_ENDIAN); md.detail=True
targets=[a for a,n in syms.items() if n.startswith('secure_') or 'compute_sign' in n or 'xxtea' in n or 'device_fingerprint' in n or 't_transform' in n]
out=[]
for a in sorted(targets):
    if not (base<=a<base+fsize):continue
    off=a-base; ins=list(md.disasm(code[off:off+0x3000],a))
    # 截到第一条 ret / b 到函数外
    body=[]
    for i in ins:
        body.append('0x%x %s %s'%(i.address,i.mnemonic,i.op_str))
        if i.mnemonic=='ret':break
    # 收集 adrp/add 指向的 rodata 地址，取字符串
    strs=[]
    for i in ins[:200]:
        if i.mnemonic in ('adrp','adr') and i.operands:
            pass
    out.append({'name':syms[a],'addr':hex(a),'ins':body})
    print('\n===',syms[a],hex(a),'===')
    for l in body[:60]:print('  ',l)
open('build/static/libsecure_disasm.json','w').write(json.dumps(out,indent=2))
