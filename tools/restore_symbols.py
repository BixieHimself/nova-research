#!/usr/bin/env python3
"""本地静态还原：剥了 section header 的 ELF，用 DT_* 直接重建 dynsym / rela / gnu_hash。"""
import struct,json,os
from elftools.elf.elffile import ELFFile
OUT='build/static'; os.makedirs(OUT,exist_ok=True)
def parse(fn):
    f=open('build/extract/'+fn,'rb'); e=ELFFile(f); b=f.read()
    segs=[(s.header.p_vaddr,s.header.p_offset,s.header.p_filesz,s.header.p_memsz) for s in e.iter_segments() if s.header.p_type=='PT_LOAD']
    dyn={t.entry.d_tag:t.entry.d_val for s in e.iter_segments() if s.header.p_type=='PT_DYNAMIC' for t in s.iter_tags()}
    def v2o(v):
        for va,off,fsz,msz in segs:
            if va<=v<va+fsz:return off+(v-va)
        return None
    res={'file':fn,'DT':{k:(hex(v) if isinstance(v,int) else str(v)) for k,v in dyn.items()},
         'v2o':{k:(hex(v2o(v)) if v2o(v) is not None else None) for k,v in dyn.items() if isinstance(v,int)}}
    # dynsym：用 gnu_hash 推导符号数，或直接读到 strtab 起点
    symtab_v=dyn['DT_SYMTAB']; strtab_v=dyn['DT_STRTAB']; syment=dyn['DT_SYMENT']
    symtab_o=v2o(symtab_v); strtab_o=v2o(strtab_v); strsz=dyn['DT_STRSZ']
    nsym=(strtab_o-symtab_o)//syment if symtab_o and strtab_o else 0
    strs=b[strtab_o:strtab_o+strsz]
    def s(off):
        z=strs.find(b'\0',off); return strs[off:z if z>=0 else len(strs)].decode('latin1','replace')
    syms=[]
    for i in range(nsym):
        o=symtab_o+i*syment
        st_name,st_info,st_other,st_shndx,st_value,st_size=struct.unpack_from('<IBBHQQ',b,o)
        syms.append({'idx':i,'name':s(st_name),'info':hex(st_info),'shndx':st_shndx,'value':hex(st_value),'size':st_size,
                     'bind':st_info>>4,'type':st_info&0xf})
    res['nsym']=nsym; res['symbols']=syms
    exports=[x for x in syms if x['value']!='0x0' or (x['shndx']!=0 and x['name'])]
    res['exports']=[x for x in syms if x['shndx']!=0 and x['name'] and x['bind'] in (1,2)]
    res['imports']=[x['name'] for x in syms if x['shndx']==0 and x['name']]
    # rela.plt + rela.dyn
    for tag,sz_tag,label in [('DT_JMPREL','DT_PLTRELSZ','rela_plt'),('DT_RELA','DT_RELASZ','rela_dyn')]:
        v=dyn.get(tag); sz=dyn.get(sz_tag,0)
        if not v or v2o(v) is None: continue
        o=v2o(v); arr=[]
        for j in range(sz//24):
            r_off,r_info,r_add=struct.unpack_from('<QQq',b,o+j*24)
            si=r_info>>32; rt=r_info&0xffffffff
            nm=syms[si]['name'] if si<len(syms) else '?'
            arr.append({'offset':hex(r_off),'type':rt,'sym':nm,'addend':r_add})
        res[label]=arr
    return res
allr={}
for fn in ['nova.so','danzai.so']:
    r=parse(fn); allr[fn]=r
    print('\n================',fn,'================')
    print('nsym',r['nsym'],'imports',len(r['imports']),'exports',len(r['exports']))
    print('SYMTAB',r['v2o'].get('DT_SYMTAB'),'STRTAB',r['v2o'].get('DT_STRTAB'))
    print('--- 导出符号（ defined, GLOBAL/WEAK ）---')
    for x in r['exports']: print('  %-42s value=%-14s size=%-8d bind=%d type=%d'%(x['name'],x['value'],x['size'],x['bind'],x['type']))
    print('--- rela.plt 条目 %d ---'%len(r.get('rela_plt',[])))
    for x in r.get('rela_plt',[])[:25]: print('  ',x)
    print('--- rela.dyn 条目 %d ---'%len(r.get('rela_dyn',[])))
    for x in r.get('rela_dyn',[])[:15]: print('  ',x)
json.dump(allr,open(OUT+'/restored_symbols.json','w'),indent=2)
print('\nwritten',OUT+'/restored_symbols.json')
