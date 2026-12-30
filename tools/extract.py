#!/usr/bin/env python3
"""把 APK 里的关键 ELF/配置抽出来，供解密与 VM 研究使用。"""
import zipfile,os,hashlib,json
os.makedirs('build/extract',exist_ok=True)
z=zipfile.ZipFile('build/目标.apk')
want={
 'assets/baselines/nova.bin':'nova.so',
 'assets/baselines/danzai.bin':'danzai.so',
 'assets/nova/libnova.so.bin':'libnova_cache_loader.so',
 'assets/nova/libshadowhook_nothing.so.bin':'libshadowhook_nothing.so',
 'lib/arm64-v8a/libsecure.so':'libsecure.so',
 'lib/arm64-v8a/libapp.so':'libapp.so',
 'assets/baselines/manifest.json':'baselines_manifest.json',
 'res/8G.xml':'network_security_config.xml',
 'AndroidManifest.xml':'AndroidManifest.bin',
}
meta={}
for src,dst in want.items():
    d=z.read(src); open('build/extract/'+dst,'wb').write(d)
    meta[dst]={'src':src,'size':len(d),'sha256':hashlib.sha256(d).hexdigest()}
    print('%s %d sha256=%s'%(dst,len(d),meta[dst]['sha256'][:16]))
json.dump(meta,open('build/extract/meta.json','w'),indent=2)
