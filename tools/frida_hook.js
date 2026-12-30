// Frida 17 兼容：记录解密/加载行为
const hits = [];
function log(s){ console.log('[NOVA] '+s); hits.push(s); }
const dlopen = Module.findExportByName(null,'dlopen');
const android_dlopen = Module.findExportByName(null,'android_dlopen_ext');
Interceptor.attach(dlopen,{onEnter(a){this.p=a[0].readCString();},onLeave(r){log('dlopen '+this.p+' -> '+r);}});
if(android_dlopen) Interceptor.attach(android_dlopen,{onEnter(a){this.p=a[0].readCString();},onLeave(r){log('android_dlopen_ext '+this.p+' -> '+r);}});
const mp=Module.findExportByName(null,'mprotect');
if(mp) Interceptor.attach(mp,{onEnter(a){log('mprotect '+a[0]+' len='+a[1]+' prot='+a[2]);}});
const pt=Module.findExportByName(null,'ptrace');
if(pt) Interceptor.attach(pt,{onEnter(a){log('ptrace req='+a[0]);}});
const openat=Module.findExportByName(null,'openat');
if(openat) Interceptor.attach(openat,{onEnter(a){try{const p=a[1].readCString();if(p&&/nova|danzai|cache|\.so|\.bin/.test(p))log('openat '+p);}catch(e){}}});
rpc.exports = {hits:()=>hits};
