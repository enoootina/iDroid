#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable CI only. No account data, no keyboard input, no saved screen images."""
import http.server, threading, plistlib
import os, pathlib, signal, socket, subprocess, sys, time, shutil, re, stat
WS = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(WS/'tools'))
import panel

def words(frame,mode):
    w,h,seq,pix=frame
    assert 0 < w*h <= 12000000 and len(pix)==4*w*h
    rgb=bytearray(w*h*3)
    for i in range(3): rgb[i::3]=pix[i::4]
    data=f'P6\n{w} {h}\n255\n'.encode()+rgb
    o=subprocess.run(['tesseract','stdin','stdout','--psm',str(mode),'tsv'],input=data,
                     capture_output=True,timeout=22,check=True)
    entries=[]
    for line in o.stdout.decode(errors='replace').splitlines()[1:]:
        v=line.split('\t',11)
        if len(v)!=12 or v[0]!='5' or float(v[10])<20: continue
        x,y,a,b=map(int,v[6:10])
        token=re.sub('[^a-z0-9]','',v[-1].lower())
        if token:entries.append((token,(x+a/2)/w,(y+b/2)/h))
    return entries

def identify(entries):
    allowed=set('local test render ready icloud icloudcom sign in safari apple account email phone number password continue settings apps private address search example examplecom domain documentation learn more download unsupported javascript disabled privacy enabled cookies blocked offline connection internet securely page safari sign signin cancel next later suggestions contacts photos maps mail notes weather clock reminders start use browser terms open not now new verification internet page server cannot unable error failed connect reload create default setup'.split())
    tags={x[0] for x in entries}&allowed
    button=None
    for a,x,y in entries:
        if a=='signin' and .27<y<.85 and abs(x-.5)<.10:button=(x,y)
    for (a,x,y),(b,u,v) in zip(entries,entries[1:]):
        if a=='sign' and b=='in' and abs(y-v)<.015 and 0<u-x<.17 and .27<y<.85 and abs((x+u)/2-.5)<.12:
            button=((x+u)/2,(y+v)/2)
    field=('email' in tags and ('phone' in tags or 'account' in tags) and ('apple' in tags or 'icloud' in tags or 'icloudcom' in tags))
    return tags,button,field

def body(frame):
    w,h,seq,pix=frame
    # Ignore system bars and the address field. Keep only the centre area in memory.
    top=int(h*.19); bottom=int(h*.79)
    crop=pix[top*w*4:bottom*w*4]
    samples=crop[0::76]+crop[1::76]+crop[2::76]
    from collections import Counter
    common=Counter(samples).most_common(1)[0]
    return (w,bottom-top,seq,crop),(common[0],round(common[1]/len(samples),3),len(set(samples)))

def summary(path):
    counts={}
    for line in path.open('rb'):
        event=re.search(rb'AUTH_TRACE role=(safari|webkit-content|webkit-gpu|webkit-networking|auth-services|browserkit|webkit-enhanced) .*stage=(start|exit|connect|signature-error|socket-error) .*status=([0-9]+)',line)
        if event:
            k=':'.join(t.decode() for t in event.groups())
            counts[k]=counts.get(k,0)+1
        opt=re.search(rb'AUTH_TRACE role=(webkit-networking|safari) .*stage=socket-error code=(\d+) status=(\d+) detail=(-?\d+) target=(setsockopt|getsockopt|none) ',line)
        if opt:
            k=':'.join(t.decode() for t in opt.groups())
            if k in counts or len(counts)<100:counts[k]=counts.get(k,0)+1
        sig=re.search(rb'com.apple.WebKit.(WebContent|GPU|Networking).*host signal (\d+)',line)
        if sig:
            k='signal:'+sig[1].decode()+':'+sig[2].decode()
            counts[k]=counts.get(k,0)+1
        if b'jetsam:' in line and b'WebKit' in line:counts['web_jetsam']=counts.get('web_jetsam',0)+1
    return counts

class Control(http.server.BaseHTTPRequestHandler):
    # Synthetic page only. Do not retain headers, remote addresses or unknown paths.
    page=b"""<!doctype html><meta name="viewport" content="width=device-width, initial-scale=1">
    <style>body{margin:0;background:#26b59c;color:black;text-align:center;font:700 40px sans-serif}
    section{margin-top:24vh;background:#ffd342;padding:32px 0}</style>
    <section>LOCAL TEST<br>RENDER READY</section><img src="/pixel" alt="">
    <script>
    function eventAt(x){fetch('/'+x,{cache:'no-store'}).catch(()=>{});}
    function tapped(){eventAt('tap');document.body.style.background='#9c1724'}
    document.addEventListener('click',tapped,{once:true});
    eventAt(window.isSecureContext?'secure':'insecure');
    if(window.PublicKeyCredential && PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable){
      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable().then(
        ok=>eventAt(ok?'platform':'no-platform'),()=>eventAt('platform-error'));
    }else eventAt('no-api');
    if(window.crypto && crypto.subtle){
      crypto.subtle.digest('SHA-256',new Uint8Array([1,2,3])).then(
        d=>eventAt(d.byteLength===32?'digest':'bad-digest'),()=>eventAt('digest-error'));
    }
    eventAt('js');eventAt(document.hidden?'hidden':'visible');
    document.addEventListener('visibilitychange',()=>eventAt(document.hidden?'hidden':'visible'));
    requestAnimationFrame(()=>eventAt('raf'));
    window.addEventListener('load',()=>eventAt('load'));
    setTimeout(()=>eventAt('timer'),1600);
    </script>"""
    def log_message(self,*args):pass
    def do_GET(self):
        if self.path not in ('/','/pixel','/js','/load','/timer','/raf','/hidden','/visible','/tap','/secure','/insecure','/platform','/no-platform','/platform-error','/no-api','/digest','/bad-digest','/digest-error'):
            self.send_response(404);self.end_headers();return
        self.server.signals.add(self.path)
        print('CONTROL_EVENT',self.path,flush=True)
        self.send_response(200 if self.path=='/' else 204)
        self.send_header('Cache-Control','no-store')
        if self.path=='/':
            self.send_header('Content-Type','text/html; charset=utf-8')
            self.send_header('Content-Length',str(len(self.page)))
        self.end_headers()
        if self.path=='/':self.wfile.write(self.page)

def main():
    work=WS/'work/local'
    root=work/'root'
    if os.getenv('GITHUB_ACTIONS')!='true' or WS!=pathlib.Path(os.environ['GITHUB_WORKSPACE']).resolve() or root.resolve()!=root or not (root/'sbin/launchd').is_file():raise SystemExit('CI root missing')
    marker=root/'private/var/idroid/home-ready'
    if marker.exists():raise SystemExit('Requires a fresh guest')
    for src,name in [('netfix-installer','idroid-installd'),('netfix-dns-bridge','idroid-dns')]:
        p=root/'usr/libexec'/name
        if not p.resolve().is_relative_to(root):raise SystemExit('unexpected path')
        shutil.copyfile(WS/'build/guest'/src,p);p.chmod(0o755)
    subprocess.run([WS/'build/host/fwprep','job','-root',root],check=True)
    # Use the mobile user without any special entitlements.
    policy=marker.parent/'local-policy.log'
    cache=root/'System/Library/xpc/launchd.plist'
    exe=root/'usr/libexec/policy-check'
    if any(p.resolve()!=p for p in (exe,policy,cache)) or exe.exists():raise ValueError('invalid paths')
    policy.parent.mkdir(exist_ok=True)
    policy.touch(exist_ok=False);policy.chmod(0o666)
    shutil.copyfile(WS/'build/guest/policy-check',exe);exe.chmod(0o755)
    blob=plistlib.loads(cache.read_bytes())
    label='dev.idroid.localpolicy'
    name='/System/Library/LaunchDaemons/'+label+'.plist'
    jobs=blob['LaunchDaemons']
    if name in jobs:raise ValueError('duplicate label')
    jobs[name]=dict(Label=label,ProgramArguments=['/usr/libexec/policy-check'],UserName='mobile',
                    RunAtLoad=True,POSIXSpawnType='Interactive',StandardOutPath='/private/var/idroid/local-policy.log')
    cache.write_bytes(plistlib.dumps(blob,fmt=plistlib.FMT_BINARY,sort_keys=False))
    env=dict(PATH=os.defpath,LANG='C.UTF-8',IDROID_PANEL_BIND='127.0.0.1')
    start=time.monotonic()
    def elapsed():return int(time.monotonic()-start)
    def log(*a):print('PANEL',elapsed(),*a,flush=True)
    def pause(seconds):
        if proc.poll() is not None:raise SystemExit('guest exited')
        time.sleep(seconds)
    server=http.server.ThreadingHTTPServer(('127.0.0.1',28421),Control)
    server.signals=set()
    threading.Thread(target=server.serve_forever,daemon=True).start()
    trace=work/'safari-boot.log'
    fifo=work/'quick-actions.fifo'
    with trace.open('wb') as out:
        proc=subprocess.Popen([WS/'build/android/ikernel','--root',root,'--panel-port','27042','--refresh','30',
            '--log','missing,load','--only','MobileSafari,SpringBoard,com.apple.WebKit.WebContent',
            '/sbin/launchd'],cwd=work,env=env,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
    def roles():
        found=set()
        with trace.open('rb') as f:
            for line in f:
                m=re.search(rb'AUTH_TRACE role=(safari|webkit-content|webkit-networking|auth-services|browserkit|webkit-enhanced) .*stage=start ',line)
                if m:found.add(m[1].decode())
        return found
    try:
        until=0
        while elapsed()<300 and not marker.exists():
            if elapsed()>=until:log('waiting_home','fifo',fifo.exists());until+=30
            pause(2)
        log('home',marker.exists(),'fifo',fifo.exists())
        if not marker.exists() or not stat.S_ISFIFO(fifo.lstat().st_mode):return 2
        pause(5)
        with socket.create_connection(('127.0.0.1',27042),timeout=10) as sock:
            sock.settimeout(None);sock.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1)
            frames=panel.Frames(sock);frames.start()
            for _ in range(30):
                if frames.last is not None:break
                pause(1)
            if frames.last is not None:log('screen',frames.last[:3],sorted(identify(words(frames.last,11))[0]))
            else:log('no_initial_frame')
            opened=elapsed()
            def launch(action):
                fd=os.open(fifo,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
                try:os.write(fd,action)
                finally:os.close(fd)
                log('public_url_requested',action)
            inbox=root/'private/var/mobile/Media/iDroidInbox'
            wake=inbox/'.wake'
            if wake.resolve()!=wake or not wake.is_fifo():raise ValueError('missing inbox')
            stage=inbox/'policy.part'
            shutil.copytree(WS/'build/guest/policy',stage)
            (stage/'Payload/Policy.app/Policy').chmod(0o755)
            stage.rename(inbox/'policy')
            fd=os.open(wake,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
            try:os.write(fd,b'1')
            finally:os.close(fd)
            found=set()
            apps=root/'private/var/mobile/Containers/Data/Application'
            # Look only for bounded, fixed result files inside the disposable application's sandbox.
            def observe_policy():
                for path in apps.glob('*/Documents/lab-active'):
                    if path.resolve()!=path or not path.is_file() or path.stat().st_size!=1:continue
                    for key in ('active','owner','biometry','presented','load'):
                        flag=path.with_name('lab-'+key)
                        if key in found or flag.resolve()!=flag or not flag.is_file() or flag.stat().st_size>48:continue
                        data=flag.read_bytes()
                        if re.fullmatch(rb'[01]|(available|invalid|no-passcode|no-biometry|not-enrolled|other) -?[0-9]{1,6}',data):
                            log('FOREGROUND',key,data.decode());found.add(key)
            pause(17)
            launch(b'P')
            entered=elapsed()
            retried=False
            while elapsed()-entered<118:
                pause(6)
                observe_policy()
                if not retried and elapsed()-entered>40 and 'active' not in found:
                    launch(b'P');retried=True
                f=frames.last
                if f is None:continue
                tags,_,field=identify(words(f,11))
                log('SYSTEM_BROWSER',f[2],sorted(tags),body(f)[1],'field',field,'submitted=0')
                if 'load' in found and elapsed()-entered>67:break
            log('POLICY_RESULTS',sorted(found))
            opened=elapsed()
            launch(b'E')
            control_ok=False; first_safari=None
            while elapsed()-opened<210:
                pause(8)
                f=frames.last
                if f is None:continue
                crop,palette=body(f)
                seen=roles()
                tags,_,_=identify(words(f,11))
                centre,_,_=identify(words(crop,6))
                log('control',f[2],sorted(tags),sorted(centre),'palette',palette,'roles',sorted(seen))
                if 'safari' in seen and {'render','ready'} <= (tags|centre) and '/timer' in server.signals:
                    control_ok=True;break
                if 'safari' in seen and first_safari is None:first_safari=elapsed()
                if first_safari is not None and elapsed()-first_safari>=95:break
            if '/visible' in server.signals and '/timer' in server.signals and 'safari' in roles():
                panel.touch(sock,0,.5,.5);time.sleep(.09);panel.touch(sock,2,.5,.5)
                pause(6)
            log('CONTROL_TEXT',control_ok,'signals',sorted(server.signals),'events',summary(trace))
            for line in policy.read_bytes()[:512].splitlines():
                if re.fullmatch(rb'policy=[01] available=[01] local=[01] code=-?[0-9]{1,6}',line):
                    log('LOCAL_POLICY',line.decode())
            opened=elapsed()
            launch(b'B')
            prior=-1
            while elapsed()-opened<90:
                pause(6)
                f=frames.last
                if f is None or f[2]==prior:continue
                prior=f[2]
                tags,_,field=identify(words(f,11))
                middle,_,_=identify(words(body(f)[0],6))
                log('APPLE_ACCOUNT',prior,sorted(tags),sorted(middle),'field',field,'submitted=0')
            opened=elapsed()
            launch(b'S')
            clicked=retry=False
            lastseq=-1
            while elapsed()-opened<135:
                pause(7)
                f=frames.last
                seen=roles()
                if not retry and elapsed()-opened>55 and 'safari' not in seen:
                    retry=True;launch(b'S')
                if f is None or f[2]==lastseq:
                    log('waiting_frame',frames.count,'roles',sorted(seen));continue
                lastseq=f[2]
                crop,palette=body(f)
                centre,_,_=identify(words(crop,11))
                log('centre',lastseq,sorted(centre),'palette',palette)
                for mode in [11,6]:
                    words_cache=words(f,mode)
                    tags,button,field=identify(words_cache)
                    log('frame',lastseq,'mode',mode,'roles',sorted(seen),'labels',sorted(tags),'word_count',len(words_cache))
                    if 'safari' not in seen:continue
                    if field and ('icloudcom' in tags or 'icloud' in tags):
                        log('PUBLIC_FIELD_LABELS_FOUND','submitted=0');return 0
                    if not clicked and button and ('icloud' in tags or 'icloudcom' in tags) and not tags & {'account','email','password','verification'}:
                        if frames.last[2]!=lastseq:break
                        panel.touch(sock,0,*button);time.sleep(.09);panel.touch(sock,2,*button)
                        log('landing_tap');clicked=True;break
            log('no_field_evidence','clicked',clicked);return 1
    finally:
        if proc.poll() is None:
            try:os.killpg(proc.pid,signal.SIGKILL)
            except ProcessLookupError:pass
            proc.wait(timeout=12)
        server.shutdown();server.server_close()
        log('finished','roles',sorted(roles()),'events',summary(trace))
if __name__=='__main__':sys.exit(main())
