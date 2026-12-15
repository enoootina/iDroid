#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Disposable CI only. No account data, no keyboard input, no saved screen images."""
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
    allowed=set('icloud icloudcom sign in safari apple account email phone number password continue settings apps private address search welcome cancel next later suggestions contacts photos maps mail notes weather clock reminders start use browser terms open not now new verification internet page server cannot unable error failed connect reload create default setup'.split())
    tags={x[0] for x in entries}&allowed
    button=None
    for (a,x,y),(b,u,v) in zip(entries,entries[1:]):
        if a=='sign' and b=='in' and abs(y-v)<.015 and 0<u-x<.17 and .27<y<.85 and abs((x+u)/2-.5)<.12:
            button=((x+u)/2,(y+v)/2)
    field=('email' in tags and ('phone' in tags or 'account' in tags) and ('apple' in tags or 'icloud' in tags or 'icloudcom' in tags))
    return tags,button,field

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
    env=dict(os.environ,IDROID_PANEL_BIND='127.0.0.1')
    start=time.monotonic()
    def elapsed():return int(time.monotonic()-start)
    def log(*a):print('PANEL',elapsed(),*a,flush=True)
    def pause(seconds):
        if proc.poll() is not None:raise SystemExit('guest exited')
        time.sleep(seconds)
    trace=work/'safari-boot.log'
    fifo=work/'quick-actions.fifo'
    with trace.open('wb') as out:
        proc=subprocess.Popen([WS/'build/android/ikernel','--root',root,'--panel-port','27042','--refresh','30',
            '--log','missing,load','--only','MobileSafari,SpringBoard,com.apple.WebKit.WebContent',
            '--guest-env','CA_DISABLE_ASYNCHRONOUS=1','/sbin/launchd'],cwd=work,env=env,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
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
            def launch():
                fd=os.open(fifo,os.O_WRONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
                try:os.write(fd,b'S')
                finally:os.close(fd)
                log('public_url_requested')
            launch()
            clicked=retry=False
            lastseq=-1
            while elapsed()-opened<210:
                pause(7)
                f=frames.last
                seen=roles()
                if not retry and elapsed()-opened>55 and 'safari' not in seen:
                    retry=True;launch()
                if f is None or f[2]==lastseq:
                    log('waiting_frame',frames.count,'roles',sorted(seen));continue
                lastseq=f[2]
                for mode in [11,6]:
                    tags,button,field=identify(words(f,mode))
                    log('frame',lastseq,'mode',mode,'roles',sorted(seen),'labels',sorted(tags))
                    if 'safari' not in seen:continue
                    if field:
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
        log('finished','roles',sorted(roles()))
if __name__=='__main__':sys.exit(main())
