#!/usr/bin/env python3
"""Offline image checks. Never mounts an image on the host or executes ROM code."""
import argparse, hashlib, os, pathlib, re, shutil, signal, stat, struct, subprocess, sys, tarfile, zipfile
from post_review import HOST_PRIVATE_KEYS
P=pathlib.Path
LIMIT=8*1024**3
SECTOR=512

def log(s): print(s, flush=True)
def require(ok, msg):
    if not ok: raise ValueError(msg)
def stream_digest(f):
    h=hashlib.sha256()
    for block in iter(lambda: f.read(1024*1024), b''): h.update(block)
    return h.hexdigest()
def digest(p):
    with open(p,'rb') as f: return stream_digest(f)
def run_child(args, *, check=False, stdout=None, stderr=None, text=False, errors=None):
    # Offline helpers need no controlling terminal. Own their process group so
    # cancellation also reaches guestfish/ClamAV helper processes.
    with subprocess.Popen(args, stdout=stdout, stderr=stderr, text=text,
                          errors=errors, start_new_session=True) as child:
        try:
            out, err = child.communicate()
        except BaseException:
            previous = {sig: signal.signal(sig, signal.SIG_IGN)
                        for sig in (signal.SIGINT, signal.SIGTERM)}
            try:
                for sig in (signal.SIGTERM, signal.SIGKILL):
                    try: os.killpg(child.pid, sig)
                    except ProcessLookupError: break
                    if sig == signal.SIGTERM:
                        try: child.wait(timeout=2)
                        except subprocess.TimeoutExpired: pass
                child.wait()
            finally:
                for sig, handler in previous.items(): signal.signal(sig, handler)
            raise
        result = subprocess.CompletedProcess(args, child.returncode, out, err)
        if check: result.check_returncode()
        return result

def run(*args):
    log('+ '+repr(args)); run_child(args,check=True)
def copy_n(src,dst,n):
    while n:
        b=src.read(min(n,4*1024**2)); require(b,'Unexpected end of image'); dst.write(b); n-=len(b)
def stage(src,out,expected):
    require(src.is_file(),'ROM must be a regular file')
    require(src.stat().st_size <= LIMIT,'Input exceeds 8 GiB limit')
    h=digest(src); log('Input SHA-256: '+h)
    if expected: require(re.fullmatch('[0-9a-fA-F]{64}',expected) and h==expected.lower(),'Trusted SHA-256 mismatch')
    else: log('AUTHENTICITY UNVERIFIED: no independently trusted SHA-256 supplied')
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as z:
            entries=z.infolist(); require(len(entries)<=1000,'Too many ZIP members')
            require(sum(i.file_size for i in entries)<=LIMIT,'ZIP expanded size exceeds limit')
            names=set(); matches=[]
            for i in entries:
                p=pathlib.PurePosixPath(i.filename); mode=i.external_attr>>16
                require(not p.is_absolute() and '..' not in p.parts and '\\' not in i.filename and not any(ord(c)<32 for c in i.filename),'Unsafe ZIP path')
                require(i.filename not in names,'Duplicate ZIP entry'); names.add(i.filename)
                require(not stat.S_ISLNK(mode) and not (i.flag_bits&1),'Symlink or encrypted ZIP entry')
                log(f'ZIP: {i.filename!r} ({i.file_size} bytes)')
                if p.name in ('bananarchy-minimal-nokia-argon.img', 'minibanana-os-nokia-argon.img') and not i.is_dir(): matches.append(i)
            require(len(matches)==1,'Expected exactly one supported Argon userdata image (MiniBanana OS or Bananarchy Minimal)')
            require(z.testzip() is None,'ZIP CRC failure')
            with z.open(matches[0]) as a, out.open('xb') as b: copy_n(a,b,matches[0].file_size)
    else:
        require(src.suffix.lower()=='.img','Expected ZIP or raw IMG'); shutil.copyfile(src,out)
    # Catch input replacement while staging (not a defense against a hostile local user).
    require(digest(src)==h,'Source changed during staging')
    if not zipfile.is_zipfile(src): require(digest(out)==h,'Staged raw image differs from input')
    log('Staged image SHA-256: '+digest(out))

def layout(p):
    size=p.stat().st_size
    with p.open('rb') as f: m=f.read(512)
    require(len(m)==512 and m[510:512]==b'\x55\xaa' and size%512==0,'Not a sector-aligned MBR disk image')
    entries=[]
    for i in range(4):
        e=m[446+i*16:462+i*16]; flag=e[0]; typ=e[4]; start,n=struct.unpack_from('<II',e,8)
        if i>=2: require(e==bytes(16),'Unexpected extra MBR partition'); continue
        require(flag in (0,128) and typ==0x83 and start>=1 and n>0,'Unsupported MBR partition')
        require((start+n)*512<=size,'Partition exceeds image'); entries.append((start,n))
    (a,b),(c,d)=entries
    require(a>=2048 and a+b==c and (c+d)*512==size,'Unexpected partition layout or trailing data')
    require(m[446]==128 and m[462]==0,'Unexpected boot flags')
    log(f'MBR: boot start={a} sectors={b}; root start={c} sectors={d}; image={size} bytes')
    return entries

def extinfo(p):
    with p.open('rb') as f: f.seek(1024); s=f.read(1024)
    require(len(s)==1024 and s[56:58]==b'\x53\xef','Partition is not ext2/3/4')
    n=struct.unpack_from('<I',s,4)[0]; shift=struct.unpack_from('<I',s,24)[0]
    require(shift<=6,'Unsupported block size'); bs=1024<<shift
    if struct.unpack_from('<I',s,96)[0]&0x80: n|=struct.unpack_from('<I',s,336)[0]<<32
    label=s[120:136].split(b'\0')[0].decode('ascii','strict')
    require(n>0 and n*bs<=p.stat().st_size,'Filesystem exceeds partition')
    log(f'EXT label={label!r}, blocks={n}, block size={bs}'); return label,n*bs,bs

def split(img,work):
    parts=layout(img)
    for (start,n),name,label in zip(parts,['boot.fs','root.fs'],['pmOS_boot','pmOS_root']):
        p=work/name
        with img.open('rb') as f,p.open('xb') as out: f.seek(start*512); copy_n(f,out,n*512)
        require(extinfo(p)[0]==label,'Unexpected filesystem label: '+name)
        run('e2fsck','-f','-n',str(p))
    return parts

def compact(img,work,capacity):
    parts=split(img,work)
    if not capacity or img.stat().st_size<=capacity: return img
    root=work/'root.fs'; start=parts[1][0]; _,old,bs=extinfo(root)
    # 32 MiB slack, MiB-aligned root target. Forced retry is narrowly gated.
    n=(capacity-start*512-32*1024**2)//(1024**2)*1024**2
    require(n>=256*1024**2 and n<old,'No usable shrink target')
    log(f'Resizing disposable root copy to {n//1024**2} MiB; original image untouched')
    before=work/'before-resize.tar'
    run('guestfish','--ro','--format=raw','-a',str(root),'-m','/dev/sda:/','tar-out','/',str(before))
    original_tree=archive_tree(before); before.unlink()
    def resize(force=False):
        r=run_child(['e2fsck','-f','-y',str(root)]); require(r.returncode in (0,1),'Pre-resize e2fsck failed')
        args=['resize2fs','-p']+(['-f'] if force else [])+[str(root),str(n//bs)]
        log('+ '+repr(args)); r=run_child(args,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors='replace'); log(r.stdout)
        return r
    r=resize()
    if r.returncode and re.search(r'minimum size|smaller than minimum',r.stdout,re.I):
        log('Conservative minimum-size refusal; retrying forced resize ONLY on a fresh disposable copy, with full content comparison.')
        with img.open('rb') as f,root.open('wb') as o: f.seek(start*512); copy_n(f,o,parts[1][1]*512)
        run('e2fsck','-f','-n',str(root)); r=resize(True)
    require(r.returncode==0,'Resize failed; no flash candidate produced')
    require(extinfo(root)[1]==n,'Unexpected resized filesystem length'); root.open('r+b').close(); os.truncate(root,n)
    run('e2fsck','-f','-n',str(root))
    after=work/'after-resize.tar'
    run('guestfish','--ro','--format=raw','-a',str(root),'-m','/dev/sda:/','tar-out','/',str(after))
    require(archive_tree(after)==original_tree,'Filesystem tree content/metadata changed during resize'); after.unlink()
    log('Resized filesystem tree comparison passed (contents, basic metadata and link targets).')
    out=work/'compact.img'
    with img.open('rb') as f,out.open('xb') as o:
        copy_n(f,o,start*512)
        with root.open('rb') as r: copy_n(r,o,n)
        o.seek(462+12); o.write(struct.pack('<I',n//512))
        # CHS fields are saturated; Linux/LK2nd use LBA fields.
        o.seek(462+5); o.write(b'\xfe\xff\xff')
    layout(out); require(out.stat().st_size<=capacity,'Compact image too large')
    verify_partitions(out,work)
    return out

def verify_partitions(img,work):
    # Both resized and untouched images must match the filesystem copies inspected.
    with img.open('rb') as f:
        for (s,count),name in zip(layout(img),['boot.fs','root.fs']):
            part=work/name
            require(part.stat().st_size==count*512,'Partition copy size mismatch')
            f.seek(s*512); h=hashlib.sha256(); left=count*512
            while left:
                b=f.read(min(left,4*1024**2)); require(b,'Truncated image partition'); h.update(b); left-=len(b)
            require(h.hexdigest()==digest(part),'Inspected partition mismatch: '+name)
    log('Image partition bytes match inspected copies.')

def archive_tree(path):
    result={}; files=set(); links={}
    with tarfile.open(path,'r:*') as t:
        for m in t:
            name=str(pathlib.PurePosixPath(m.name))
            require(name not in result,'Duplicate tar member')
            h=''
            if m.isfile():
                with t.extractfile(m) as f: h=stream_digest(f)
                files.add(name)
            elif m.islnk():
                links[name]=str(pathlib.PurePosixPath(m.linkname))
            result[name]=(m.type,m.mode,m.uid,m.gid,m.linkname,m.devmajor,m.devminor,h)
            require(len(result)<=500000,'Archive tree member limit exceeded')
    # TAR stores the first encountered hardlink as the data-bearing member.
    # Resolve every hardlink to its regular file without depending on order,
    # then identify each inode group by its lexicographically first pathname.
    # Reject malformed graphs rather than treating them as equivalent trees.
    anchors={name:name for name in files}
    for name in links:
        chain=[]; seen=set(); current=name
        while current not in anchors:
            require(current not in seen,'Cyclic tar hardlink: '+name)
            require(current in links,'Missing or non-regular tar hardlink target: '+name)
            seen.add(current); chain.append(current); current=links[current]
        anchor=anchors[current]
        for member in chain: anchors[member]=anchor
    groups={}
    for name,anchor in anchors.items():
        groups[anchor]=min(name,groups.get(anchor,name))
    # Snapshot the original file records before normalizing them. Preserve
    # each member's basic metadata and the data-bearing member's type/hash.
    payloads={name:(result[name][0],result[name][7]) for name in files}
    for name,anchor in anchors.items():
        kind,mode,uid,gid,link,major,minor,h=result[name]
        kind,h=payloads[anchor]
        result[name]=(kind,mode,uid,gid,groups[anchor],major,minor,h)
    return result

# Heuristic scan only: report patterns, never print secrets or execute files.
PATTERNS={
 'download piped into shell':rb'\b(?:curl|wget)\b[^\n]{0,300}\|\s*(?:/bin/)?(?:ba)?sh\b',
 'network shell pattern':rb'(?:/dev/tcp/|\b(?:nc|ncat|netcat)\b[^\n]{0,150}\s-e\s)',
 'credential-file transfer pattern':rb'(?:curl|wget|scp|nc)[^\n]{0,200}(?:/etc/shadow|id_rsa|id_ed25519)',
 'world writable sensitive file':rb'\bchmod\s+(?:0?777|a\+w)\s+[^\n]*(?:/etc/(?:shadow|sudoers)|/root/\.ssh)',
 'encoded shell execution':rb'base64\s+(?:-d|--decode)[^\n]{0,120}\|\s*(?:/bin/)?(?:ba)?sh\b',
}
IMMUTABLE=('usr/','bin/','sbin/','lib/','lib64/','etc/init.d/','etc/modprobe.d/','etc/NetworkManager/dispatcher.d/','etc/cron','etc/local.d/','etc/ssh/','etc/sudoers','etc/doas.conf','etc/os-release','etc/hostname','root/.ssh/authorized_keys','etc/ld.so.preload','etc/profile','etc/udev/rules.d/','etc/pam.d/','etc/rc.local','etc/periodic/')

MINIMAL_FILES={"usr/local/sbin/"+n for n in ("minimal-tui","minimal-console","minimal-keypad","minimal-modem","minimal-sharing","minimal-reboot")}

STARTUP=('etc/init.d/','etc/modprobe.d/','etc/local.d/','usr/local/','etc/ssh/')

def scan_archive(path,kind,manifest,meta,findings, *, live_startup=None):
    seen=set(); count=0; scanned=0; total=0; hashes=0
    with tarfile.open(path,'r:*') as t:
        for m in t:
            p=pathlib.PurePosixPath(m.name); name=str(p).removeprefix('/')
            require(not p.is_absolute() and '..' not in p.parts and not any(ord(c)<32 for c in name),'Unsafe tar member path')
            if name=='.': continue
            require(name not in seen,'Duplicate filesystem archive entry: '+name); seen.add(name); count+=1
            require(count<=500000,'Filesystem archive member limit exceeded')
            if m.mode&0o002 and name.startswith(('etc/init.d/','etc/modprobe.d/','etc/cron','usr/local/bin/','usr/local/sbin/')): findings.append(f'REVIEW world-writable startup path: {kind}/{name}')
            if m.mode&0o6000: findings.append(f'REVIEW setuid/setgid: {kind}/{name}')
            if name.endswith(('/id_rsa','/id_ed25519','/id_ecdsa')) or re.search(r'(^|/)ssh_host_.*_key$',name):
                # Only live, newly observed standard paths with restrictive
                # metadata qualify. Offline bundled keys remain review findings.
                if (live_startup is not None and '/'+name in HOST_PRIVATE_KEYS
                        and '/'+name not in live_startup and m.isfile()
                        and m.uid==0 and m.gid==0 and m.mode==0o600):
                    log(f'EXPECTED first-boot host key path (origin not attested): /{name}')
                else: findings.append(f'REVIEW private-key path: {kind}/{name}' if live_startup is not None else f'REVIEW bundled private-key path: {kind}/{name}')
            if name.endswith('/authorized_keys') or name.endswith('/authorized_keys2'):
                if m.size: findings.append(f'REVIEW preinstalled authorized keys: {kind}/{name}')
            if kind=='root' and name.startswith(STARTUP) and (m.isfile() or m.islnk() or m.issym()):
                meta.setdefault('startup',[]).append('/'+name)
            if m.issym():
                if kind=='root' and name in ('etc/os-release','bin/sh'): meta[name+'_link']=m.linkname
                continue
            if m.islnk():
                # Hardlinked files not hashed individually; explicitly report limited coverage.
                meta['hardlinks']=meta.get('hardlinks',0)+1; continue
            if not m.isfile(): continue
            total+=m.size; require(total<=LIMIT,'Filesystem archive size limit exceeded')
            f=t.extractfile(m); require(f is not None,'Unreadable regular file')
            h=hashlib.sha256(); head=b''; tail=b''; hit=set()
            text_candidate=kind=='root' and (name.startswith(('etc/','usr/local/','usr/bin/','usr/sbin/','usr/libexec/','home/','root/','var/spool/')) or name.endswith(('.sh','.py','.service')))
            first=True; arm=False
            while True:
                b=f.read(1024*1024)
                if not b: break
                h.update(b)
                if first:
                    first=False; arm=b.startswith(b'\x7fELF') and len(b)>=20 and b[4]==1 and b[5]==1 and struct.unpack_from('<H',b,18)[0]==40
                    if b'\x00' in b[:8192]: text_candidate=False
                if len(head)<65536: head+=(b[:65536-len(head)])
                if text_candidate:
                    for title,pattern in PATTERNS.items():
                        if title not in hit and re.search(pattern,tail+b,re.I): hit.add(title)
                    tail=b[-1024:]
            if text_candidate: scanned+=1
            for title in sorted(hit): findings.append(f'REVIEW {title}: {kind}/{name}')
            if kind=='root' and name in ('etc/os-release','usr/lib/os-release','etc/hostname'): meta[name]=head.decode('utf-8','replace')
            if kind=='root' and name in MINIMAL_FILES and m.mode&0o111 and m.size: meta.setdefault('minimal_files',set()).add(name)
            if kind=='root' and arm and name.startswith(('bin/','usr/bin/','sbin/','usr/sbin/','lib/','usr/lib/')): meta['arm_elf']=True
            if kind=='boot' and pathlib.PurePosixPath(name).name=='qcom-msm8905-nokia-argon.dtb':
                # DTB binary must have FDT magic and target compatible string.
                meta['argon_dtb']=head.startswith(b'\xd0\x0d\xfe\xed') and (b'nokia,argon\0' in head or b'nokia,8110-4g\0' in head)
            if kind=='boot' and name=='extlinux/extlinux.conf': meta['extlinux']=head.decode('utf-8','replace')
            if kind=='boot' and name in ('vmlinuz','initramfs','boot.img'): meta[name]=True
            if kind=='boot' or name.startswith(IMMUTABLE):
                # Reject names with escapes in sha256sum manifest (not interpreted as shell).
                require('\\' not in name,'Unsupported manifest path'); prefix='/boot/' if kind=='boot' else '/'
                manifest.append(f'{h.hexdigest()}  {prefix}{name}\n'); hashes+=1
    log(f'{kind}: {count} entries; {total} file bytes; {scanned} text candidates; {hashes} manifest files')

def inspect(work, no_clamav=False):
    meta={}; findings=[]; manifest=[]
    for name in ('boot','root'):
        archive=work/(name+'.tar')
        # Appliance mounts the standalone filesystem read-only. No host kernel mount.
        run('guestfish','--ro','--format=raw','-a',str(work/(name+'.fs')),'-m','/dev/sda:/','tar-out','/',str(archive))
        scan_archive(archive,name,manifest,meta,findings)
    release=meta.get('etc/os-release') or meta.get('usr/lib/os-release','')
    require(re.search(r'^ID=["\']?(?:bananarchy|postmarketos|alpine)["\']?\s*$',release,re.M|re.I),'Unsupported base OS release')
    require(meta.get('etc/hostname','').strip() in ('bananarchy-minimal', 'minibanana') and meta.get('minimal_files',set())==MINIMAL_FILES,'Missing Bananarchy Minimal or MiniBanana OS identity or executable components')
    version=re.search(r'^VERSION_ID=["\']?([A-Za-z0-9._-]+)["\']?\s*$',release,re.M)
    require(version,'Missing safe VERSION_ID'); require(meta.get('arm_elf'),'No ARM32 ELF found')
    require(meta.get('argon_dtb') and 'qcom-msm8905-nokia-argon.dtb' in meta.get('extlinux',''),'Argon DTB/boot configuration mismatch')
    require(meta.get('vmlinuz') and meta.get('initramfs'),'Boot files missing')
    (work/'manifest.sha256').write_text(''.join(sorted(manifest)))
    (work/'startup-paths.txt').write_text(''.join(x+'\n' for x in sorted(meta.get('startup',[]))))
    (work/'version').write_text(version.group(1)+'\n')
    (work/'findings.txt').write_text('\n'.join(findings)+'\n')
    log('ROM release: '+version.group(1)); log('Manifest file count: '+str(len(manifest))); log('Unhashed hardlinks: '+str(meta.get('hardlinks',0)))
    for x in findings: log(x)
    log(f'Heuristic findings: {len(findings)}; review required; absence is not proof of safety')
    # Optional ClamAV; scanner limits and signatures are reported by ClamAV itself.
    if no_clamav:
        (work/'clamav.status').write_text('skipped\n')
        log('ClamAV NOT SCANNED: explicitly skipped')
    elif shutil.which('clamscan'):
        (work/'clamav.status').write_text('failed\n')
        for name in ('boot','root'):
            archive=work/(name+'.tar')
            log(f'ClamAV scanning {name} archive (up to 600 seconds; 50000 files)')
            r=run_child(['clamscan','--scan-archive=yes','--alert-exceeds-max=yes',
                              '--max-scantime=600000','--max-files=50000',
                              '--max-scansize=4095M','--max-filesize=2147483647',str(archive)])
            require(r.returncode==0,'ClamAV reported detection, limit or scan error; refusing installation')
        (work/'clamav.status').write_text('passed\n')
    else:
        (work/'clamav.status').write_text('unavailable\n')
        log('ClamAV NOT SCANNED: scanner not installed')
    for name in ('boot','root'): (work/(name+'.tar')).unlink()

def main():
    a=argparse.ArgumentParser(); sub=a.add_subparsers(dest='cmd',required=True)
    l=sub.add_parser('scan-live'); l.add_argument('archive',type=P); l.add_argument('--startup-baseline',type=P)
    q=sub.add_parser('prepare'); q.add_argument('source',type=P); q.add_argument('work',type=P); q.add_argument('capacity',type=int); q.add_argument('sha',nargs='?',default=''); q.add_argument('--no-clamav',action='store_true')
    v=a.parse_args()
    if v.cmd=='scan-live':
        baseline=set(v.startup_baseline.read_text().splitlines()) if v.startup_baseline is not None else None
        findings=[]; scan_archive(v.archive,'root',[],{},findings,live_startup=baseline)
        for item in findings: log(item)
        log(f'Live readable-file heuristic findings: {len(findings)} (review, not a malware verdict)')
        sys.exit(2 if findings else 0)
    require(0<=v.capacity<=LIMIT,'Invalid capacity')
    # A failed or interrupted preparation must not leave reusable success files.
    for name in ('flash-path','flash.sha256','clamav.status'):
        require(not (v.work/name).exists() and not (v.work/name).is_symlink(),'Preparation requires a fresh workspace')
    (v.work/'clamav.status').write_text('not-run\n')
    stage(v.source,v.work/'original.img',v.sha)
    staged=v.work/'original.img'
    require(shutil.disk_usage(v.work).free >= staged.stat().st_size*4+256*1024**2,'Insufficient space for split files, compact image and inspection archives')
    image=compact(staged,v.work,v.capacity)
    before=digest(image)
    verify_partitions(image,v.work); inspect(v.work,v.no_clamav); verify_partitions(image,v.work)
    require(digest(image)==before,'Flash candidate changed during inspection')
    (v.work/'flash-path').write_text(str(image.resolve())+'\n'); (v.work/'flash.sha256').write_text(before+'\n')
    log('Verified flash candidate SHA-256: '+digest(image)); log('Prepared image: '+str(image))
if __name__=='__main__':
    def terminate(signum, frame):
        raise SystemExit(128 + signum)
    signal.signal(signal.SIGTERM, terminate)
    try: main()
    except KeyboardInterrupt: log('Inspection cancelled'); sys.exit(130)
    except (ValueError,OSError,subprocess.CalledProcessError,zipfile.BadZipFile,tarfile.TarError) as e: log('ERROR: '+str(e)); sys.exit(1)
