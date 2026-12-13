import win32job as job,win32process as proc,win32api as api,win32con as con,win32event,win32file,win32security,os
from pathlib import Path
import tempfile,zipfile,re,time
from core import read,digest,require
from library import local
from installed import setting

def run(exe,p,d,timeout=90000):
 j=job.CreateJobObject(None,"smjob"+os.urandom(16).hex())
 info=job.QueryInformationJobObject(j,job.JobObjectExtendedLimitInformation)
 basic=info['BasicLimitInformation'];basic['ActiveProcessLimit']=1
 basic['LimitFlags']=job.JOB_OBJECT_LIMIT_ACTIVE_PROCESS|job.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
 job.SetInformationJobObject(j,job.JobObjectExtendedLimitInformation,info)
 sa=win32security.SECURITY_ATTRIBUTES();sa.bInheritHandle=True
 si=proc.STARTUPINFO();si.dwFlags=con.STARTF_USESTDHANDLES|con.STARTF_USESHOWWINDOW;si.wShowWindow=0
 si.hStdInput=win32file.CreateFile('NUL',con.GENERIC_READ,3,sa,con.OPEN_EXISTING,0,None)
 si.hStdError=si.hStdOutput=win32file.CreateFile(str(d/'build.log'),con.GENERIC_WRITE,1,sa,con.CREATE_NEW,0,None)
 hp,ht,_,_=proc.CreateProcess(str(exe),f'"{exe}" "{p}" -build',None,None,True,con.CREATE_SUSPENDED|con.CREATE_NO_WINDOW,dict(os.environ,TEMP=str(d),TMP=str(d)),str(d),si)
 try:
  job.AssignProcessToJobObject(j,hp)
  stamp=p.stat().st_mtime_ns
  proc.ResumeThread(ht)
  deadline=time.monotonic()+timeout/1000
  # No children at startup. Permit compiler helpers only after the private copy is saved.
  while time.monotonic()<deadline:
   if p.exists() and p.stat().st_mtime_ns!=stamp:
    basic['ActiveProcessLimit']=8
    job.SetInformationJobObject(j,job.JobObjectExtendedLimitInformation,info)
    break
   if win32event.WaitForSingleObject(hp,1)==0:break
  if win32event.WaitForSingleObject(hp,max(1,int((deadline-time.monotonic())*1000)))!=0:raise TimeoutError('build timed out')
  return proc.GetExitCodeProcess(hp)
 finally:
  if proc.GetExitCodeProcess(hp)==259:api.TerminateProcess(hp,1)
  ht.Close();hp.Close();j.Close()
  si.hStdInput.Close();si.hStdOutput.Close()

def compile_project(path,sha256,archive=''):
    original,raw=read(local(path))
    require(original.suffix.lower()=='.psl' and digest(raw)==sha256,'Expected trusted PSL and current SHA256')
    exe=local(setting('SMLogix','PATH_INSTALL')/'SMLogix.exe')
    require(digest(exe.read_bytes())=='4d8f82ed93f6c551d63298b437459913465208e8992a7b0be5823e760fa6d0ac','Revalidate changed SMLogix compiler')
    if archive:
        dest=local(archive)
        require(dest.suffix.lower()=='.zip' and not dest.exists() and dest.parent.is_dir(),'Specify a new ZIP path')
    with tempfile.TemporaryDirectory(prefix='smcompile_') as tmp:
        d=Path(tmp);p=d/'input.psl';p.write_bytes(raw)
        rc=run(exe,p,d)
        log=(d/'build.log').read_bytes().decode('cp1251','replace').replace('\r','').replace(str(d),'<TEMP>')
        folder=d/'sm_logix'
        files={f.name:f.read_bytes() for f in folder.glob('load_files.*') if f.is_file() and not f.is_symlink()}
        messages=[s.strip() for s in log.splitlines() if s.strip()]
        errors=[s for s in messages if re.search(r'\berror\b|\bfailed\b|exception|ошиб|не удалось|dhcp server',s,re.I)]
        missing=[s for s in ['sbl','tbl','crc','version'] if not files.get('load_files.'+s)]
        version=files.get('load_files.version',b'').decode('ascii','replace').strip()
        passed=rc==0 and not errors and not missing and version=='3.35.0302' and 'Project compilation' in messages
        require(digest(original.read_bytes())==sha256,'Source changed during build')
        report=dict(passed=passed,exit_code=rc,version=version,source_sha256=sha256,original_unchanged=True,
                    errors=errors[:50],missing=missing,log=messages[-60:],sizes={k:len(v) for k,v in files.items()},
                    code_sha256=digest(files['load_files.sbl']) if 'load_files.sbl' in files else None,
                    scope='Native -build on a temporary copy. No load command. Runtime behavior not verified.')
        if archive and passed:
            with zipfile.ZipFile(dest,'x',zipfile.ZIP_DEFLATED) as z:
                for k,v in files.items():z.writestr(k,v)
                z.writestr('build.log',log.encode('utf-8'))
                z.writestr('source.sha256',sha256)
            with zipfile.ZipFile(dest) as z:require(z.testzip() is None,'ZIP readback failed')
            report['archive']=str(dest)
        return report
