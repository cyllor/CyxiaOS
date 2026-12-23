//! AArch64 file calls for the test browser's private tmpfs. Other processes,
//! package paths, Wayland and /dev/shm keep their existing dispatch.
use super::*;
use profile_store::Store;

impl Process<'_> {
    pub(super) fn profile_call(&mut self,n:u64,r:&[u64;31])->Option<Result<u64>> {
        let (a,b,c,d)=(r[0],r[1],r[2],r[3]);
        let fd=self.get(a).ok().filter(|f|profile_store::owns(f.index));
        let mut name=[0;288];
        let path=match n {
            79 if d & 0x1000 != 0 && fd.is_some() && {
                let mut ch=[1];
                self.read(b,&mut ch).is_ok() && ch[0]==0
            }=>None,
            34|35|38|45|48|56|78|79|276|439=>{
                let len=self.path(if n==45{a}else{b},&mut name).ok()?;
                if !profile_store::confined(&name[..len]) {return None;}
                Some(&name[..len])
            }
            25 if matches!(b,5..=7) && fd.is_some()=>None,
            46|57|61..=64|67|68|80|82|83 if fd.is_some()=>None,
            _=>return None,
        };
        let fs=self.p.profile.take()?;
        let result=if let Some(path)=path {
            self.profile_path(fs,n,r,path)
        }else{
            self.profile_fd(fs,n,r,fd.unwrap())
        };
        self.p.profile=Some(fs);
        match result {
            Ok(bytes) if (matches!(n,63|64|67|68) && bytes!=0) || n==56 => {
                report("V5_PROFILE",n,if n==56 {c}else{a},bytes);
            }
            Err(e) if !matches!(e,-2|-17) => report("V5_PROFILE_ERR",n,c,(-e) as u64),
            _=>{}
        }
        Some(result)
    }
    fn profile_path(&mut self,fs:&mut Store,n:u64,r:&[u64;31],path:&[u8])->Result<u64> {
        let (b,c,d)=(r[1],r[2],r[3]);
        match n {
            34=>fs.mkdir(path)?,
            35 if matches!(c,0|512)=>fs.unlink(path,c==512)?,
            38|276 if n==38 || r[4]<=1=>{
                let mut dst=[0;288];
                let len=self.path(d,&mut dst)?;
                fs.rename(path,&dst[..len],n==276 && r[4]==1)?;
            }
            45=>fs.truncate(fs.find(path)?,b as usize)?,
            48|439 if c<=7 && (n==48 || d & !0x300==0)=>{
                let id=fs.find(path)?;
                if c&1!=0 && !fs.directory(id) {return Err(-13);}
            }
            56=>{
                // Only browser-owned configuration and cache subtrees are
                // writable. A general /tmp file might be sent to another
                // process, which has no authority to read this store.
                if c & (3|64|512)!=0 && !(path.starts_with(b"/tmp/.config/") || path.starts_with(b"/tmp/.cache/")) {return Err(-13);}
                let fd=self.free(3)?;
                let id=fs.open(path,c)?;
                self.p.fd[fd]=Some(Fd{index:id,pos:0,flags:c});
                self.p.opened+=1;
                self.p.descriptions[fd]=self.p.opened;
                return Ok(fd as u64);
            }
            78=>{fs.find(path)?;return Err(-22);}
            79 if d & !0x1900==0=>return self.profile_stat(fs,fs.find(path)?,c),
            _=>return Err(-22),
        }
        Ok(0)
    }
    fn profile_stat(&mut self,fs:&Store,id:usize,dst:u64)->Result<u64>{
        let mut buf=[0u8;128];
        let size=fs.size(id) as u64;
        for (at,v) in [(0,4u64),(8,100+id as u64),(48,size),(64,size.div_ceil(512))]{
            buf[at..at+8].copy_from_slice(&v.to_le_bytes());
        }
        let mode=if fs.directory(id){0o40700u32}else{0o100600};
        for (at,v) in [(16,mode),(20,1),(24,owner::USER),(28,owner::USER),(56,4096)] {
            buf[at..at+4].copy_from_slice(&v.to_le_bytes());
        }
        self.write(dst,&buf)?;
        Ok(0)
    }
    fn profile_fd(&mut self,fs:&mut Store,n:u64,r:&[u64;31],f:Fd)->Result<u64>{
        let (a,b,c,d)=(r[0] as usize,r[1],r[2],r[3]);
        let id=f.index;
        match n {
            25=>{
                // POSIX byte-range locks belong to a process. The sole process
                // that can open these nodes is the browser, including SQLite.
                let mut lock=[0u8;32];
                self.read(c,&mut lock)?;
                let kind=u16::from_le_bytes([lock[0],lock[1]]);
                if fs.directory(id) || kind>2 || lock[2..4]!=[0;2] {return Err(-22);}
                if b==5 {
                    if kind==2 {return Err(-22);}
                    self.write(c,&2u16.to_le_bytes())?;
                } else if (kind==0 && f.flags&3==1) || (kind==1 && f.flags&3==0) {
                    return Err(-9);
                }
            }
            46 if f.flags&3!=0=>fs.truncate(id,b as usize)?,
            57=>{
                self.unwatch(r[0]);
                self.p.fd[a]=None;
                self.p.descriptions[a]=0;
                self.p.display[a]=false;
                fs.close(id);
            }
            61=>{
                let mut buf=[0;320];
                let mut done=0;
                let mut pos=f.pos as usize;
                while done<c {
                    let count=(c-done).min(buf.len() as u64) as usize;
                    match fs.dirent(id,pos,&mut buf[..count]) {
                        Ok(Some((next,len)))=>{
                            self.write(b.checked_add(done).ok_or(-14i64)?,&buf[..len])?;
                            done+=len as u64;
                            pos=next;
                            self.p.fd[a].as_mut().unwrap().pos=pos as u64;
                        }
                        Ok(None)=>break,
                        Err(_) if done>0=>break,
                        Err(e)=>return Err(e),
                    }
                }
                return Ok(done);
            }
            62=>{
                let base=match c {0=>0,1=>f.pos,2=>fs.size(id) as u64,_=>return Err(-22)};
                let at=base.checked_add_signed(b as i64).filter(|v| *v<=i64::MAX as u64).ok_or(-22i64)?;
                self.p.fd[a].as_mut().unwrap().pos=at;
                return Ok(at);
            }
            63|64|67|68=>{
                let write=matches!(n,64|68);
                if (write && f.flags&3==0) || (!write && f.flags&3==1){return Err(-9);}
                let start=if write && f.flags&1024!=0 {fs.size(id) as u64}
                    else if n>=67{d}else{f.pos};
                if start>i64::MAX as u64 {return Err(-22);}
                let mut buf=[0u8;4096];
                let mut done=0;
                while done<c.min(1<<20){
                    let k=(c-done).min(buf.len() as u64) as usize;
                    let at=(start+done) as usize;
                    let ptr=b.checked_add(done).ok_or(-14i64)?;
                    let result=if write {
                        self.read(ptr,&mut buf[..k]).and_then(|_|fs.write(id,at,&buf[..k])).map(|_|k)
                    }else{
                        fs.read(id,at,&mut buf[..k]).and_then(|m| {
                            if m>0 {self.write(ptr,&buf[..m])?;}
                            Ok(m)
                        })
                    };
                    match result{
                        Err(e) if done==0=>return Err(e),
                        Err(_)=>break,
                        Ok(m)=>{done+=m as u64;if m<k {break;}}
                    }
                }
                if n<67 && done>0 {self.p.fd[a].as_mut().unwrap().pos=start+done;}
                return Ok(done);
            }
            79|80=>return self.profile_stat(fs,id,if n==79 {c}else{b}),
            // Stores already reached the only backing medium (volatile RAM).
            82|83=>{},
            _=>return Err(-9),
        }
        Ok(0)
    }
}
