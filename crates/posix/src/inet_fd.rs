//! Internet endpoints use the existing shared OFD and descriptor lifecycle.
//! Authorization and transport ownership remain with the native network owner.
use crate::{Description, Errno, O_CLOEXEC, O_NONBLOCK, O_RDWR, Object, Process};

impl Process<'_> {
    pub fn validate_inet_install(&self, flags: u32) -> Result<(), Errno> {
        if flags & !(O_NONBLOCK | O_CLOEXEC) != 0 {
            return Err(Errno::Inval);
        }
        self.free_fd()?;
        self.objects.free_slots::<1>()?;
        Ok(())
    }
    /// Install an already admitted endpoint. On error its caller must release
    /// the uninstalled native endpoint; the FD/OFD tables remain unchanged.
    pub fn install_inet_socket(&mut self, handle: u64, flags: u32) -> Result<i32, Errno> {
        self.validate_inet_install(flags)?;
        let fd = self.free_fd()?;
        let slot = self.objects.free_slots::<1>()?[0];
        self.objects.create(
            slot,
            self.owner,
            Description {
                object: Object::InetSocket(handle),
                offset: 0,
                flags: O_RDWR | (flags & O_NONBLOCK),
            },
        )?;
        self.fds[fd] = Some(slot);
        self.cloexec[fd] = flags & O_CLOEXEC != 0;
        Ok(fd as i32)
    }

    pub fn inet_socket(&self, fd: i32) -> Result<Option<u64>, Errno> {
        Ok(match self.objects.get(self.description(fd)?)?.object {
            Object::InetSocket(handle) => Some(handle),
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{OpenDescriptions, Released};
    use cyxia_ai_fs::FileSystem;

    #[test]
    fn inherited_endpoint_survives_parent_close_and_releases_once() {
        let table = OpenDescriptions::new();
        let mut fs = FileSystem::new();
        let mut parent = Process::empty(&table, 11);
        let descriptor = parent.install_inet_socket(0x1234, O_NONBLOCK).unwrap();
        let alias = parent.dup(descriptor).unwrap();
        let mut child = parent.fork_descriptors(22).unwrap();
        assert_eq!(child.inet_socket(descriptor), Ok(Some(0x1234)));
        assert_eq!(child.socket(descriptor), Ok(None));
        assert_eq!(child.backend_owner(descriptor), Ok(11));
        assert_eq!(parent.close(&mut fs, descriptor), Ok(None));
        assert_eq!(parent.close(&mut fs, alias), Ok(None));
        assert_eq!(child.close(&mut fs, descriptor), Ok(None));
        assert_eq!(
            child.close(&mut fs, alias),
            Ok(Some(Released::InetSocket {
                owner: 11,
                handle: 0x1234
            }))
        );
        assert_eq!(child.close(&mut fs, alias), Err(Errno::Badf));
        assert_eq!(table.snapshot().live, 0);
    }

    #[test]
    fn rejected_install_does_not_consume_a_description() {
        let table = OpenDescriptions::new();
        let mut process = Process::empty(&table, 7);
        let before = table.snapshot();
        assert_eq!(process.install_inet_socket(9, 1), Err(Errno::Inval));
        assert_eq!(table.snapshot(), before);
    }
}
