use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    os::unix::net::UnixStream,
};
pub fn inheritable(s: &UnixStream) -> io::Result<()> {
    if unsafe { libc::fcntl(s.as_raw_fd(), libc::F_SETFD, 0) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub fn send(s: &UnixStream, fd: i32) -> io::Result<()> {
    transfer(s, Some(fd)).map(|_| ())
}
pub fn recv(s: &UnixStream) -> io::Result<OwnedFd> {
    transfer(s, None)?.ok_or_else(|| io::Error::other("missing descriptor"))
}
fn transfer(s: &UnixStream, fd: Option<i32>) -> io::Result<Option<OwnedFd>> {
    let mut control = [0usize; 8];
    let mut byte = 1u8;
    let mut iov = libc::iovec {
        iov_base: (&raw mut byte).cast(),
        iov_len: 1,
    };
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        let size = std::mem::size_of::<i32>() as u32;
        let space = libc::CMSG_SPACE(size);
        assert!(space as usize <= std::mem::size_of_val(&control));
        msg.msg_controllen = space as _;
        if let Some(raw) = fd {
            let h = libc::CMSG_FIRSTHDR(&msg);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(h).cast::<i32>().write_unaligned(raw);
            if libc::sendmsg(s.as_raw_fd(), &msg, libc::MSG_NOSIGNAL) != 1 {
                return Err(io::Error::last_os_error());
            }
            return Ok(None);
        }
        if libc::recvmsg(s.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) != 1 {
            return Err(io::Error::other("handover disconnected"));
        }
        let h = libc::CMSG_FIRSTHDR(&msg);
        if h.is_null()
            || (*h).cmsg_type != libc::SCM_RIGHTS
            || (*h).cmsg_level != libc::SOL_SOCKET
            || (*h).cmsg_len != libc::CMSG_LEN(size) as _
            || msg.msg_flags & libc::MSG_CTRUNC != 0
        {
            return Err(io::Error::other("invalid SCM_RIGHTS"));
        }
        Ok(Some(OwnedFd::from_raw_fd(
            libc::CMSG_DATA(h).cast::<i32>().read_unaligned(),
        )))
    }
}
#[test]
fn passes_open_file() {
    let (a, b) = UnixStream::pair().unwrap();
    let file = std::fs::File::open("Cargo.toml").unwrap();
    send(&a, file.as_raw_fd()).unwrap();
    assert_eq!(
        std::fs::File::from(recv(&b).unwrap())
            .metadata()
            .unwrap()
            .len(),
        file.metadata().unwrap().len()
    )
}
