//! Local pipe ACLs are applied atomically to every instance.
use anyhow::{ensure, Result};
use std::{
    ffi::c_void,
    io,
    mem::size_of,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use windows_sys::Win32::{
    Foundation::LocalFree,
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            ConvertStringSidToSidW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
        },
        GetAce, GetTokenInformation, LookupAccountSidW, SidTypeUser, TokenUser, ACCESS_ALLOWED_ACE,
        DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: Only successful Win32 calls transferring LocalAlloc storage construct Local.
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// SAFETY: sid must point to a valid SID for the duration of this call.
unsafe fn sid_string(sid: *mut c_void) -> Result<String> {
    let mut raw = null_mut();
    unsafe {
        check(ConvertSidToStringSidW(sid, &mut raw))?;
    }
    let _text = Local(raw.cast());
    // SID text is ASCII, with a terminating NUL supplied by Windows.
    let mut n = 0;
    unsafe {
        while *raw.add(n) != 0 {
            n += 1;
        }
        Ok(String::from_utf16(std::slice::from_raw_parts(raw, n))?)
    }
}

fn process_sid() -> Result<String> {
    // SAFETY: The owned token and pointer-aligned TokenUser buffer outlive SID conversion.
    unsafe {
        let mut handle = null_mut();
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_QUERY,
            &mut handle,
        ))?;
        let token = OwnedHandle::from_raw_handle(handle);
        let mut storage = [0usize; 128];
        let mut written = 0;
        check(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            storage.as_mut_ptr().cast(),
            std::mem::size_of_val(&storage) as u32,
            &mut written,
        ))?;
        sid_string((*storage.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

fn node_sid(value: &str) -> Result<String> {
    ensure!(
        value.starts_with("S-1-")
            && value.len() <= 184
            && value[2..].bytes().all(|b| b.is_ascii_digit() || b == b'-'),
        "numeric Node SID required"
    );
    let wide: Vec<_> = value.encode_utf16().chain([0]).collect();
    // SAFETY: The SID allocated by Windows lives through both lookups. Buffer sizes are WCHAR counts.
    unsafe {
        let mut raw = null_mut();
        check(ConvertStringSidToSidW(wide.as_ptr(), &mut raw))?;
        let sid = Local(raw);
        let canonical = sid_string(sid.0)?;
        ensure!(canonical == value, "noncanonical Node SID");
        let mut name = [0u16; 512];
        let mut domain = [0u16; 512];
        let mut n = name.len() as u32;
        let mut d = domain.len() as u32;
        let mut kind = 0;
        check(LookupAccountSidW(
            null(),
            sid.0,
            name.as_mut_ptr(),
            &mut n,
            domain.as_mut_ptr(),
            &mut d,
            &mut kind,
        ))?;
        ensure!(
            kind == SidTypeUser
                || (canonical.starts_with("S-1-5-80-")
                    && canonical.split('-').count() == 9
                    && canonical != "S-1-5-80-0"),
            "Node must be an account or individual service"
        );
        Ok(canonical)
    }
}

pub(super) struct Access {
    service: String,
    node: String,
}
impl Access {
    pub(super) fn configured() -> Result<Self> {
        Ok(Self {
            service: process_sid()?,
            node: node_sid(&std::env::var("SOULAUTH_CANONICAL_NODE_SID")?)?,
        })
    }
    pub(super) fn create(&self, endpoint: &str, first: bool) -> Result<NamedPipeServer> {
        let mut rules = format!("D:P(A;;FA;;;{})", self.service);
        if self.node != self.service {
            rules.push_str(&format!("(A;;FRFW;;;{})", self.node));
        }
        let wide: Vec<_> = rules.encode_utf16().chain([0]).collect();
        // SAFETY: The descriptor and non-inheritable attributes live through synchronous creation.
        let server = unsafe {
            let mut raw = null_mut();
            check(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                null_mut(),
            ))?;
            let sd = Local(raw);
            let mut attributes = SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: sd.0,
                bInheritHandle: 0,
            };
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    endpoint,
                    std::ptr::addr_of_mut!(attributes).cast(),
                )?
        };
        self.verify(&server)?;
        Ok(server)
    }

    fn verify(&self, server: &NamedPipeServer) -> Result<()> {
        // File access masks corresponding to SDDL FA and FR|FW.
        let mut expected = vec![(self.service.clone(), 0x001f01ff)];
        if self.node != self.service {
            expected.push((self.node.clone(), 0x0012019f));
        }
        // SAFETY: GetSecurityInfo owns the returned descriptor containing the ACL.
        // GetAce pointers remain valid until that descriptor is freed.
        unsafe {
            let mut sd = null_mut();
            let mut acl = null_mut();
            let err = GetSecurityInfo(
                server.as_raw_handle(),
                SE_KERNEL_OBJECT,
                DACL_SECURITY_INFORMATION,
                null_mut(),
                null_mut(),
                &mut acl,
                null_mut(),
                &mut sd,
            );
            if err != 0 {
                return Err(io::Error::from_raw_os_error(err as i32).into());
            }
            let _descriptor = Local(sd);
            ensure!(
                !acl.is_null() && (*acl).AceCount as usize == expected.len(),
                "unexpected canonical pipe ACL"
            );
            for i in 0..(*acl).AceCount {
                let mut raw = null_mut();
                check(GetAce(acl, i.into(), &mut raw))?;
                let ace = raw.cast::<ACCESS_ALLOWED_ACE>();
                ensure!(
                    (*ace).Header.AceType == 0 && (*ace).Header.AceFlags == 0,
                    "unexpected pipe ACE"
                );
                let sid = sid_string(std::ptr::addr_of_mut!((*ace).SidStart).cast())?;
                let index = expected
                    .iter()
                    .position(|(s, m)| *s == sid && *m == (*ace).Mask)
                    .ok_or_else(|| {
                        anyhow::anyhow!("unexpected canonical pipe principal or access mask")
                    })?;
                expected.swap_remove(index);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ClientOptions;
    #[test]
    fn rejects_group_or_non_sid() {
        for s in [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-80-0",
            "WD",
            "S-1-5-18)",
            "",
        ] {
            assert!(node_sid(s).is_err());
        }
    }
    #[tokio::test]
    async fn pipe_client() {
        let Some(path) = std::env::var_os("CANONICAL_CHILD_TEST_PIPE") else {
            return;
        };
        let opened = ClientOptions::new().open(path);
        if std::env::var_os("CANONICAL_CHILD_TEST_ALLOW").is_some() {
            assert!(opened.is_ok(), "{opened:?}");
        } else {
            assert_eq!(opened.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        }
    }
    fn child(endpoint: &str, allow: bool) {
        let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "services::canonical_node::pipe::tests::pipe_client",
            "--nocapture",
        ])
        .env("CANONICAL_CHILD_TEST_PIPE", endpoint)
        .env_remove("CANONICAL_CHILD_TEST_ALLOW");
        if allow {
            cmd.env("CANONICAL_CHILD_TEST_ALLOW", "1");
        }
        let result = cmd.output().unwrap();
        assert!(
            result.status.success() && String::from_utf8_lossy(&result.stdout).contains("1 passed"),
            "{result:?}"
        );
    }
    #[tokio::test]
    async fn actual_dacl_on_first_and_replacement_and_denied_child() {
        let user = process_sid().unwrap();
        let endpoint = format!(r"\\.\pipe\soulauth-canonical-{}", uuid::Uuid::new_v4());
        // Grant this process's account only the Node ACE. SYSTEM stands in for the writer.
        let grant = Access {
            service: "S-1-5-18".into(),
            node: node_sid(&user).unwrap(),
        };
        let first = grant.create(&endpoint, true).unwrap();
        child(&endpoint, true);
        first.connect().await.unwrap();
        drop(first);
        // The production writer creates the replacement while the prior instance is live.
        let endpoint = format!("{endpoint}-writer");
        let writer = Access {
            service: user.clone(),
            node: "S-1-5-19".into(),
        };
        let first = writer.create(&endpoint, true).unwrap();
        child(&endpoint, true);
        first.connect().await.unwrap();
        let next = writer.create(&endpoint, false).unwrap();
        drop(first);
        child(&endpoint, true);
        next.connect().await.unwrap();
        drop(next);
        // Both allowed identities are different from the local test client.
        let endpoint = format!("{endpoint}-excluded");
        let other = Access {
            service: "S-1-5-18".into(),
            node: "S-1-5-19".into(),
        };
        assert_ne!(user, other.service);
        assert_ne!(user, other.node);
        let _held = other.create(&endpoint, true).unwrap();
        child(&endpoint, false);
    }
}
