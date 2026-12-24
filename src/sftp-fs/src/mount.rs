use crate::ssh::{self, Session2};
use crate::tunnel::TunnelConfig;
use ic_plugin_api::{IcBytes, IcFsHandle, IcFsVTable, IC_ERR_INIT_FAILED, IC_OK};
use ic_plugin_connection::{
    held, reported, vtable, wanted, Entry, Reader, Server, Settings, Writer,
};
use std::os::raw::{c_char, c_int};

pub struct Ssh(ssh::Mount);

fn tunnel_of(settings: &Settings) -> Option<TunnelConfig> {
    settings.flag("use_tunnel").then(|| TunnelConfig {
        host: settings.text("tunnel_host"),
        port: settings.port("tunnel_port", 22),
        user: settings.text("tunnel_user"),
        auth_type: settings.text("tunnel_auth_type"),
        pass: settings.text("tunnel_pass"),
        key_path: settings.text("tunnel_key_path"),
        passphrase: settings.text("tunnel_passphrase"),
        connect_timeout: settings.connect_timeout(),
        request_timeout: settings.request_timeout(),
    })
}

impl Ssh {
    fn noted<T>(
        &mut self,
        what: String,
        work: impl FnMut(&Session2) -> Result<T, String>,
    ) -> Result<T, String> {
        self.0
            .with(work)
            .inspect_err(|reason| crate::note(&what, reason))
    }
}

impl Server for Ssh {
    type Reader = Remote;
    type Writer = Remote;

    fn open(settings: &Settings) -> Option<Self> {
        let Some(host) = settings.text("host") else {
            crate::note("open", "the connection settings have no host");
            return None;
        };
        Some(Self(ssh::Mount::new(ssh::Config {
            host,
            port: settings.port("port", 22),
            user: settings.text("user").unwrap_or_default(),
            pass: settings.text("pass"),
            key_path: settings.text("key_path"),
            passphrase: settings.text("passphrase"),
            tunnel: tunnel_of(settings),
            connect_timeout: settings.connect_timeout(),
            request_timeout: settings.request_timeout(),
        })))
    }

    fn list(&mut self, path: &str) -> Result<Vec<Entry>, String> {
        self.noted(format!("list {path}"), |session| session.list(path))
    }

    fn read(&mut self, path: &str) -> Result<Vec<u8>, String> {
        self.noted(format!("read {path}"), |session| session.read(path))
    }

    fn write(&mut self, path: &str, bytes: &[u8]) -> Result<(), String> {
        self.noted(format!("write {path}"), |session| {
            session.write(path, bytes)
        })
    }

    fn create_dir(&mut self, path: &str) -> Result<(), String> {
        self.noted(format!("create folder {path}"), |session| {
            session.create_dir(path)
        })
    }

    fn remove(&mut self, path: &str) -> Result<(), String> {
        self.noted(format!("remove {path}"), |session| session.remove(path))
    }

    fn rename(&mut self, from: &str, to: &str) -> Result<(), String> {
        self.noted(format!("rename {from} -> {to}"), |session| {
            session.rename(from, to)
        })
    }

    fn open_read(&mut self, path: &str) -> Result<Remote, String> {
        self.0.with(|session| session.open(path)).map(Remote)
    }

    fn open_write(&mut self, path: &str, _size: u64) -> Result<Remote, String> {
        self.0.with(|session| session.create(path)).map(Remote)
    }

    fn vtable() -> IcFsVTable {
        IcFsVTable {
            shell_open: Some(shell_open),
            shell_read: Some(shell_read),
            shell_write: Some(shell_write),
            shell_resize: Some(shell_resize),
            shell_close: Some(shell_close),
            set_permissions: Some(set_permissions),
            ..vtable::<Self>()
        }
    }
}

pub struct Remote(ssh2::File);

impl Remote {
    fn closed(mut self) -> Result<(), String> {
        self.0.close().map_err(|e| e.to_string())
    }
}

impl Reader for Remote {
    fn read(&mut self, into: &mut [u8]) -> Result<usize, String> {
        std::io::Read::read(&mut self.0, into).map_err(|e| e.to_string())
    }

    fn finish(self) -> Result<(), String> {
        self.closed()
    }
}

impl Writer for Remote {
    fn write(&mut self, from: &[u8]) -> Result<usize, String> {
        std::io::Write::write(&mut self.0, from).map_err(|e| e.to_string())
    }

    fn finish(self) -> Result<(), String> {
        self.closed()
    }
}

extern "C" fn set_permissions(handle: IcFsHandle, path: *const c_char, mode: u32) -> c_int {
    unsafe {
        let path = wanted(path);
        reported::<Ssh>(handle, |ssh| {
            ssh.noted(format!("chmod {mode:o} {path}"), |session| {
                session.set_permissions(&path, mode)
            })
        })
    }
}

pub extern "C" fn shell_open(
    handle: IcFsHandle,
    cwd: *const c_char,
    rows: u32,
    cols: u32,
) -> ic_plugin_api::IcShellHandle {
    let opened = unsafe {
        let cwd = wanted(cwd);
        held::<Ssh, _>(handle, |ssh| {
            let shell = crate::shell::Shell::open(
                ssh.0.config(),
                ssh.0.endpoint(),
                crate::shell::starts_in(&cwd),
                rows.max(1) as u16,
                cols.max(1) as u16,
            );
            Box::into_raw(Box::new(shell)) as ic_plugin_api::IcShellHandle
        })
    };
    opened.unwrap_or(std::ptr::null_mut())
}

pub extern "C" fn shell_read(shell: ic_plugin_api::IcShellHandle) -> IcBytes {
    if shell.is_null() {
        return IcBytes::EMPTY;
    }
    let open = unsafe { &mut *(shell as *mut crate::shell::Shell) };
    match open.take() {
        Some(bytes) => IcBytes {
            data: bytes.as_ptr(),
            len: bytes.len() as u64,
        },
        None => IcBytes::EMPTY,
    }
}

pub extern "C" fn shell_write(
    shell: ic_plugin_api::IcShellHandle,
    bytes: *const u8,
    len: u64,
) -> c_int {
    if shell.is_null() || bytes.is_null() || len == 0 {
        return IC_ERR_INIT_FAILED;
    }
    let open = unsafe { &*(shell as *const crate::shell::Shell) };
    let body = unsafe { std::slice::from_raw_parts(bytes, len as usize) }.to_vec();
    if open.send(body) {
        IC_OK
    } else {
        IC_ERR_INIT_FAILED
    }
}

pub extern "C" fn shell_resize(shell: ic_plugin_api::IcShellHandle, rows: u32, cols: u32) -> c_int {
    if shell.is_null() {
        return IC_ERR_INIT_FAILED;
    }
    let open = unsafe { &*(shell as *const crate::shell::Shell) };
    if open.resize(rows.max(1) as u16, cols.max(1) as u16) {
        IC_OK
    } else {
        IC_ERR_INIT_FAILED
    }
}

pub extern "C" fn shell_close(shell: ic_plugin_api::IcShellHandle) {
    if shell.is_null() {
        return;
    }
    drop(unsafe { Box::from_raw(shell as *mut crate::shell::Shell) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ic_plugin_connection::connection_vtable;
    use std::ffi::{CStr, CString};

    fn opened(settings: &str) -> Ssh {
        let parsed = Settings::parse(settings.as_bytes()).expect("JSON");
        Ssh::open(&parsed).unwrap_or_else(|| panic!("refused {settings}"))
    }

    fn tunnel_in(settings: &str) -> TunnelConfig {
        opened(settings).0.config().tunnel.clone().expect("tunnel")
    }

    fn mounted(settings: &str) -> IcFsHandle {
        let fs = Ssh::vtable();
        let open = connection_vtable::<Ssh>(&fs).open;
        let handle = open(
            settings.as_ptr(),
            settings.len() as u64,
            std::ptr::null_mut(),
        );
        assert!(!handle.is_null(), "refused {settings}");
        handle
    }

    fn close(handle: IcFsHandle) {
        (Ssh::vtable().close)(handle)
    }

    fn on<R>(handle: IcFsHandle, work: impl FnOnce(&mut Ssh) -> R) -> R {
        unsafe { held(handle, work) }.expect("a mount")
    }

    fn failure_of(handle: IcFsHandle) -> String {
        let text = (Ssh::vtable().last_error)(handle);
        assert!(!text.is_null(), "no failure recorded");
        unsafe { CStr::from_ptr(text) }
            .to_string_lossy()
            .into_owned()
    }

    #[test]
    fn the_tunnel_stays_off_unless_the_form_switches_it_on() {
        for settings in [
            r#"{"host":"sftp.example.org","user":"ivan","pass":"x","tunnel_host":"jump.example.org"}"#,
            r#"{"host":"sftp.example.org","user":"ivan","pass":"x","use_tunnel":"false","tunnel_host":"jump.example.org","tunnel_user":"bob"}"#,
        ] {
            let ssh = opened(settings);
            assert!(ssh.0.config().tunnel.is_none(), "{settings}");
            let direct = ssh.0.endpoint().resolve();
            assert_eq!(direct, Ok(("sftp.example.org".to_string(), 22)));
        }
    }

    #[test]
    fn a_tunnel_takes_the_ssh_port_when_the_form_leaves_it_out() {
        let tunnel = tunnel_in(
            r#"{"host":"sftp.example.org","user":"ivan","use_tunnel":"true","tunnel_host":"jump.example.org","tunnel_user":"bob"}"#,
        );
        assert_eq!(tunnel.port, 22);

        let tunnel = tunnel_in(
            r#"{"host":"sftp.example.org","user":"ivan","use_tunnel":true,"tunnel_host":"jump.example.org","tunnel_port":"2022","tunnel_user":"bob"}"#,
        );
        assert_eq!(tunnel.port, 2022);
    }

    #[test]
    fn a_tunnel_carries_a_key_or_a_password_as_the_form_chose() {
        let tunnel = tunnel_in(
            r#"{"host":"sftp.example.org","user":"ivan","use_tunnel":"true","tunnel_host":"jump.example.org","tunnel_user":"bob","tunnel_auth_type":"key","tunnel_key_path":"~/.ssh/jump","tunnel_passphrase":"p"}"#,
        );
        assert_eq!(tunnel.auth_type.as_deref(), Some("key"));
        assert_eq!(tunnel.key_path.as_deref(), Some("~/.ssh/jump"));
        assert_eq!(tunnel.passphrase.as_deref(), Some("p"));
        assert!(tunnel.pass.is_none());

        let tunnel = tunnel_in(
            r#"{"host":"sftp.example.org","user":"ivan","use_tunnel":"true","tunnel_host":"jump.example.org","tunnel_user":"bob","tunnel_auth_type":"password","tunnel_pass":"s"}"#,
        );
        assert_eq!(tunnel.auth_type.as_deref(), Some("password"));
        assert_eq!(tunnel.pass.as_deref(), Some("s"));
        assert!(tunnel.key_path.is_none());
    }

    #[test]
    fn a_tunnel_without_its_host_or_user_says_so() {
        for (settings, said) in [
            (
                r#"{"host":"sftp.example.org","user":"ivan","pass":"x","use_tunnel":"true","tunnel_user":"bob"}"#,
                "Tunnel host not configured",
            ),
            (
                r#"{"host":"sftp.example.org","user":"ivan","pass":"x","use_tunnel":"true","tunnel_host":"jump.example.org"}"#,
                "Tunnel user not configured",
            ),
        ] {
            assert_eq!(opened(settings).list("/"), Err(said.to_string()));
        }
    }

    fn closed_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port()
    }

    #[test]
    fn a_server_that_refuses_the_connection_is_reported_not_listed_as_empty() {
        let settings = serde_json::json!({
            "host": "127.0.0.1",
            "port": closed_port().to_string(),
            "user": "nobody",
            "pass": "never-sent",
        })
        .to_string();
        let why = opened(&settings).list("/").unwrap_err();
        assert!(why.starts_with("TCP Connect:"), "got {why}");
        assert!(!why.contains("never-sent"), "the password leaked into the reason");
    }

    #[test]
    fn a_jump_host_that_refuses_the_connection_is_reported_with_its_own_reason() {
        let settings = serde_json::json!({
            "host": "10.255.255.1",
            "port": "22",
            "user": "nobody",
            "pass": "never-sent",
            "use_tunnel": "true",
            "tunnel_host": "127.0.0.1",
            "tunnel_port": closed_port().to_string(),
            "tunnel_user": "jump",
            "tunnel_auth_type": "password",
            "tunnel_pass": "also-never-sent",
        })
        .to_string();
        let why = opened(&settings).list("/").unwrap_err();
        assert!(why.starts_with("Tunnel TCP connect error:"), "got {why}");
        assert!(!why.contains("never-sent"), "a password leaked into the reason");
    }

    #[test]
    fn a_chmod_on_a_null_handle_or_path_touches_nothing() {
        assert_ne!(
            set_permissions(std::ptr::null_mut(), c"/a".as_ptr(), 0o644),
            IC_OK
        );
        assert_ne!(
            set_permissions(std::ptr::null_mut(), std::ptr::null(), 0o644),
            IC_OK
        );
        let handle = mounted(
            r#"{"host":"sftp.example.org","user":"ivan","pass":"x","use_tunnel":"true","tunnel_user":"bob"}"#,
        );
        assert_ne!(set_permissions(handle, std::ptr::null(), 0o600), IC_OK);
        assert_eq!(failure_of(handle), "Tunnel host not configured");
        close(handle);
    }

    fn env(name: &str) -> Option<String> {
        std::env::var(name).ok().filter(|value| !value.is_empty())
    }

    fn need(name: &str) -> String {
        env(name).unwrap_or_else(|| panic!("{name} is not set"))
    }

    fn names(handle: IcFsHandle, dir: &str) -> Vec<String> {
        let found = on(handle, |ssh| ssh.list(dir)).unwrap_or_else(|why| panic!("{dir}: {why}"));
        found.into_iter().map(|entry| entry.name).collect()
    }

    fn at(path: &str) -> CString {
        CString::new(path).unwrap()
    }

    // IC_SFTP_E2E_HOST IC_SFTP_E2E_PORT IC_SFTP_E2E_USER IC_SFTP_E2E_PASS IC_SFTP_E2E_KEY IC_SFTP_E2E_DIR IC_SFTP_E2E_HOME IC_SFTP_E2E_TUNNEL_HOST IC_SFTP_E2E_TUNNEL_PORT IC_SFTP_E2E_TUNNEL_USER IC_SFTP_E2E_TUNNEL_PASS IC_SFTP_E2E_TUNNEL_KEY IC_SFTP_E2E_TUNNEL_PASSPHRASE
    fn e2e_settings(through_tunnel: bool) -> serde_json::Value {
        let mut settings = serde_json::json!({
            "host": need("IC_SFTP_E2E_HOST"),
            "port": env("IC_SFTP_E2E_PORT").unwrap_or_else(|| "22".to_string()),
            "user": need("IC_SFTP_E2E_USER"),
        });
        match (env("IC_SFTP_E2E_KEY"), env("IC_SFTP_E2E_PASS")) {
            (Some(key), _) => {
                settings["auth_type"] = "key".into();
                settings["key_path"] = key.into();
            }
            (None, Some(pass)) => settings["pass"] = pass.into(),
            (None, None) => panic!("IC_SFTP_E2E_KEY or IC_SFTP_E2E_PASS is not set"),
        }
        if !through_tunnel {
            return settings;
        }
        settings["use_tunnel"] = "true".into();
        settings["tunnel_host"] = need("IC_SFTP_E2E_TUNNEL_HOST").into();
        settings["tunnel_port"] = env("IC_SFTP_E2E_TUNNEL_PORT")
            .unwrap_or_else(|| "22".to_string())
            .into();
        settings["tunnel_user"] = need("IC_SFTP_E2E_TUNNEL_USER").into();
        match (
            env("IC_SFTP_E2E_TUNNEL_KEY"),
            env("IC_SFTP_E2E_TUNNEL_PASS"),
        ) {
            (Some(key), _) => {
                settings["tunnel_auth_type"] = "key".into();
                settings["tunnel_key_path"] = key.into();
                if let Some(phrase) = env("IC_SFTP_E2E_TUNNEL_PASSPHRASE") {
                    settings["tunnel_passphrase"] = phrase.into();
                }
            }
            (None, Some(pass)) => {
                settings["tunnel_auth_type"] = "password".into();
                settings["tunnel_pass"] = pass.into();
            }
            (None, None) => panic!("IC_SFTP_E2E_TUNNEL_KEY or IC_SFTP_E2E_TUNNEL_PASS is not set"),
        }
        settings
    }

    fn terminal_output(handle: IcFsHandle, cwd: &str, command: &[u8], until: &str) -> String {
        let shell = shell_open(handle, at(cwd).as_ptr(), 24, 80);
        assert!(!shell.is_null());
        assert_eq!(
            shell_write(shell, command.as_ptr(), command.len() as u64),
            IC_OK
        );
        let mut seen = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        while std::time::Instant::now() < deadline {
            let produced = shell_read(shell);
            assert!(
                !produced.data.is_null(),
                "the terminal ended: {}",
                String::from_utf8_lossy(&seen)
            );
            seen.extend_from_slice(produced.as_slice());
            if String::from_utf8_lossy(&seen).contains(until) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        shell_close(shell);
        String::from_utf8_lossy(&seen).into_owned()
    }

    #[test]
    #[ignore = "needs a jump host and a target; see the variables above"]
    fn a_tunnelled_mount_lists_writes_reads_renames_removes_and_opens_a_terminal() {
        let dir = need("IC_SFTP_E2E_DIR");
        let handle = mounted(&e2e_settings(true).to_string());
        let within = |name: &str| format!("{}/{name}", dir.trim_end_matches('/'));
        let file = format!("ic-sftp-e2e-{}.txt", std::process::id());
        let moved = format!("ic-sftp-e2e-{}-renamed.txt", std::process::id());

        names(handle, &dir);
        let tunnel_port = on(handle, |ssh| ssh.0.tunnel_port());
        assert!(
            tunnel_port.is_some(),
            "the listing did not go through a tunnel"
        );

        let body = b"through the jump host\n";
        on(handle, |ssh| ssh.write(&within(&file), body)).unwrap();
        assert_eq!(on(handle, |ssh| ssh.read(&within(&file))).unwrap(), body);
        on(handle, |ssh| ssh.rename(&within(&file), &within(&moved))).unwrap();
        let after = names(handle, &dir);
        assert!(
            after.contains(&moved) && !after.contains(&file),
            "{after:?}"
        );
        on(handle, |ssh| ssh.remove(&within(&moved))).unwrap();
        assert!(!names(handle, &dir).contains(&moved));
        assert_eq!(
            on(handle, |ssh| ssh.0.tunnel_port()),
            tunnel_port,
            "the live tunnel was not reused"
        );

        let said = terminal_output(
            handle,
            &dir,
            b"echo ic-sftp-e2e-$((40+2)); pwd\n",
            "ic-sftp-e2e-42",
        );
        assert!(said.contains("ic-sftp-e2e-42"), "{said}");
        close(handle);

        let port = tunnel_port.unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::net::TcpStream::connect(("127.0.0.1", port)).is_ok() {
            assert!(
                std::time::Instant::now() < deadline,
                "the tunnel outlived its mount"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }

    fn walks_the_server_by_its_own_paths(through_tunnel: bool) {
        let home = need("IC_SFTP_E2E_HOME");
        let home = home.trim_end_matches('/');
        let user = home.rsplit('/').next().unwrap().to_string();
        let docs = format!("{home}/docs");
        let inner = format!("{docs}/inner");
        let handle = mounted(&e2e_settings(through_tunnel).to_string());

        let root = names(handle, "/");
        assert!(
            ["home", "etc", "usr"]
                .iter()
                .all(|name| root.contains(&name.to_string())),
            "/ is not the server root: {root:?}"
        );
        assert!(!root.contains(&"docs".to_string()), "{root:?}");
        assert_eq!(
            on(handle, |ssh| ssh.0.tunnel_port()).is_some(),
            through_tunnel
        );
        assert!(names(handle, "").contains(&"docs".to_string()));
        assert!(names(handle, "/home").contains(&user));
        assert!(names(handle, home).contains(&"docs".to_string()));
        let mine = format!(
            "{}-{}",
            std::process::id(),
            if through_tunnel { "tunnelled" } else { "direct" }
        );
        let fresh = format!("{docs}/fresh-{mine}.txt");
        let moved = format!("{docs}/moved-{mine}.txt");
        let made = format!("{docs}/made-{mine}");
        let leaf = |path: &str| path.rsplit('/').next().unwrap().to_string();
        let left_clean = |listed: &[String]| {
            listed.contains(&"inner".to_string())
                && [&fresh, &moved, &made]
                    .iter()
                    .all(|path| !listed.contains(&leaf(path)))
        };
        let before = names(handle, &docs);
        assert!(left_clean(&before), "{before:?}");
        assert_eq!(names(handle, &inner), vec!["file.txt".to_string()]);
        assert_eq!(
            on(handle, |ssh| ssh.read(&format!("{inner}/file.txt"))).unwrap(),
            b"ic-sftp-e2e\n"
        );

        let body = b"written into docs\n";
        on(handle, |ssh| ssh.write(&fresh, body)).unwrap();
        on(handle, |ssh| ssh.rename(&fresh, &moved)).unwrap();
        assert_eq!(on(handle, |ssh| ssh.read(&moved)).unwrap(), body);
        on(handle, |ssh| ssh.create_dir(&made)).unwrap();
        let after = names(handle, &docs);
        assert!(
            after.contains(&leaf(&moved))
                && after.contains(&leaf(&made))
                && !after.contains(&leaf(&fresh)),
            "{after:?}"
        );
        assert!(!names(handle, home).contains(&leaf(&moved)));

        let mode_of = |name: String| {
            on(handle, |ssh| ssh.list(&docs))
                .unwrap()
                .into_iter()
                .find(|entry| entry.name == name)
                .and_then(|entry| entry.permissions)
                .map(|mode| mode & 0o7777)
        };
        let stat_on_server = |paths: &str, until: &str| {
            let command = format!("stat -c 'mode:%a:%n' {paths}\n");
            terminal_output(handle, &docs, command.as_bytes(), until)
        };
        for (path, mode) in [(&moved, 0o640), (&made, 0o750)] {
            assert_eq!(
                set_permissions(handle, at(path).as_ptr(), mode),
                IC_OK,
                "{}",
                failure_of(handle)
            );
            assert_eq!(mode_of(leaf(path)), Some(mode), "{path}");
        }
        let said = stat_on_server(&format!("{moved} {made}"), &format!("mode:750:{made}"));
        assert!(
            said.contains(&format!("mode:640:{moved}"))
                && said.contains(&format!("mode:750:{made}")),
            "{said}"
        );
        assert_eq!(set_permissions(handle, at(&moved).as_ptr(), 0o600), IC_OK);
        assert_eq!(mode_of(leaf(&moved)), Some(0o600));
        let said = stat_on_server(&moved, &format!("mode:600:{moved}"));
        assert!(said.contains(&format!("mode:600:{moved}")), "{said}");
        let missing = format!("{docs}/missing-{mine}");
        assert_ne!(set_permissions(handle, at(&missing).as_ptr(), 0o644), IC_OK);
        assert!(!failure_of(handle).is_empty());

        on(handle, |ssh| ssh.remove(&moved)).unwrap();
        on(handle, |ssh| ssh.remove(&made)).unwrap();
        let cleared = names(handle, &docs);
        assert!(left_clean(&cleared), "{cleared:?}");

        for (from, up, holds) in [
            (inner.as_str(), docs.as_str(), "inner"),
            (docs.as_str(), home, "docs"),
            (home, "/home", user.as_str()),
            ("/home", "/", "home"),
        ] {
            assert!(
                !names(handle, from).is_empty() && names(handle, up).contains(&holds.to_string()),
                "going up from {from} to {up}"
            );
        }
        assert!(!names(handle, "/").contains(&"docs".to_string()));

        for (cwd, shown) in [(docs.as_str(), docs.as_str()), ("/", "/")] {
            let marker = format!("at:{shown}\r\n");
            let said = terminal_output(handle, cwd, b"printf 'at:%s\\n' \"$PWD\"\n", &marker);
            assert!(said.contains(&marker), "opened at {cwd}: {said}");
        }
        close(handle);
    }

    fn streams_a_file_it_wrote(through_tunnel: bool) {
        let home = need("IC_SFTP_E2E_HOME");
        let home = home.trim_end_matches('/');
        let path = format!(
            "{home}/ic-sftp-streaming-{}-{through_tunnel}.bin",
            std::process::id()
        );
        let handle = mounted(&e2e_settings(through_tunnel).to_string());

        let body = vec![b'x'; 3 * 1024 * 1024];

        let mut out = on(handle, |ssh| ssh.open_write(&path, 0)).unwrap();
        let mut sent = 0usize;
        let mut writes = 0;
        while sent < body.len() {
            let took = out.write(&body[sent..]).unwrap();
            assert!(took > 0, "writing at {sent}");
            sent += took;
            writes += 1;
        }
        Writer::finish(out).unwrap();
        assert_eq!(sent, body.len());

        let mut input = on(handle, |ssh| ssh.open_read(&path)).unwrap();
        let mut got = Vec::new();
        let mut window = vec![0u8; 256 * 1024];
        let mut positions = Vec::new();
        loop {
            let n = input.read(&mut window).unwrap();
            if n == 0 {
                break;
            }
            got.extend_from_slice(&window[..n]);
            positions.push(got.len());
        }
        Reader::finish(input).unwrap();

        assert_eq!(got, body, "every byte comes back as it was written");
        assert!(
            positions.len() > 1,
            "a file this size is seen arriving, not handed over at the end: {positions:?}"
        );
        for pair in positions.windows(2) {
            assert!(pair[1] > pair[0], "the position only grows: {positions:?}");
        }
        assert!(writes > 1, "and it is fed in as it goes, not in one lump");

        on(handle, |ssh| ssh.remove(&path)).unwrap();
        close(handle);
    }

    #[test]
    #[ignore = "needs IC_SFTP_E2E_HOME on a writable server"]
    fn a_direct_mount_streams_a_file_and_shows_how_far_it_has_got() {
        streams_a_file_it_wrote(false);
    }

    #[test]
    #[ignore = "needs IC_SFTP_E2E_HOME on a writable server, behind a jump host"]
    fn a_tunnelled_mount_streams_a_file_and_shows_how_far_it_has_got() {
        streams_a_file_it_wrote(true);
    }

    #[test]
    #[ignore = "needs IC_SFTP_E2E_HOME holding docs/inner/file.txt that reads ic-sftp-e2e"]
    fn a_direct_mount_walks_the_server_by_its_own_paths() {
        walks_the_server_by_its_own_paths(false);
    }

    #[test]
    #[ignore = "needs IC_SFTP_E2E_HOME holding docs/inner/file.txt that reads ic-sftp-e2e, behind a jump host"]
    fn a_tunnelled_mount_walks_the_server_by_its_own_paths() {
        walks_the_server_by_its_own_paths(true);
    }

    #[test]
    fn a_failure_is_handed_over_once_and_then_forgotten() {
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let settings = format!(r#"{{"host":"127.0.0.1","port":"{port}","user":"nobody","pass":"never-sent"}}"#);
        let handle = mounted(&settings);
        let fs = Ssh::vtable();
        assert!((fs.last_error)(handle).is_null(), "nothing has failed yet");
        assert_eq!((fs.list)(handle, c"/".as_ptr()).count, 0);
        assert!(
            !(fs.last_error)(handle).is_null(),
            "the failed listing gave no reason"
        );
        assert!(
            (fs.last_error)(handle).is_null(),
            "the same failure was reported twice"
        );
        close(handle);
    }
}
