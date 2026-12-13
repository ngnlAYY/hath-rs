//! Client credentials from environment variables, `<data-dir>/client_login`, or terminal prompt.

use std::io::{self, BufRead, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::{env, fs};

use hath_protocol::sign::Credentials;
use tokio::task;
use tracing::{info, warn};

use crate::logging;

pub(super) const CLIENT_LOGIN_FILENAME: &str = "client_login";
const ID_VAR: &str = "HATH_CLIENT_ID";
const KEY_VAR: &str = "HATH_CLIENT_KEY";
const MIN_CLIENT_ID: u32 = 1000;

pub(super) async fn load(data_dir: &Path) -> io::Result<Credentials> {
    load_from(env::var(ID_VAR).ok(), env::var(KEY_VAR).ok(), data_dir).await
}

/// 环境变量给了 ID 或密钥就只认环境变量；都没给时读文件，再不行就请人输入。
async fn load_from(id: Option<String>, key: Option<String>, dir: &Path) -> io::Result<Credentials> {
    if id.is_some() || key.is_some() {
        return id
            .zip(key)
            .and_then(|(id, key)| Credentials::new(id.trim().parse().ok()?, key.trim()))
            .ok_or_else(|| {
                io::Error::other(format!(
                    "{ID_VAR} and {KEY_VAR} must both be set, to the numeric client ID and the 20-character key"
                ))
            });
    }
    let path = dir.join(CLIENT_LOGIN_FILENAME);
    if let Some(credentials) = from_file(&path) {
        return Ok(credentials);
    }
    enter(dir).await?.ok_or_else(|| {
        io::Error::other(format!(
            "no client credentials: set {ID_VAR} and {KEY_VAR}, or put <id>-<key> in {}",
            path.display()
        ))
    })
}

/// 有终端时请人输入 ID 和密钥，存进 `<data_dir>/client_login`；没有终端就是 `None`。
pub(super) async fn enter(data_dir: &Path) -> io::Result<Option<Credentials>> {
    let path = data_dir.join(CLIENT_LOGIN_FILENAME);
    let asking = task::spawn_blocking(move || {
        if !io::stdin().is_terminal() {
            return Ok(None);
        }
        logging::flush();
        prompt(&mut io::stdin().lock(), &mut io::stdout(), &path).map(Some)
    });
    asking.await.map_err(io::Error::other)?
}

fn save(path: &Path, credentials: &Credentials) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true).mode(0o600);
    options.open(path)?.write_all(credentials.client_login().as_bytes())
}

fn from_file(path: &Path) -> Option<Credentials> {
    let content = match fs::read_to_string(path) {
        Ok(content) => content,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return None,
        Err(error) => {
            warn!("Could not read {}: {error}", path.display());
            return None;
        }
    };
    let credentials = Credentials::parse(&content);
    match credentials {
        Some(_) => info!("Loaded login settings from {}", path.display()),
        None => warn!("{} does not hold a valid <id>-<key>", path.display()),
    }
    credentials
}

/// 问到合格的 ID 和密钥为止，存进 `path`：存不下只提醒，照样用。
fn prompt(input: &mut impl BufRead, out: &mut impl Write, path: &Path) -> io::Result<Credentials> {
    writeln!(
        out,
        "Before you can use this client, you will have to register it at https://e-hentai.org/hentaiathome.php\n\
         IMPORTANT: YOU NEED A SEPARATE IDENT FOR EACH CLIENT YOU WANT TO RUN.\n\
         DO NOT ENTER AN IDENT THAT WAS ASSIGNED FOR A DIFFERENT CLIENT UNLESS IT HAS BEEN RETIRED.\n\
         After registering, enter your ID and Key below to start your client.\n\
         (You will only have to do this once.)\n"
    )?;
    let id = loop {
        match ask(input, out, "Enter Client ID")?.parse::<u32>() {
            Ok(id) if id >= MIN_CLIENT_ID => break id,
            _ => writeln!(out, "Invalid Client ID. Please try again.")?,
        }
    };
    let credentials = loop {
        match Credentials::new(id, &ask(input, out, "Enter Client Key")?) {
            Some(credentials) => break credentials,
            None => writeln!(
                out,
                "Invalid Client Key, it must be exactly 20 alphanumerical characters. Please try again."
            )?,
        }
    };
    if let Err(error) = save(path, &credentials) {
        warn!("Could not write {}: {error}", path.display());
    }
    Ok(credentials)
}

fn ask(input: &mut impl BufRead, output: &mut impl Write, question: &str) -> io::Result<String> {
    write!(output, "{question}: ")?;
    output.flush()?;
    let mut line = String::new();
    if input.read_line(&mut line)? == 0 {
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    Ok(line.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const LOGIN: &str = "12345-abcdefghij0123456789";
    const KEY: &str = "abcdefghij0123456789";

    #[tokio::test]
    async fn credentials_come_from_the_environment_or_else_the_file() {
        let var = |v: &str| Some(v.to_owned());
        let dir = tempfile::tempdir().unwrap();
        let login = load_from(var(" 12345 "), var(&format!("{KEY}\n")), dir.path()).await;
        assert_eq!(login.unwrap().client_login(), LOGIN);
        for (id, key) in [
            (var("12345"), None),
            (None, var(KEY)),
            (var("abc"), var(KEY)),
            (var("12345"), var("too short")),
        ] {
            assert!(load_from(id, key, dir.path()).await.is_err());
        }
        if !io::stdin().is_terminal() {
            assert!(load_from(None, None, dir.path()).await.is_err());
            assert!(enter(dir.path()).await.unwrap().is_none());
        }

        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        assert!(from_file(dir.path()).is_none());
        fs::write(&path, "not a login").unwrap();
        assert!(from_file(&path).is_none());
        let saved = |path: &Path| save(path, &Credentials::parse(LOGIN).unwrap());
        fs::write(&path, format!("{LOGIN} and trailing")).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
        saved(&path).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), LOGIN);
        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
        assert_eq!(load_from(None, None, dir.path()).await.unwrap().client_login(), LOGIN);
        // 新写的文件只有自己能读：里面是密钥
        saved(&dir.path().join("fresh")).unwrap();
        assert_eq!(fs::metadata(dir.path().join("fresh")).unwrap().permissions().mode() & 0o077, 0);
        assert!(saved(&dir.path().join("no_dir/login")).is_err());
    }

    #[test]
    fn the_prompt_asks_again_until_the_answers_are_valid() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        let mut input: &[u8] = b"abc\n999\n 12345 \ntoo short\nabcdefghij0123456789\n";
        let mut output = Vec::new();
        assert_eq!(prompt(&mut input, &mut output, &path).unwrap().client_login(), LOGIN);
        assert_eq!(fs::read_to_string(&path).unwrap(), LOGIN);
        let text = String::from_utf8(output).unwrap();
        let asked = |question| text.matches(question).count();
        assert_eq!((asked("Enter Client ID: "), asked("Enter Client Key: ")), (3, 2));
        for mut cut_short in [b"".as_slice(), b"12345\n"] {
            let error = prompt(&mut cut_short, &mut Vec::new(), &path).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
        }
    }
}
