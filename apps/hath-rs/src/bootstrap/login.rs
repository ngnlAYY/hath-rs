//! Client credentials from environment variables, `<data-dir>/client_login`, or terminal prompt.

use std::io::{self, BufRead, IsTerminal, Write};
#[cfg(unix)]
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

async fn load_from(
    id: Option<String>,
    key: Option<String>,
    data_dir: &Path,
) -> io::Result<Credentials> {
    if let Some(credentials) = from_env(id, key)? {
        return Ok(credentials);
    }
    let path = data_dir.join(CLIENT_LOGIN_FILENAME);
    if let Some(credentials) = from_file(&path) {
        return Ok(credentials);
    }
    enter(&path).await?.ok_or_else(|| {
        io::Error::other(format!(
            "no client credentials: set {ID_VAR} and {KEY_VAR}, or put <id>-<key> in {}",
            path.display()
        ))
    })
}

pub(super) async fn renew(data_dir: &Path) -> io::Result<Option<Credentials>> {
    enter(&data_dir.join(CLIENT_LOGIN_FILENAME)).await
}

async fn enter(path: &Path) -> io::Result<Option<Credentials>> {
    if !io::stdin().is_terminal() {
        return Ok(None);
    }
    let asking = task::spawn_blocking(|| {
        logging::flush();
        prompt(&mut io::stdin().lock(), &mut io::stdout())
    });
    let credentials = asking.await.map_err(io::Error::other)??;
    if let Err(error) = save(path, &credentials) {
        warn!("Could not write {}: {error}", path.display());
    }
    Ok(Some(credentials))
}

fn save(path: &Path, credentials: &Credentials) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)?.write_all(credentials.client_login().as_bytes())
}

fn from_env(id: Option<String>, key: Option<String>) -> io::Result<Option<Credentials>> {
    if id.is_none() && key.is_none() {
        return Ok(None);
    }
    id.zip(key)
        .and_then(|(id, key)| Credentials::new(id.trim().parse().ok()?, key.trim()))
        .map(Some)
        .ok_or_else(|| {
            io::Error::other(format!(
                "{ID_VAR} and {KEY_VAR} must both be set, to the numeric client ID and the 20-character key"
            ))
        })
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

fn prompt(input: &mut impl BufRead, output: &mut impl Write) -> io::Result<Credentials> {
    writeln!(
        output,
        "Before you can use this client, you will have to register it at https://e-hentai.org/hentaiathome.php\n\
         IMPORTANT: YOU NEED A SEPARATE IDENT FOR EACH CLIENT YOU WANT TO RUN.\n\
         DO NOT ENTER AN IDENT THAT WAS ASSIGNED FOR A DIFFERENT CLIENT UNLESS IT HAS BEEN RETIRED.\n\
         After registering, enter your ID and Key below to start your client.\n\
         (You will only have to do this once.)\n"
    )?;
    let id = loop {
        match ask(input, output, "Enter Client ID")?.parse::<u32>() {
            Ok(id) if id >= MIN_CLIENT_ID => break id,
            _ => writeln!(output, "Invalid Client ID. Please try again.")?,
        }
    };
    loop {
        match Credentials::new(id, &ask(input, output, "Enter Client Key")?) {
            Some(credentials) => return Ok(credentials),
            None => writeln!(
                output,
                "Invalid Client Key, it must be exactly 20 alphanumerical characters. Please try again."
            )?,
        }
    }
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
    use super::*;

    const LOGIN: &str = "12345-abcdefghij0123456789";

    #[test]
    fn env_and_file_and_save_behavior() {
        let var = |v: &str| Some(v.to_owned());
        assert!(from_env(None, None).unwrap().is_none());
        assert_eq!(
            from_env(var(" 12345 "), var("abcdefghij0123456789\n"))
                .unwrap()
                .unwrap()
                .client_login(),
            LOGIN
        );
        for pair in [
            (var("12345"), None),
            (None, var("abcdefghij0123456789")),
            (var("abc"), var("abcdefghij0123456789")),
            (var("12345"), var("too short")),
        ] {
            assert!(from_env(pair.0, pair.1).is_err());
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        assert!(from_file(&path).is_none());
        fs::create_dir(dir.path().join("subdir")).unwrap();
        assert!(from_file(&dir.path().join("subdir")).is_none());

        fs::write(&path, "not a login").unwrap();
        assert!(from_file(&path).is_none());

        fs::write(&path, format!("{LOGIN} and trailing")).unwrap();
        save(&path, &Credentials::parse(LOGIN).unwrap()).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), LOGIN);
        assert_eq!(from_file(&path).unwrap().client_login(), LOGIN);

        assert!(
            save(&dir.path().join("no_dir/login"), &Credentials::parse(LOGIN).unwrap()).is_err()
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let p2 = dir.path().join("new_login");
            save(&p2, &Credentials::parse(LOGIN).unwrap()).unwrap();
            assert_eq!(fs::metadata(&p2).unwrap().permissions().mode() & 0o077, 0);

            fs::set_permissions(&p2, fs::Permissions::from_mode(0o640)).unwrap();
            save(&p2, &Credentials::parse(LOGIN).unwrap()).unwrap();
            assert_eq!(fs::metadata(&p2).unwrap().permissions().mode() & 0o777, 0o640);
        }
    }

    #[test]
    fn prompt_validates_and_handles_eof() {
        let mut input: &[u8] = b"abc\n999\n 12345 \ntoo short\nabcdefghij0123456789\n";
        let mut output = Vec::new();
        assert_eq!(prompt(&mut input, &mut output).unwrap().client_login(), LOGIN);
        let text = String::from_utf8(output).unwrap();
        assert_eq!(text.matches("Enter Client ID: ").count(), 3);
        assert_eq!(text.matches("Enter Client Key: ").count(), 2);

        for eof_input in [b"".as_slice(), b"12345\n".as_slice()] {
            let mut slice = eof_input;
            let err = prompt(&mut slice, &mut Vec::new()).err().unwrap();
            assert_eq!(err.kind(), io::ErrorKind::UnexpectedEof);
        }
    }

    #[tokio::test]
    async fn load_from_sources_and_renew() {
        let dir = tempfile::tempdir().unwrap();
        let creds =
            load_from(Some("12345".into()), Some("abcdefghij0123456789".into()), dir.path())
                .await
                .unwrap();
        assert_eq!(creds.client_login(), LOGIN);

        if !io::stdin().is_terminal() {
            assert!(load_from(None, None, dir.path()).await.is_err());
            assert!(renew(dir.path()).await.unwrap().is_none());
        }

        fs::write(dir.path().join(CLIENT_LOGIN_FILENAME), LOGIN).unwrap();
        assert_eq!(load_from(None, None, dir.path()).await.unwrap().client_login(), LOGIN);
    }
}
