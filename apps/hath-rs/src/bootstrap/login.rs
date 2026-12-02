//! 客户端凭据的来源：环境变量、数据目录里的 client_login 文件、终端输入。

use std::io::{self, BufRead, IsTerminal, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::{env, fs};

use tokio::task;

use hath_protocol::sign::Credentials;
use tracing::{info, warn};

use crate::logging;

/// 数据目录里保存凭据的文件名，与官方客户端相同。
pub(super) const CLIENT_LOGIN_FILENAME: &str = "client_login";

const ID_VAR: &str = "HATH_CLIENT_ID";
const KEY_VAR: &str = "HATH_CLIENT_KEY";

/// 手工输入时接受的最小 ID，与官方客户端相同。
const MIN_CLIENT_ID: u32 = 1000;

/// 依次尝试环境变量、client_login 文件和终端输入。
///
/// 没有终端时不等待输入而是直接报错，这样容器里缺少凭据能立刻看出来。
pub(super) async fn load(data_dir: &Path) -> io::Result<Credentials> {
    if let Some(credentials) = from_env(env::var(ID_VAR).ok(), env::var(KEY_VAR).ok())? {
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

/// 服务器不认手上的凭据时，到终端上另问一份。没有终端可问时是 None。
pub(super) async fn renew(data_dir: &Path) -> io::Result<Option<Credentials>> {
    enter(&data_dir.join(CLIENT_LOGIN_FILENAME)).await
}

/// 在终端上问出凭据，存进 path。没有终端可问时是 None。
async fn enter(path: &Path) -> io::Result<Option<Credentials>> {
    if !io::stdin().is_terminal() {
        return Ok(None);
    }
    // 等人输入的时候不能占着运行时的线程，不然这期间按 Ctrl+C 没有人理
    let asking = task::spawn_blocking(|| {
        // 已经记下的日志先打出来，不然它们会落在问话的后面
        logging::flush();
        prompt(&mut io::stdin().lock(), &mut io::stdout())
    });
    let credentials = asking.await.map_err(io::Error::other)??;
    if let Err(error) = save(path, &credentials) {
        warn!("Could not write {}: {error}", path.display());
    }
    Ok(Some(credentials))
}

/// 把凭据存进 path。里面有密钥：文件是这里新建的话，只有本用户读得了；原来就有的，权限
/// 是用户自己定的，不动它。
fn save(path: &Path, credentials: &Credentials) -> io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)?.write_all(credentials.client_login().as_bytes())
}

/// 环境变量里的凭据。两个变量都没有设置时是 None；只设置了一个或取值不合规是错误。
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

/// client_login 文件里的凭据；文件不存在、读不了或内容不合规时是 None。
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

/// 在终端上询问 ID 和密钥，直到两者都合规。输入中途结束时返回错误。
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

/// 打印提示并读取一行，去掉首尾空白。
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
    fn environment_needs_both_variables() {
        let var = |value: &str| Some(value.to_owned());
        assert!(from_env(None, None).unwrap().is_none());

        let credentials = from_env(var(" 12345 "), var("abcdefghij0123456789\n")).unwrap();
        assert_eq!(credentials.unwrap().client_login(), LOGIN);

        assert!(from_env(var("12345"), None).is_err());
        assert!(from_env(None, var("abcdefghij0123456789")).is_err());
        assert!(from_env(var("abc"), var("abcdefghij0123456789")).is_err());
        assert!(from_env(var("12345"), var("too short")).is_err());
    }

    #[test]
    fn reads_the_client_login_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        assert!(from_file(&path).is_none());

        fs::write(&path, "not a login").unwrap();
        assert!(from_file(&path).is_none());

        fs::write(&path, LOGIN).unwrap();
        assert_eq!(from_file(&path).unwrap().client_login(), LOGIN);
    }

    #[test]
    fn the_saved_login_can_be_read_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        // 原来的内容更长：存完不能留着它的尾巴
        fs::write(&path, format!("{LOGIN} and something left over")).unwrap();

        save(&path, &Credentials::parse(LOGIN).unwrap()).unwrap();

        assert_eq!(fs::read_to_string(&path).unwrap(), LOGIN);
        assert_eq!(from_file(&path).unwrap().client_login(), LOGIN);
    }

    #[cfg(unix)]
    #[test]
    fn a_newly_saved_login_is_readable_by_its_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);

        save(&path, &Credentials::parse(LOGIN).unwrap()).unwrap();

        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "the file is open to others: {mode:o}");
    }

    #[cfg(unix)]
    #[test]
    fn saving_keeps_the_permissions_of_a_file_that_was_already_there() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CLIENT_LOGIN_FILENAME);
        fs::write(&path, "an old login").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();

        save(&path, &Credentials::parse(LOGIN).unwrap()).unwrap();

        assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o640);
    }

    #[test]
    fn prompt_repeats_until_the_input_is_valid() {
        let mut input: &[u8] = b"abc\n999\n 12345 \ntoo short\nabcdefghij0123456789\n";
        let mut output = Vec::new();
        let credentials = prompt(&mut input, &mut output).unwrap();
        assert_eq!(credentials.client_login(), LOGIN);

        let output = String::from_utf8(output).unwrap();
        assert_eq!(output.matches("Enter Client ID: ").count(), 3);
        assert_eq!(output.matches("Enter Client Key: ").count(), 2);
    }

    #[test]
    fn prompt_fails_when_the_input_ends() {
        let mut input: &[u8] = b"12345\n";
        let error = prompt(&mut input, &mut Vec::new()).err().unwrap();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }
}
