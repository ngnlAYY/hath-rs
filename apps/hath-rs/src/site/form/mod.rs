//! Settings-page HTML form parser and application/x-www-form-urlencoded serializer.

mod html;

use std::fmt::Write as _;

use self::html::{Tag, tags};
use crate::site::error::SiteError;

const PORT_FIELD: &str = "f_port";

#[derive(Debug)]
pub(crate) struct Form {
    fields: Vec<(String, String)>,
    port: u16,
    locked: bool,
}

impl Form {
    pub(crate) fn parse(html: &str) -> Result<Self, SiteError> {
        let mut open: Option<Draft> = None;
        for tag in tags(html) {
            match (tag.name.as_str(), tag.closing) {
                ("form", false) => {
                    open.get_or_insert_default();
                }
                ("form", true) => {
                    if let Some(draft) = open.take().filter(|draft| draft.port.is_some()) {
                        return draft.finish();
                    }
                }
                (_, false) => {
                    if let Some(draft) = &mut open {
                        draft.add(&tag);
                    }
                }
                _ => {}
            }
        }
        open.unwrap_or_default().finish()
    }

    pub(crate) fn port(&self) -> u16 {
        self.port
    }

    pub(crate) fn locked(&self) -> bool {
        self.locked
    }

    pub(crate) fn with_port(&self, port: u16) -> String {
        let port = port.to_string();
        let mut body = String::new();
        for (name, value) in &self.fields {
            if !body.is_empty() {
                body.push('&');
            }
            encode(&mut body, name);
            body.push('=');
            encode(&mut body, if name == PORT_FIELD { &port } else { value });
        }
        body
    }
}

#[derive(Default)]
struct Draft {
    fields: Vec<(String, String)>,
    port: Option<(String, bool)>,
    buttons: Vec<(String, String)>,
    unfamiliar: Option<String>,
}

impl Draft {
    fn add(&mut self, tag: &Tag) {
        let Some(name) = tag.attribute("name").filter(|name| !name.is_empty()) else {
            return;
        };
        let value = tag.attribute("value");
        let disabled = tag.attribute("disabled").is_some();
        if tag.name == "input" && name == PORT_FIELD && self.port.is_none() {
            self.port = Some((value.unwrap_or_default().to_owned(), disabled));
        }
        if disabled {
            return;
        }
        let kind = tag.attribute("type").unwrap_or_default().to_ascii_lowercase();
        let field = |value: &str| (name.to_owned(), value.to_owned());
        match (tag.name.as_str(), kind.as_str()) {
            ("input", "checkbox" | "radio") => {
                if tag.attribute("checked").is_some() {
                    self.fields.push(field(value.unwrap_or("on")));
                }
            }
            ("input", "submit") | ("button", "submit" | "") => {
                self.buttons.push(field(value.unwrap_or_default()));
            }
            ("input", "image" | "button" | "reset" | "file") | ("button", _) => {}
            ("input", _) => self.fields.push(field(value.unwrap_or_default())),
            ("select" | "textarea", _) => {
                self.unfamiliar.get_or_insert_with(|| format!("a <{}> named {name}", tag.name));
            }
            _ => {}
        }
    }

    fn finish(mut self) -> Result<Form, SiteError> {
        let (port, locked) = self.port.ok_or(SiteError::NoForm)?;
        if let Some(what) = self.unfamiliar {
            return Err(SiteError::Unfamiliar(what));
        }
        if self.buttons.len() > 1 {
            let names: Vec<&str> = self.buttons.iter().map(|(name, _)| name.as_str()).collect();
            return Err(SiteError::Unfamiliar(format!(
                "more than one named submit button ({})",
                names.join(", ")
            )));
        }
        self.fields.append(&mut self.buttons);
        let port = port.trim().parse().map_err(|_| SiteError::NoPort)?;
        Ok(Form { fields: self.fields, port, locked })
    }
}

fn encode(body: &mut String, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => {
                body.push(char::from(byte));
            }
            b' ' => body.push('+'),
            _ => {
                let _ = write!(body, "%{byte:02X}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(port_attributes: &str, extra: &str) -> String {
        format!(
            r#"<html><head><title>Hentai@Home</title>
<script>var decoy = '<form><input name="f_port" value="1" /></form>';</script></head><body>
<form action="/" method="get"><input type="text" name="f_search" value="" />
<select name="f_cats"><option value="0">all</option></select><input type="submit" name="f_go" value="Go" />
<input type="submit" name="f_clear" value="Clear" /></form>
<!-- <form><input name="f_port" value="2" /></form> -->
<form method="post" action="https://e-hentai.org/hentaiathome.php?cid=12345&amp;act=settings">
<input type="hidden" name="settings" value="1" />
<table>
<tr><td>Client Name</td><td><input type="text" name="f_cname" value="Tom &amp; Jerry&#039;s &quot;box&quot; 盒子" size="30" /></td></tr>
<tr><td>Port</td><td><input type="text" name="f_port" value="4443" size="5" {port_attributes}/></td></tr>
<tr><td><input type="text" name="f_throttle_KB" value="2000" /></td></tr>
<tr><td><input type="text" name="f_disklimit_GB" value="500" /></td></tr>
<tr><td><input type="text" name="p_mthbwcap" value="0" /></td></tr>
<tr><td><input type="text" name="f_diskremaining_MB" /></td></tr>
<tr><td><input type="checkbox" name="f_enable_bwm" checked="checked" /></td></tr>
<tr><td><input type="checkbox" name="f_disable_logging" /></td></tr>
<tr><td><input type="checkbox" name="f_use_less_memory" value="1" checked /></td></tr>
<tr><td><input type="checkbox" name="f_is_hathdler" disabled="disabled" checked="checked" /></td></tr>
<tr><td><input type="checkbox" name="f_reducestatic_ok" /></td></tr>
</table>{extra}
<input type="reset" name="f_reset" value="Reset" /><input type="text" value="no name" />
<input type="submit" name="f_apply" value="Apply Settings" />
</form>
<form><input type="text" name="f_after" value="" /></form></body></html>"#
        )
    }

    #[test]
    fn parses_form_round_trip_locked_and_errors() {
        let form = Form::parse(&page("", "")).unwrap();
        assert_eq!((form.port(), form.locked()), (4443, false));
        assert_eq!(
            form.with_port(50001),
            "settings=1&f_cname=Tom+%26+Jerry%27s+%22box%22+%E7%9B%92%E5%AD%90&f_port=50001\
             &f_throttle_KB=2000&f_disklimit_GB=500&p_mthbwcap=0&f_diskremaining_MB=\
             &f_enable_bwm=on&f_use_less_memory=1&f_apply=Apply+Settings"
        );

        for attrs in [r#"disabled="disabled" "#, "disabled ", "DISABLED "] {
            let locked = Form::parse(&page(attrs, "")).unwrap();
            assert!((locked.port() == 4443) && locked.locked());
        }

        assert!(matches!(Form::parse(""), Err(SiteError::NoForm)));
        assert!(matches!(
            Form::parse(r#"<input name="f_port" value="1">"#),
            Err(SiteError::NoForm)
        ));

        for (extra, expected) in [
            (
                r#"<select name="f_region"><option value="1">one</option></select>"#,
                "a <select> named f_region",
            ),
            (r#"<textarea name="f_notes">notes</textarea>"#, "a <textarea> named f_notes"),
            (
                r#"<button name="f_delete" value="1">Del</button>"#,
                "more than one named submit button (f_delete, f_apply)",
            ),
        ] {
            let Err(SiteError::Unfamiliar(what)) = Form::parse(&page("", extra)) else {
                panic!("expected unfamiliar");
            };
            assert_eq!(what, expected);
        }
        assert!(Form::parse(&page("", r#"<select><option>x</option></select><select name="f_off" disabled></select><button type="button" name="f_help">?</button><input type="submit" value="x"/>"#)).is_ok());

        for bad in ["", "http", "70000", "-1"] {
            assert!(matches!(
                Form::parse(&format!(r#"<form><input name="f_port" value="{bad}"></form>"#)),
                Err(SiteError::NoPort)
            ));
        }

        let html = "<FORM><form><INPUT NAME=f_port VALUE=' 4443 '><input type=RADIO name=r value=a><input type=radio name=r value=b CHECKED><button name=go value=1>Go</button>";
        let form = Form::parse(html).unwrap();
        assert_eq!((form.port(), form.with_port(1).as_str()), (4443, "f_port=1&r=b&go=1"));
    }
}
