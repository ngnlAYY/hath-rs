//! Settings-page HTML form parser and application/x-www-form-urlencoded serializer.

mod html;

use self::html::{Tag, tags};
use crate::site::SiteError;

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
            match (tag.name.as_str(), tag.closing, &mut open) {
                ("form", false, open) => _ = open.get_or_insert_default(),
                ("form", true, open) => {
                    if let Some(draft) = open.take().filter(|draft| draft.port.is_some()) {
                        return draft.finish();
                    }
                }
                (_, false, Some(draft)) => draft.add(&tag),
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
        let pairs = self.fields.iter().map(|(name, value)| {
            let value = if name == PORT_FIELD { &port } else { value };
            format!("{}={}", encode(name), encode(value))
        });
        pairs.collect::<Vec<_>>().join("&")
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

/// application/x-www-form-urlencoded 编码（与浏览器一致）。
fn encode(text: &str) -> String {
    let encoded = text.bytes().map(|byte| match byte {
        b' ' => "+".to_owned(),
        _ if byte.is_ascii_alphanumeric() || b"*-._".contains(&byte) => char::from(byte).into(),
        _ => format!("%{byte:02X}"),
    });
    encoded.collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(port_attributes: &str, extra: &str) -> String {
        format!(
            r#"<title>Hentai@Home</title><script>var decoy = '<form><input name="f_port" /></form>';</script>
<form action="/"><select name="f_cats"></select><input type="text" name="f_search" value="" />
<input type="submit" name="f_go" /><input type="submit" name="f_clear" /></form>
<!-- <form><input name="f_port" value="2" /></form> -->
<form method="post"><input type="hidden" name="settings" value="1" /><a name="top"></a>
<input type="text" name="f_cname" value="Tom &amp; Jerry&#039;s &quot;box&quot; 盒子" size="30" />
<input type="text" name="f_port" value="4443" size="5" {port_attributes}/>
<input type="text" name="f_throttle_KB" value="2000" /><input type="text" name="f_disk_MB" />
<input type="checkbox" name="f_enable_bwm" checked="checked" />
<input type="checkbox" name="f_disable_logging" />
<input type="checkbox" name="f_use_less_memory" value="1" checked />
<input type="checkbox" name="f_is_hathdler" disabled="disabled" checked="checked" />{extra}
<input type="reset" name="f_reset" value="Reset" /><input type="text" value="no name" />
<input type="submit" name="f_apply" value="Apply Settings" />
</form><form><input type="text" name="f_after" value="" /></form>"#
        )
    }

    #[test]
    fn parses_form_round_trip_locked_and_errors() {
        let form = Form::parse(&page("", "")).unwrap();
        assert_eq!((form.port(), form.locked()), (4443, false));
        assert_eq!(
            form.with_port(50001),
            "settings=1&f_cname=Tom+%26+Jerry%27s+%22box%22+%E7%9B%92%E5%AD%90&f_port=50001\
             &f_throttle_KB=2000&f_disk_MB=&f_enable_bwm=on&f_use_less_memory=1&f_apply=Apply+Settings"
        );
        for attributes in [r#"disabled="disabled" "#, "disabled ", "DISABLED "] {
            let locked = Form::parse(&page(attributes, "")).unwrap();
            assert!(locked.port() == 4443 && locked.locked());
        }
        // 认不得的表单项不往回送；没名字的、不提交的、不可用的不算
        let ignored = r#"<select><option>x</option></select><select name="f_off" disabled></select>
<button type="button" name="f_help">?</button><input type="submit" value="x"/>"#;
        assert!(Form::parse(&page("", ignored)).is_ok());
        let error = |html: &str| Form::parse(html).unwrap_err().to_string();
        for (extra, what) in [
            (r#"<select name="f_region"><option>1</option></select>"#, "a <select> named f_region"),
            (r#"<textarea name="f_notes">notes</textarea>"#, "a <textarea> named f_notes"),
            (
                r#"<button name="f_delete">Del</button>"#,
                "more than one named submit button (f_delete, f_apply)",
            ),
        ] {
            let expected = format!(
                "the settings form is not one this client knows how to send back: it has {what}"
            );
            assert_eq!(error(&page("", extra)), expected);
        }
        for html in ["", r#"<input name="f_port" value="1">"#] {
            assert_eq!(error(html), "the page has no settings form for this client");
        }
        for bad in ["", "http", "70000", "-1"] {
            let html = format!(r#"<form><input name="f_port" value="{bad}"></form>"#);
            assert_eq!(error(&html), "the port on the settings page cannot be read");
        }

        let html = "<FORM><form><INPUT NAME=f_port VALUE=' 4443 '><input type=RADIO name=r value=a>\
                    <input type=radio name=r value=b CHECKED><button name=go value=1>Go</button>";
        let form = Form::parse(html).unwrap();
        assert_eq!((form.port(), form.with_port(1).as_str()), (4443, "f_port=1&r=b&go=1"));
    }
}
