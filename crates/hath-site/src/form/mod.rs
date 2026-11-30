//! 设置页上的那张表单：读出浏览器提交它时会带上的各项，把端口换掉，编成提交的正文。

mod html;

use self::html::{Tag, tags};
use crate::error::SiteError;

/// 登记端口的那一栏叫这个名字。
const PORT_FIELD: &str = "f_port";

/// 设置页上的那张表单。
#[derive(Debug)]
pub struct Form {
    /// 浏览器提交时会带上的各项，照页面上的先后。
    fields: Vec<(String, String)>,
    port: u16,
    locked: bool,
}

impl Form {
    /// 从设置页的 HTML 里读出带端口那一栏的表单。
    pub(crate) fn parse(html: &str) -> Result<Self, SiteError> {
        let mut open: Option<Draft> = None;
        for tag in tags(html) {
            match (tag.name.as_str(), tag.closing) {
                // 表单里面再开一张的，浏览器不理会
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
        // 没有合上的表单，浏览器也认
        open.unwrap_or_default().finish()
    }

    /// 页面上登记的端口。
    pub fn port(&self) -> u16 {
        self.port
    }

    /// 端口那一栏锁着，改不了：服务器当这个客户端还在线的时候是这样。
    pub fn locked(&self) -> bool {
        self.locked
    }

    /// 把端口换成 port 之后提交的正文（application/x-www-form-urlencoded），别的项原样。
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

/// 一张还没有读完的表单。
#[derive(Default)]
struct Draft {
    fields: Vec<(String, String)>,
    /// 端口那一栏里写的，和它是不是锁着。
    port: Option<(String, bool)>,
    /// 带名字的提交按钮。
    buttons: Vec<(String, String)>,
    /// 头一个这里不会照浏览器的样子送回去的栏。
    unfamiliar: Option<String>,
}

impl Draft {
    /// 表单里的一个标签。照浏览器的规矩：没有名字的、禁用的不提交；勾选框和单选只有选上的才提交。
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
                    // 没有写值的，浏览器提交的是 on
                    self.fields.push(field(value.unwrap_or("on")));
                }
            }
            // 没有写类型的 <button> 也是提交按钮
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

    /// 表单读完了。它得是能原样送回去的那一种，不然宁可不提交：送回去的少了一项、多了一项，
    /// 改掉的就是用户别的设置。
    fn finish(mut self) -> Result<Form, SiteError> {
        let (port, locked) = self.port.ok_or(SiteError::NoForm)?;
        if let Some(what) = self.unfamiliar {
            return Err(SiteError::Unfamiliar(what));
        }
        // 浏览器带上的是按下去的那个按钮。带名字的只有一个，就是它；不止一个，分不出哪个才是
        // “应用设置”
        if self.buttons.len() > 1 {
            let names: Vec<&str> = self.buttons.iter().map(|(name, _)| name.as_str()).collect();
            let what = format!("more than one named submit button ({})", names.join(", "));
            return Err(SiteError::Unfamiliar(what));
        }
        self.fields.append(&mut self.buttons);
        let port = port.trim().parse().map_err(|_| SiteError::NoPort)?;
        Ok(Form { fields: self.fields, port, locked })
    }
}

/// 照表单的编码把 text 接到 body 后面：字母、数字和 *-._ 原样，空格写成 +，别的按 UTF-8 的字节
/// 写成 %XX。
fn encode(body: &mut String, text: &str) {
    for byte in text.bytes() {
        match byte {
            b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z' | b'*' | b'-' | b'.' | b'_' => {
                body.push(char::from(byte));
            }
            b' ' => body.push('+'),
            _ => body.push_str(&format!("%{byte:02X}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一张设置页。真实的那一页要登录了才看得到，这里没有见过它：这一张是照两个改它的脚本
    /// （hath-with-natter、HatH-STUN-Docker）取值、提交的写法推出来的，栏的名字出自它们。
    /// 前面另放了一张不相干的表单、一段注释和一段脚本，都不该读进来。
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
    fn the_form_goes_back_as_a_browser_would_send_it_with_only_the_port_changed() {
        let form = Form::parse(&page("", "")).unwrap();

        assert_eq!(form.port(), 4443);
        assert!(!form.locked());
        // 没有勾的不带；没有替用户勾上 f_reducestatic_ok；禁用的那一项也不带
        assert_eq!(
            form.with_port(50001),
            "settings=1&f_cname=Tom+%26+Jerry%27s+%22box%22+%E7%9B%92%E5%AD%90&f_port=50001\
             &f_throttle_KB=2000&f_disklimit_GB=500&p_mthbwcap=0&f_diskremaining_MB=\
             &f_enable_bwm=on&f_use_less_memory=1&f_apply=Apply+Settings"
        );
    }

    #[test]
    fn a_port_that_cannot_be_changed_is_told_apart() {
        for attributes in [r#"disabled="disabled" "#, "disabled ", "DISABLED "] {
            let form = Form::parse(&page(attributes, "")).unwrap();

            assert_eq!(form.port(), 4443);
            assert!(form.locked(), "{attributes}");
        }
    }

    #[test]
    fn a_page_without_the_settings_form_is_not_taken_for_one() {
        // 没登录时网站给的那一页
        let login = r#"<form action="https://forums.e-hentai.org/index.php?act=Login&amp;CODE=01" method="post" name="ipb_login_form">
<input type="text" name="UserName" value="" /><input type="password" name="PassWord" value="" />
<input type="submit" name="ipb_login_submit" value="Login!" /></form>"#;
        assert!(matches!(Form::parse(login), Err(SiteError::NoForm)));
        assert!(matches!(Form::parse(""), Err(SiteError::NoForm)));
        // 端口那一栏不在哪张表单里面
        assert!(matches!(
            Form::parse(r#"<input name="f_port" value="1">"#),
            Err(SiteError::NoForm)
        ));
    }

    #[test]
    fn a_form_that_cannot_be_sent_back_whole_is_turned_down() {
        let select = r#"<select name="f_region"><option value="1" selected>one</option></select>"#;
        let Err(SiteError::Unfamiliar(what)) = Form::parse(&page("", select)) else {
            panic!("a form with a <select> was taken");
        };
        assert_eq!(what, "a <select> named f_region");

        let textarea = r#"<textarea name="f_notes">notes</textarea>"#;
        let Err(SiteError::Unfamiliar(what)) = Form::parse(&page("", textarea)) else {
            panic!("a form with a <textarea> was taken");
        };
        assert_eq!(what, "a <textarea> named f_notes");

        let button = r#"<button name="f_delete" value="1">Delete this client</button>"#;
        let Err(SiteError::Unfamiliar(what)) = Form::parse(&page("", button)) else {
            panic!("a form with two ways to submit it was taken");
        };
        assert_eq!(what, "more than one named submit button (f_delete, f_apply)");

        // 提交不上去的那些不碍事
        let harmless = r#"<select><option>no name</option></select><select name="f_off" disabled></select>
<button type="button" name="f_help">?</button><input type="submit" value="no name" />"#;
        assert!(Form::parse(&page("", harmless)).is_ok());
    }

    #[test]
    fn a_port_that_is_not_one_is_turned_down() {
        for written in ["", "http", "70000", "-1"] {
            let html = format!(r#"<form><input name="f_port" value="{written}"></form>"#);
            assert!(matches!(Form::parse(&html), Err(SiteError::NoPort)), "{written}");
        }
    }

    #[test]
    fn a_form_is_read_the_way_a_browser_reads_it() {
        // 大小写、引号的写法不论；表单里再开一张的不理会；没有合上的也认
        let html = "<FORM><form><INPUT NAME=f_port VALUE=' 4443 '><input type=RADIO name=r value=a>\
                    <input type=radio name=r value=b CHECKED><button name=go value=1>Go</button>";
        let form = Form::parse(html).unwrap();

        assert_eq!(form.port(), 4443);
        assert_eq!(form.with_port(1), "f_port=1&r=b&go=1");
    }
}
