// Copyright 2026 OpenObserve Inc.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <http://www.gnu.org/licenses/>.

//! The emails an SSO sign-in method change sends: the code that proves the email, and the notice
//! that a method was added.

use config::{SMTP_CLIENT, get_config, utils::time::now_micros};
use lettre::{AsyncTransport, Message, message::SinglePart};

use crate::{
    alerts::notifications::render::markdown::escape_html,
    sign_in_methods::{MethodState, PersonMethod},
};

/// The code email for one attempt; every value is escaped when the body is built.
pub struct CodeMail<'a> {
    pub to: &'a str,
    pub code: &'a str,
    /// The sign-in option's display name.
    pub option: &'a str,
    pub lifetime: &'a str,
    pub at: i64,
    pub user_agent: &'a str,
    /// The org an invite accepted in the app joins; that code only proves the email.
    pub org: Option<&'a str>,
    /// The options the account already signs in with, named only in the add-a-method email.
    pub existing: &'a [String],
}

impl CodeMail<'_> {
    pub fn subject(&self) -> String {
        match self.org {
            Some(org) => format!("Your code to join {org} on OpenObserve"),
            None => format!("Your code to add {} to OpenObserve", self.option),
        }
    }

    /// The body never holds a link: the code is typed into the browser that asked for it.
    pub fn body(&self) -> String {
        let (to, option) = (escape_html(self.to), escape_html(self.option));
        let (lead, again) = match self.org {
            Some(org) => (
                format!("<p>Enter this code to join {}.</p>", escape_html(org)),
                "If it expires, request a new code from the invitation.".to_string(),
            ),
            None => (
                format!(
                    "<p>Someone is adding <b>{option}</b> as a way to sign in to the OpenObserve \
                     account for {to}.</p>{already}<p>Enter this code on the page where you were \
                     signing in:</p>",
                    already = already_text(self.existing),
                ),
                format!("If it expires, sign in again with {option} to get a new one."),
            ),
        };
        let rows = details(&[
            ("Sign-in option", self.option.to_string()),
            ("When", when_text(self.at)),
            ("Browser", browser_of(self.user_agent)),
        ]);
        format!(
            "{lead}<p style=\"font-size:28px;font-weight:600;letter-spacing:6px\">{code}</p>\
             <p>This code expires in {lifetime} and works only in the browser that asked for it. \
             {again}</p>{rows}<p><b>Never share this code.</b> \
             OpenObserve will never ask you for it.</p><p>If this wasn't you, ignore this email. \
             Nothing changes.</p>",
            code = spaced(self.code),
            lifetime = escape_html(self.lifetime),
        )
    }
}

/// How a new sign-in method was added, as the notice names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddedHow {
    Code,
    Allowed,
    Admin,
}

impl AddedHow {
    fn text(self) -> &'static str {
        match self {
            Self::Code => "Confirmed with a code sent to this email",
            Self::Allowed => "Allowed by an administrator",
            Self::Admin => "Added by an administrator",
        }
    }
}

/// Sends the code email; the error says why, never the code.
pub async fn send_code(mail: &CodeMail<'_>) -> anyhow::Result<()> {
    send(mail.to, &mail.subject(), mail.body()).await
}

/// Tells the account a sign-in method was added, in the background and only while email works;
/// a failed send is logged and never undoes the binding.
pub fn notify_method_added(
    email: &str,
    connector_id: &str,
    how: AddedHow,
    user_agent: Option<&str>,
) {
    if !config::meta::sso::email_links_available() {
        return;
    }
    let (email, connector_id) = (email.to_string(), connector_id.to_string());
    let user_agent = user_agent.map(str::to_string);
    tokio::spawn(async move {
        let names = crate::sign_in_methods::connector_names().await;
        let option = crate::sign_in_methods::display_name(&names, &connector_id);
        let (subject, body) =
            method_added_email(&email, &option, now_micros(), how, user_agent.as_deref());
        let sent = send(&email, subject, body).await;
        if let Err(e) = &sent {
            log::warn!("[SSO] the notice that {connector_id} was added failed to send: {e}");
        }
        config::meta::sso::note_email_link_delivery(sent.is_ok());
    });
}

/// Whether a code's binding adds a method: a new pair, or one a refused sign-in left unsettled;
/// an identity already bound to the account adds nothing to tell.
pub fn code_adds_method(held: Option<db::sso_binding::BindingState>) -> bool {
    held.is_none_or(|state| state == db::sso_binding::BindingState::Provisional)
}

/// The options the account already signs in with, by display name, never the one being added.
pub fn signed_in_with(methods: &[PersonMethod], adding: &str) -> Vec<String> {
    methods
        .iter()
        .filter(|method| method.state == MethodState::Active && method.id != adding)
        .map(|method| method.name.clone())
        .collect()
}

/// The "New sign-in method added" email; the browser row only for a change made in the user's
/// own browser.
pub fn method_added_email(
    to: &str,
    option: &str,
    at: i64,
    how: AddedHow,
    user_agent: Option<&str>,
) -> (&'static str, String) {
    let mut rows = vec![
        ("Sign-in method", option.to_string()),
        ("When", when_text(at)),
        ("How", how.text().to_string()),
    ];
    if let Some(user_agent) = user_agent {
        rows.push(("Browser", browser_of(user_agent)));
    }
    let body = format!(
        "<p><b>{option}</b> was added as a way to sign in to the OpenObserve account for {to}.</p>\
         {rows}<p>You can still sign in the way you did before.</p><p>If this wasn't you, \
         contact your administrator.</p>",
        option = escape_html(option),
        to = escape_html(to),
        rows = details(&rows),
    );
    ("New sign-in method added to your OpenObserve account", body)
}

/// "Chrome on macOS" from a User-Agent; tokens are checked most specific first, since most
/// browsers also name the ones they derive from.
pub fn browser_of(user_agent: &str) -> String {
    const BROWSERS: [(&str, &str); 7] = [
        ("Edg", "Edge"),
        ("OPR/", "Opera"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ];
    const SYSTEMS: [(&str, &str); 7] = [
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Android", "Android"),
        ("CrOS", "ChromeOS"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("Linux", "Linux"),
    ];
    let find = |names: &[(&str, &'static str)]| {
        names
            .iter()
            .find(|(token, _)| user_agent.contains(token))
            .map(|(_, name)| *name)
    };
    match (find(&BROWSERS), find(&SYSTEMS)) {
        (Some(browser), Some(system)) => format!("{browser} on {system}"),
        (Some(browser), None) => browser.to_string(),
        (None, Some(system)) => format!("A browser on {system}"),
        (None, None) => "Unknown browser".to_string(),
    }
}

/// "28 Nov 2026, 10:42 UTC".
pub fn when_text(at: i64) -> String {
    chrono::DateTime::from_timestamp_micros(at)
        .map(|at| at.format("%-d %b %Y, %H:%M UTC").to_string())
        .unwrap_or_default()
}

async fn send(to: &str, subject: impl Into<String>, body: String) -> anyhow::Result<()> {
    let conf = get_config();
    let mut message = Message::builder()
        .from(conf.smtp.smtp_from_email.parse()?)
        .to(to.parse()?)
        .subject(subject);
    if !conf.smtp.smtp_reply_to.is_empty() {
        message = message.reply_to(conf.smtp.smtp_reply_to.parse()?);
    }
    let message = message.singlepart(SinglePart::html(body))?;
    let client = SMTP_CLIENT
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("no SMTP client"))?;
    client.send(message).await?;
    Ok(())
}

fn details(rows: &[(&str, String)]) -> String {
    let rows: String = rows
        .iter()
        .map(|(label, value)| {
            format!(
                "<tr><td style=\"padding:2px 16px 2px 0;color:#6b7280\">{label}</td><td>{}</td></tr>",
                escape_html(value)
            )
        })
        .collect();
    format!("<table>{rows}</table>")
}

/// "You already sign in … with A, B, C and 2 more."; empty with no option to name.
fn already_text(names: &[String]) -> String {
    const NAMED: usize = 3;
    let (head, last) = match names {
        [] => return String::new(),
        [_, _, _, _, ..] => (&names[..NAMED], format!("{} more", names.len() - NAMED)),
        [head @ .., last] => (head, last.clone()),
    };
    let list = if head.is_empty() {
        last
    } else {
        format!("{} and {last}", head.join(", "))
    };
    format!(
        "<p>You already sign in to OpenObserve with {}.</p>",
        escape_html(&list)
    )
}

/// "482 913": two groups of three read easily across devices.
fn spaced(code: &str) -> String {
    let (head, tail) = code.split_at(code.len().min(3));
    escape_html(&format!("{head} {tail}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign_in_methods::MethodState::{Active, Retired};

    const AT: i64 = 1_795_862_520_000_000;
    const CHROME_MAC: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 \
                              (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    #[test]
    fn the_code_email_names_the_attempt_and_holds_no_link() {
        for (org, subject, lead, again) in [
            (
                None,
                "Your code to add Git<Hub> to OpenObserve",
                "Someone is adding <b>Git&lt;Hub&gt;</b> as a way to sign in to the OpenObserve account for a&amp;b@x.io.",
                "If it expires, sign in again with Git&lt;Hub&gt; to get a new one.",
            ),
            (
                Some("A&B <Corp>"),
                "Your code to join A&B <Corp> on OpenObserve",
                "<p>Enter this code to join A&amp;B &lt;Corp&gt;.</p><p style=",
                "If it expires, request a new code from the invitation.",
            ),
        ] {
            let mail = CodeMail {
                to: "a&b@x.io",
                code: "482913",
                option: "Git<Hub>",
                lifetime: "15 minutes",
                at: AT,
                user_agent: CHROME_MAC,
                org,
                existing: &[],
            };
            let body = mail.body();
            assert_eq!(mail.subject(), subject);
            assert_eq!(body.contains("Someone is adding"), org.is_none(), "{body}");
            for want in [
                lead,
                ">482 913</p>",
                "This code expires in 15 minutes and works only in the browser that asked for it.",
                again,
                "28 Nov 2026, 10:42 UTC",
                "Chrome on macOS",
                "<b>Never share this code.</b> OpenObserve will never ask you for it.",
                "If this wasn't you, ignore this email. Nothing changes.",
            ] {
                assert!(body.contains(want), "{want}: {body}");
            }
            assert!(!body.contains("href"), "{body}");
        }

        let method = |id: &str, name: &str, state| PersonMethod {
            id: id.into(),
            name: name.into(),
            state,
            since: 0,
        };
        let (google, gitlab) = (
            method("google", "Google", Active),
            method("gitlab", "GitLab", Active),
        );
        let (okta, azure) = (
            method("okta", "Okta", Active),
            method("azure", "Azure AD", Active),
        );
        let adding = method("github", "GitHub", Active);
        let names: std::collections::HashMap<String, String> =
            [("corp", "Corp IdP"), ("google", "Google"), ("okta", "Okta")]
                .map(|(id, name)| (id.to_string(), name.to_string()))
                .into();
        let pair = |connector: &str, state: &str, first: bool| -> db::sso_binding::Binding {
            serde_json::from_value(serde_json::json!({
                "issuer": "dex", "connector_id": connector, "subject": connector,
                "email": "a@x.io", "state": state, "subject_kind": "upstream",
                "bind_method": "sighting", "account_id": "row", "first": first,
                "created_at": 0, "updated_at": 0,
            }))
            .unwrap()
        };
        let held = |bindings| {
            let cached = db::sso_binding::CachedBindings {
                bindings,
                ..Default::default()
            };
            crate::sign_in_methods::methods_signing_in(&cached, "row", &names, 10)
        };
        #[rustfmt::skip]
        let rows = [
            ("none", vec![], None, None),
            ("only the option being added", vec![adding.clone()], None, None),
            ("one, and a retired one", vec![google.clone(), method("okta", "Okta", Retired)], None, Some("Google")),
            ("two around the one being added", vec![google.clone(), adding, gitlab.clone()], None, Some("Google and GitLab")),
            ("three", vec![google.clone(), gitlab.clone(), okta.clone()], None, Some("Google, GitLab and Okta")),
            ("four", vec![google.clone(), gitlab.clone(), okta, azure], None, Some("Google, GitLab, Okta and 1 more")),
            ("an invite code", vec![google, gitlab], Some("Acme"), None),
            ("bound through Corp IdP", held(vec![pair("corp", "bound", false)]), None, Some("Corp IdP")),
            ("a lone first sighting", held(vec![pair("corp", "bound", true)]), None, Some("Corp IdP")),
            ("two racing first sightings", held(vec![pair("corp", "bound", true), pair("github", "bound", true)]), None, None),
            ("racing one still settling", held(vec![pair("corp", "bound", true), pair("github", "provisional", true)]), None, None),
            ("seeded and observed beside a race", held(vec![pair("google", "seeded", false), pair("okta", "observed", false), pair("corp", "bound", true), pair("github", "bound", true)]), None, Some("Google and Okta")),
        ];
        for (name, methods, org, want) in rows {
            let existing = signed_in_with(&methods, "github");
            let mail = CodeMail {
                to: "a@x.io",
                code: "482913",
                option: "GitHub",
                lifetime: "15 minutes",
                at: AT,
                user_agent: CHROME_MAC,
                org,
                existing: &existing,
            };
            let line =
                want.map(|want| format!("<p>You already sign in to OpenObserve with {want}.</p>"));
            let body = mail.body();
            assert_eq!(
                body.contains("You already sign in"),
                line.is_some(),
                "{name}: {body}"
            );
            assert!(
                line.is_none_or(|line| body.contains(&line)),
                "{name}: {body}"
            );
        }
    }

    #[test]
    fn the_added_email_says_how_and_whom_to_contact() {
        for (how, user_agent, want, browser) in [
            (
                AddedHow::Code,
                Some(CHROME_MAC),
                "Confirmed with a code sent to this email",
                true,
            ),
            (
                AddedHow::Allowed,
                None,
                "Allowed by an administrator",
                false,
            ),
            (AddedHow::Admin, None, "Added by an administrator", false),
        ] {
            let (subject, body) = method_added_email("a@x.io", "GitHub", AT, how, user_agent);
            assert_eq!(
                subject,
                "New sign-in method added to your OpenObserve account"
            );
            assert!(body.contains(want), "{body}");
            assert_eq!(body.contains("Chrome on macOS"), browser, "{body}");
            assert!(body.contains("If this wasn't you, contact your administrator."));
        }

        use db::sso_binding::BindingState::{Bound, Provisional};
        #[rustfmt::skip]
        let codes = [
            ("a code binds a new identity", None, true),
            ("a code settles a refused sign-in's pair", Some(Provisional), true),
            ("an invite code for the identity already bound", Some(Bound), false),
        ];
        for (name, held, want) in codes {
            assert_eq!(code_adds_method(held), want, "{name}");
        }
    }

    #[test]
    fn a_user_agent_reads_as_browser_and_system() {
        for (user_agent, want) in [
            (CHROME_MAC, "Chrome on macOS"),
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36 Edg/131.0",
                "Edge on Windows",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1",
                "Safari on iOS",
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Mobile Safari/537.36",
                "Chrome on Android",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0",
                "Firefox on Linux",
            ),
            ("curl/8.0", "Unknown browser"),
        ] {
            assert_eq!(browser_of(user_agent), want, "{user_agent}");
        }
    }
}
