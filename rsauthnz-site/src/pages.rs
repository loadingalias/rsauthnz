//! The pages of a site: the components of each journey, the script with the offers and the words of the site, and the style.

use core::fmt::Write as _;

use http::{HeaderValue, Response, header};
use rsauthnz::auth::{APPROVAL_PAGE, SignUp};
use rsauthnz_http::routes::AGENT_PAGE;
use rscodec::json::{self, Object as Members};

use crate::Offer;
use crate::config::{Error, Field};

/// The page that makes the account of an invitation.
pub(crate) const JOIN: &str = "/join";

/// The pages: the path, the title, and the components of each one. A page with no title has the name of the site.
const PAGES: [(&str, &str, &str); 7] = [
    (
        "/",
        "",
        "<rsauthnz-sign-in></rsauthnz-sign-in><rsauthnz-account></rsauthnz-account><rsauthnz-agents></rsauthnz-agents>\
         <rsauthnz-pairing></rsauthnz-pairing>",
    ),
    (
        JOIN,
        "Make your account",
        r#"<rsauthnz-invitation next="/"></rsauthnz-invitation>"#,
    ),
    (
        "/recover",
        "Recover your account",
        "<rsauthnz-recovery></rsauthnz-recovery>",
    ),
    ("/cli", "Connect a CLI", "<rsauthnz-cli></rsauthnz-cli>"),
    (AGENT_PAGE, "Connect an agent", "<rsauthnz-agent></rsauthnz-agent>"),
    (APPROVAL_PAGE, "Approvals", "<rsauthnz-approval></rsauthnz-approval>"),
    (
        "/oauth/authorize",
        "Connect an application",
        "<rsauthnz-consent></rsauthnz-consent>",
    ),
];

/// The last component of the first page, when a rule of the site permits an invitation.
const INVITE: &str = "<rsauthnz-invite></rsauthnz-invite>";

/// Only the scripts and the styles of the site run, and no other site shows a page in a frame.
const POLICY: HeaderValue = HeaderValue::from_static("default-src 'self'; base-uri 'none'; frame-ancestors 'none'");

/// The pages of one site.
#[derive(Debug)]
pub(crate) struct Pages {
    name: String,
    script: String,
    invites: bool,
}

impl Pages {
    /// The pages of the site `name` with its `offers` and its `words`. With `invites`, a rule permits an invitation.
    pub(crate) fn new(
        name: &str,
        offers: &[Offer],
        words: Option<Field>,
        sign_up: SignUp,
        invites: bool,
    ) -> Result<Self, Error> {
        let words = words.map(Field::object).transpose()?;
        let words = words.into_iter().flat_map(|words| words.rest());
        let words: Vec<_> = words
            .map(|(name, word)| Ok((name, word.text()?)))
            .collect::<Result<_, _>>()?;
        // A text of the script is no longer than its text in the file, whose length has a bound.
        let mut script = vec![0; 1 << 20];
        let written = json::write(&mut script, |settings| {
            settings.object(|settings| {
                settings.member("permissions").array(|permissions| {
                    offers
                        .iter()
                        .try_for_each(|offer| permissions.item().object(|item| permission(offer, item)))
                })?;
                settings.member("signUp").bool(sign_up == SignUp::Open)?;
                settings
                    .member("words")
                    .object(|members| words.iter().try_for_each(|(name, word)| members.member(name).str(word)))
            })
        });
        script.truncate(written.expect("the limits of the file keep the script below its buffer"));
        let settings = String::from_utf8(script).expect("JSON is UTF-8");
        Ok(Self {
            name: name.into(),
            invites,
            script: format!("import {{ configure }} from \"/rsauthnz-components.js\";\nconfigure({settings});\n"),
        })
    }

    /// The answer at `path`.
    pub(crate) fn get(&self, path: &str) -> Option<Response<Vec<u8>>> {
        let (kind, body) = match path {
            "/site.js" => ("text/javascript; charset=utf-8", self.script.clone()),
            "/site.css" => ("text/css; charset=utf-8", include_str!("../www/site.css").into()),
            _ => {
                let (_, title, components) = PAGES.iter().find(|(page, ..)| *page == path)?;
                let name = escape(&self.name);
                let title = if title.is_empty() { &name } else { *title };
                let invite = if path == "/" && self.invites { INVITE } else { "" };
                let page = format!(
                    include_str!("../www/page.html"),
                    name = name,
                    title = title,
                    components = components,
                    invite = invite
                );
                ("text/html; charset=utf-8", page)
            }
        };
        let mut response = Response::new(body.into_bytes());
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        headers.insert(header::CONTENT_SECURITY_POLICY, POLICY);
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        Some(response)
    }
}

/// Writes `offer` in the form of `configure`.
fn permission(offer: &Offer, item: &mut Members<'_>) -> Result<(), json::Error> {
    item.member("resource").str(&offer.resource.to_string())?;
    item.member("action").str(&offer.action.to_string())?;
    let Some(budget) = &offer.budget else {
        return Ok(());
    };
    item.member("budget").object(|members| {
        members.member("unit").str(&budget.unit.to_string())?;
        members.member("limit").u64(budget.limit)?;
        if let Some(period) = budget.period {
            members.member("period").u64(period.as_secs())?;
        }
        budget
            .threshold
            .map_or(Ok(()), |threshold| members.member("threshold").u64(threshold))
    })
}

/// `text` as the text of an HTML element.
fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for letter in text.chars() {
        match letter {
            '&' | '<' | '>' | '"' | '\'' => {
                let number = u32::from(letter);
                write!(escaped, "&#{number};").expect("a string takes each text");
            }
            _ => escaped.push(letter),
        }
    }
    escaped
}
