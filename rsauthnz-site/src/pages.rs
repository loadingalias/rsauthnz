//! The pages of a site: the components of each journey, the script with the offers and the words of the site, its style, and
//! its icon.

use core::fmt::Write as _;

use http::{HeaderValue, Response, header};
use rsauthnz::auth::{APPROVAL_PAGE, SignUp};
use rsauthnz_http::routes::{AGENT_PAGE, CONSENT_PAGE};
use rscodec::json::{self, Object as Members};

use crate::Offer;
use crate::config::{Error, Object};

/// The page that makes the account of an invitation.
pub(crate) const JOIN: &str = "/join";

/// The page of the account. `GET /account` is a route of the route set.
const ACCOUNT: &str = "/settings";

/// The pages: the path, the title, and the components of each one. The first two are the places of the navigation.
const PAGES: [(&str, &str, &str); 9] = [
    (
        "/",
        "Agents",
        r#"<rsauthnz-approval page="/approve"></rsauthnz-approval>
<rsauthnz-agents></rsauthnz-agents>
<rsauthnz-pairing></rsauthnz-pairing>
<rsauthnz-activity></rsauthnz-activity>"#,
    ),
    (
        ACCOUNT,
        "Account",
        "<rsauthnz-sign-in></rsauthnz-sign-in>
<rsauthnz-account></rsauthnz-account>",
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
        CONSENT_PAGE,
        "Connect an application",
        "<rsauthnz-consent></rsauthnz-consent>",
    ),
    ("/proof", "Check a proof", "<rsauthnz-proof></rsauthnz-proof>"),
];

/// The last component of the account, when a rule of the site permits an invitation.
const INVITE: &str = "\n<rsauthnz-invite></rsauthnz-invite>";

/// The color of a site whose file names none, which the components have too.
const COLOR: [u8; 3] = [0x1f, 0x3f, 0x9e];

/// The color of a card on a light and on a dark page. The dark page of a browser is black in none of them, and this is a
/// card on the lightest one.
const CARDS: [[u8; 3]; 2] = [[0xf2; 3], [0x29; 3]];

/// The contrast of a text that WCAG 2.2 AA asks for.
const CONTRAST_MIN: f64 = 4.5;

/// Only the scripts and the styles of the site run, and no other site shows a page in a frame.
const POLICY: HeaderValue = HeaderValue::from_static("default-src 'self'; base-uri 'none'; frame-ancestors 'none'");

/// The path, the content type, and the text of each page and of its files.
#[derive(Debug)]
pub(crate) struct Pages(Vec<(&'static str, &'static str, String)>);

impl Pages {
    /// The pages of the site `name` with its `offers`, and with the language, the color, and the words of its `file`. With
    /// `invites`, a rule permits an invitation.
    pub(crate) fn read(
        file: &mut Object,
        name: &str,
        offers: &[Offer],
        sign_up: SignUp,
        invites: bool,
    ) -> Result<Self, Error> {
        let language = file.take("language").map(|language| {
            language.parse("the tag of a language, such as \"en\" or \"pt-BR\"", |tag| {
                let part =
                    |part: &str| matches!(part.len(), 1..=8) && part.bytes().all(|byte| byte.is_ascii_alphanumeric());
                tag.split('-').all(part).then(|| tag.to_owned())
            })
        });
        let language = language.transpose()?.unwrap_or_else(|| "en".into());
        let color = file.take("color");
        let color = color
            .map(|color| color.parse("a color such as \"#1f3f9e\"", color_of))
            .transpose()?;
        let words = file.object("words")?.rest();
        let words: Vec<_> = words
            .map(|(name, word)| Ok((name, word.text()?)))
            .collect::<Result<_, _>>()?;
        let word = |text: &str| {
            let word = words.iter().find(|(name, _)| name == text);
            escape(word.map_or(text, |(_, word)| word))
        };

        let html = PAGES.map(|(path, title, components)| {
            let (name, title) = (escape(name), word(title));
            let home = path == PAGES[0].0;
            let places = [PAGES[0], PAGES[1]].map(|(place, title, _)| {
                let current = if place == path { r#" aria-current="page""# } else { "" };
                format!(r#"<a href="{place}"{current}>{}</a>"#, word(title))
            });
            let page = format!(
                include_str!("../www/page.html"),
                language = language,
                title = if home {
                    name.clone()
                } else {
                    format!("{title} – {name}")
                },
                site = if home {
                    format!("<h1>{name}</h1>")
                } else {
                    format!(r#"<a href="/">{name}</a>"#)
                },
                places = places.join(" "),
                heading = if home {
                    String::new()
                } else {
                    format!("<h1>{title}</h1>\n")
                },
                components = components,
                invite = if path == ACCOUNT && invites { INVITE } else { "" },
            );
            (path, "text/html; charset=utf-8", page)
        });

        let light = readable(color.unwrap_or(COLOR), 0, CARDS[0]);
        let mut style = include_str!("../www/site.css").to_owned();
        if let Some(color) = color {
            let dark = readable(color, 255, CARDS[1]);
            write!(
                style,
                ":root {{\n  --rsauthnz-accent: light-dark({light}, {dark});\n  \
                 --rsauthnz-accent-text: light-dark(#fff, #000);\n}}\n"
            )
            .expect("a string takes each text");
        }
        let letter = name.chars().next().into_iter().flat_map(char::to_uppercase);
        let icon = format!(
            include_str!("../www/icon.svg"),
            color = light,
            letter = escape(&letter.collect::<String>())
        );
        let files = [
            (
                "/site.js",
                "text/javascript; charset=utf-8",
                script(offers, sign_up, &words),
            ),
            ("/site.css", "text/css; charset=utf-8", style),
            ("/icon.svg", "image/svg+xml", icon),
        ];
        Ok(Self(html.into_iter().chain(files).collect()))
    }

    /// The answer at `path`.
    pub(crate) fn get(&self, path: &str) -> Option<Response<Vec<u8>>> {
        let (_, kind, text) = self.0.iter().find(|(page, ..)| *page == path)?;
        let mut response = Response::new(text.clone().into_bytes());
        let headers = response.headers_mut();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(kind));
        headers.insert(header::CONTENT_SECURITY_POLICY, POLICY);
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        headers.insert(header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff"));
        headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
        Some(response)
    }
}

/// The script that gives the components the offers and the words of the site.
fn script(offers: &[Offer], sign_up: SignUp, words: &[(String, String)]) -> String {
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
    format!("import {{ configure }} from \"/rsauthnz-components.js\";\nconfigure({settings});\n")
}

/// Writes `offer` in the form of `configure`.
fn permission(offer: &Offer, item: &mut Members<'_>) -> Result<(), json::Error> {
    item.member("resource").str(&offer.resource.to_string())?;
    item.member("action").str(&offer.action.to_string())?;
    if offer.approval {
        item.member("approval").bool(true)?;
    }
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

/// The red, green, and blue of a color such as `#1f3f9e`.
fn color_of(text: &str) -> Option<[u8; 3]> {
    let digits = text.strip_prefix('#')?;
    let valid = digits.len() == 6 && digits.bytes().all(|digit| digit.is_ascii_hexdigit());
    let [_, color @ ..] = u32::from_str_radix(digits, 16).ok()?.to_be_bytes();
    valid.then_some(color)
}

/// `color` with the smallest part of `end`, black or white, that makes it readable on `card`. So the color of each brand
/// serves in the light and in the dark scheme, also as the background of a white or a black text.
fn readable(color: [u8; 3], end: u8, card: [u8; 3]) -> String {
    let mixed = (0..=20).map(|part: u8| {
        color.map(|own| {
            let sum = u16::from(own) * u16::from(20 - part) + u16::from(end) * u16::from(part);
            u8::try_from(sum / 20).expect("a mean of two bytes is a byte")
        })
    });
    let readable = |color: &[u8; 3]| {
        let (one, other) = (luminance(*color) + 0.05, luminance(card) + 0.05);
        one.max(other) / one.min(other) >= CONTRAST_MIN
    };
    let [red, green, blue] = mixed.into_iter().find(readable).unwrap_or([end; 3]);
    format!("#{red:02x}{green:02x}{blue:02x}")
}

/// The relative luminance of WCAG 2.2.
fn luminance(color: [u8; 3]) -> f64 {
    let [red, green, blue] = color.map(|part| {
        let part = f64::from(part) / 255.0;
        if part <= 0.04045 {
            part / 12.92
        } else {
            ((part + 0.055) / 1.055).powf(2.4)
        }
    });
    0.2126 * red + 0.7152 * green + 0.0722 * blue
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
