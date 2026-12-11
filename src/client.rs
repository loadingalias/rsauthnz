//! The client label of a ceremony: one browser and one operating system from a closed set, such as "Chrome on macOS".
//!
//! The account page names a session and a passkey with no name by the label of its ceremony, so the owner tells them
//! apart. The HTTP binding derives the label from the `User-Agent` field of the request
//! ([`Client::from_user_agent`]), and gives it to the ceremony input, such as
//! [`passkey::Response::with_client`](crate::passkey::Response::with_client). A record keeps only the label, never the
//! text of the field, so the label identifies no person.

use core::fmt;

/// The browser of a client label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Browser {
    /// No browser of the set: the field names none, or a browser that the set does not have.
    Unknown,
    /// Google Chrome, and each browser that names only Chrome, such as Brave.
    Chrome,
    /// Microsoft Edge.
    Edge,
    /// Safari.
    Safari,
    /// Firefox.
    Firefox,
    /// Opera.
    Opera,
    /// Samsung Internet.
    Samsung,
}

/// The operating system of a client label.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum System {
    /// No system of the set.
    Unknown,
    /// macOS. An iPad that asks for the desktop site also names macOS.
    MacOs,
    /// Windows.
    Windows,
    /// Linux.
    Linux,
    /// ChromeOS.
    ChromeOs,
    /// iOS.
    Ios,
    /// iPadOS.
    IpadOs,
    /// Android.
    Android,
}

/// The client label of a ceremony: its browser and its operating system.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Client {
    /// The browser.
    pub browser: Browser,
    /// The operating system.
    pub system: System,
}

/// The most bytes of a `User-Agent` field that [`Client::from_user_agent`] reads. A longer field gives its label from
/// this prefix.
pub const USER_AGENT_BYTES_MAX: usize = 1024;

impl Client {
    /// The label of no ceremony input: an unknown browser on an unknown system.
    pub const UNKNOWN: Self = Self {
        browser: Browser::Unknown,
        system: System::Unknown,
    };

    /// The label of the `User-Agent` field `text`. It reads at most [`USER_AGENT_BYTES_MAX`] bytes, and a field
    /// that names no browser or no system of the set gives [`Browser::Unknown`] or [`System::Unknown`].
    ///
    /// Cost class: [`Parse`](crate::limits::Class::Parse). One scan of the prefix for each token of the set.
    #[must_use]
    pub fn from_user_agent(text: &[u8]) -> Self {
        let text = text.get(..USER_AGENT_BYTES_MAX).unwrap_or(text);
        let has = |token: &[u8]| text.windows(token.len()).any(|window| window == token);
        // The order matters: each browser names the engines that it copies, and iOS names Mac OS X.
        let browser = if has(b"Edg/") || has(b"EdgA/") || has(b"EdgiOS/") {
            Browser::Edge
        } else if has(b"OPR/") || has(b"OPiOS/") {
            Browser::Opera
        } else if has(b"SamsungBrowser/") {
            Browser::Samsung
        } else if has(b"Firefox/") || has(b"FxiOS/") {
            Browser::Firefox
        } else if has(b"Chrome/") || has(b"CriOS/") {
            Browser::Chrome
        } else if has(b"Safari/") && has(b"Version/") {
            Browser::Safari
        } else {
            Browser::Unknown
        };
        let system = if has(b"iPhone") {
            System::Ios
        } else if has(b"iPad") {
            System::IpadOs
        } else if has(b"Android") {
            System::Android
        } else if has(b"CrOS") {
            System::ChromeOs
        } else if has(b"Windows") {
            System::Windows
        } else if has(b"Macintosh") {
            System::MacOs
        } else if has(b"Linux") {
            System::Linux
        } else {
            System::Unknown
        };
        Self { browser, system }
    }

    /// The number of the label in a record form: the browser times 16 plus the system.
    pub(crate) const fn number(self) -> u64 {
        let browser = match self.browser {
            Browser::Unknown => 0,
            Browser::Chrome => 1,
            Browser::Edge => 2,
            Browser::Safari => 3,
            Browser::Firefox => 4,
            Browser::Opera => 5,
            Browser::Samsung => 6,
        };
        let system = match self.system {
            System::Unknown => 0,
            System::MacOs => 1,
            System::Windows => 2,
            System::Linux => 3,
            System::ChromeOs => 4,
            System::Ios => 5,
            System::IpadOs => 6,
            System::Android => 7,
        };
        browser * 16 + system
    }

    /// The label of the number `number` of a record form. A number that a later form adds reads as unknown.
    pub(crate) const fn from_number(number: u64) -> Self {
        let browser = match number / 16 {
            1 => Browser::Chrome,
            2 => Browser::Edge,
            3 => Browser::Safari,
            4 => Browser::Firefox,
            5 => Browser::Opera,
            6 => Browser::Samsung,
            _ => Browser::Unknown,
        };
        let system = match number % 16 {
            1 => System::MacOs,
            2 => System::Windows,
            3 => System::Linux,
            4 => System::ChromeOs,
            5 => System::Ios,
            6 => System::IpadOs,
            7 => System::Android,
            _ => System::Unknown,
        };
        Self { browser, system }
    }
}

impl fmt::Display for Client {
    /// The label as a person reads it, such as "Chrome on macOS", "Firefox", or "A browser on Windows".
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let browser = match self.browser {
            Browser::Unknown => "A browser",
            Browser::Chrome => "Chrome",
            Browser::Edge => "Edge",
            Browser::Safari => "Safari",
            Browser::Firefox => "Firefox",
            Browser::Opera => "Opera",
            Browser::Samsung => "Samsung Internet",
        };
        let system = match self.system {
            System::Unknown => return f.write_str(browser),
            System::MacOs => "macOS",
            System::Windows => "Windows",
            System::Linux => "Linux",
            System::ChromeOs => "ChromeOS",
            System::Ios => "iOS",
            System::IpadOs => "iPadOS",
            System::Android => "Android",
        };
        write!(f, "{browser} on {system}")
    }
}

#[cfg(test)]
mod tests;
