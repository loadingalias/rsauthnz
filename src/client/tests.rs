use super::{Browser, Client, System, USER_AGENT_BYTES_MAX};

/// Each browser names the engines that it copies, and iOS names Mac OS X, so a label from the first match names the
/// wrong client. Each field is the `User-Agent` of a real browser.
#[test]
fn each_browser_and_system_of_the_set_gets_its_own_label() {
    for (field, label) in [
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
            "Chrome on macOS",
        ),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Safari/605.1.15",
            "Safari on macOS",
        ),
        (
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:162.0) Gecko/20100101 Firefox/162.0",
            "Firefox on macOS",
        ),
        (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 Edg/159.0.0.0",
            "Edge on Windows",
        ),
        (
            "Mozilla/5.0 (iPhone; CPU iPhone OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/159.0.0.0 Mobile/15E148 Safari/604.1",
            "Chrome on iOS",
        ),
        (
            "Mozilla/5.0 (iPad; CPU OS 27_2 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.2 Mobile/15E148 Safari/604.1",
            "Safari on iPadOS",
        ),
        (
            "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36",
            "Samsung Internet on Android",
        ),
        (
            "Mozilla/5.0 (X11; Linux x86_64; rv:162.0) Gecko/20100101 Firefox/162.0",
            "Firefox on Linux",
        ),
        ("curl/8.17.0", "A browser"),
    ] {
        assert_eq!(Client::from_user_agent(field.as_bytes()).to_string(), label, "{field}");
    }
}

/// A token after the bound gives no label, so a long field costs no more than the bound.
#[test]
fn a_field_names_its_client_only_within_its_bound() {
    let mut field = vec![b' '; USER_AGENT_BYTES_MAX];
    field.extend_from_slice(b"Firefox/162.0 (Windows)");
    assert_eq!(Client::from_user_agent(&field), Client::UNKNOWN);
}

/// A record keeps the number of a label, so a number that reads back as another label renames each stored session and
/// passkey.
#[test]
fn each_label_reads_back_from_its_number() {
    let browsers = [
        Browser::Unknown,
        Browser::Chrome,
        Browser::Edge,
        Browser::Safari,
        Browser::Firefox,
        Browser::Opera,
        Browser::Samsung,
    ];
    let systems = [
        System::Unknown,
        System::MacOs,
        System::Windows,
        System::Linux,
        System::ChromeOs,
        System::Ios,
        System::IpadOs,
        System::Android,
    ];
    for browser in browsers {
        for system in systems {
            let client = Client { browser, system };
            assert_eq!(Client::from_number(client.number()), client);
        }
    }
}
