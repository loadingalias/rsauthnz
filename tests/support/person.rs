//! The scan of a store for the data of a person (A735).

use core::num::NonZeroUsize;

use rsauthnz::store::{Kind, Store};

/// The names of the values of `person` that a record of `store` holds in its key or in its data.
pub(crate) async fn held<'a, S: Store + Clone>(store: &S, person: &[(&'a str, &[u8])]) -> Vec<&'a str> {
    const PAGE: NonZeroUsize = NonZeroUsize::new(1_024).expect("the page is not empty");
    let mut bytes = Vec::new();
    for kind in Kind::ALL {
        let records = store.clone().range(&kind.key(&[]).expect("a prefix"), None, PAGE).await;
        let records = records.expect("the records of the kind");
        assert!(records.len() < PAGE.get(), "one page has each record of {kind:?}");
        for (key, record) in records {
            bytes.extend([key.as_bytes().into(), record.data]);
        }
    }
    present(&bytes, person)
}

/// The names of the values of `person` that one of `bytes` holds.
pub(crate) fn present<'a>(bytes: &[Box<[u8]>], person: &[(&'a str, &[u8])]) -> Vec<&'a str> {
    let holds = |value: &[u8]| {
        bytes
            .iter()
            .any(|bytes| bytes.windows(value.len()).any(|part| part == value))
    };
    let present = person.iter().filter(|(_, value)| holds(value));
    present.map(|(what, _)| *what).collect()
}
