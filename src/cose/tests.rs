use super::seen::{GENERATION_MAX, Seen};

/// Contract: the memory of a key for the signatures that it verified has a bound. A signature in use stays, and one with
/// no use for two generations costs its check again.
#[test]
fn a_key_remembers_a_signature_in_use_and_forgets_the_others() {
    let seen = Seen::default();
    let digest = |number: usize| {
        let mut digest = [0; 32];
        digest[..8].copy_from_slice(&number.to_be_bytes());
        digest
    };
    let checks = |number| {
        let mut checks = 0;
        let checked: Result<(), ()> = seen.once(digest(number), || {
            checks += 1;
            Ok(())
        });
        assert_eq!(checked, Ok(()));
        checks
    };
    assert_eq!((checks(0), checks(1)), (1, 1));
    for number in 2..=2 * GENERATION_MAX {
        assert_eq!((checks(number), checks(0)), (1, 0));
    }
    assert_eq!(checks(1), 1);
    // A refusal stays out.
    assert_eq!(seen.once(digest(usize::MAX), || Err(())), Err(()));
    assert_eq!(checks(usize::MAX), 1);
}
