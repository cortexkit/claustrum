//! Ids for prepared fleet secret records. Production always draws them at random; recorded
//! reply samples need the same bytes on every run, so tests may supply a counter instead.

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

#[cfg(any(test, feature = "test-support"))]
thread_local! {
    static NEXT: std::cell::Cell<Option<u128>> = const { std::cell::Cell::new(None) };
}

/// Run `f` with ids drawn from a counter starting at `first` on this thread, instead of
/// from the system random source. Only for recording deterministic samples.
#[cfg(any(test, feature = "test-support"))]
pub fn with_fixed_ids<T>(first: u128, f: impl FnOnce() -> T) -> T {
    struct Reset(Option<u128>);
    impl Drop for Reset {
        fn drop(&mut self) {
            NEXT.with(|next| next.set(self.0));
        }
    }
    let _reset = Reset(NEXT.with(|next| next.replace(Some(first))));
    f()
}

fn fixed() -> Option<u128> {
    #[cfg(any(test, feature = "test-support"))]
    {
        NEXT.with(|next| {
            let value = next.get()?;
            next.set(Some(value.wrapping_add(1)));
            Some(value)
        })
    }
    #[cfg(not(any(test, feature = "test-support")))]
    {
        None
    }
}

/// 128 random bits as 32 lowercase hex digits, the id form fleet records use.
pub(super) fn record_id() -> Result<String, getrandom::Error> {
    let value = match fixed() {
        Some(value) => value,
        None => {
            let mut random = [0; 16];
            getrandom::getrandom(&mut random)?;
            u128::from_be_bytes(random)
        }
    };
    Ok(format!("{value:032x}"))
}

/// A request id in the ULID form secret requests use: the millisecond time in the top 48
/// bits and 80 random bits below it.
pub(super) fn request_id(now_ms: i64) -> Option<String> {
    let Some(low) = fixed() else {
        return crate::agent_secret::request_id(now_ms).ok();
    };
    let time = u64::try_from(now_ms).ok().filter(|time| *time < 1 << 48)?;
    let mut value = (u128::from(time) << 80) | (low & ((1 << 80) - 1));
    let mut text = [b'0'; 26];
    for c in text.iter_mut().rev() {
        *c = CROCKFORD[(value & 31) as usize];
        value >>= 5;
    }
    String::from_utf8(text.to_vec()).ok()
}
