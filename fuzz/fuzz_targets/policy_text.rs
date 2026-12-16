//! Rule text from the console and the API: selectors, prefixes and ports.
#![no_main]
use libfuzzer_sys::fuzz_target;
use zt_policy::{Ipv4Net, Port, Selector};

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(n) = s.parse::<Ipv4Net>() {
        // what prints parses back to the same prefix
        assert_eq!(n.to_string().parse::<Ipv4Net>().ok(), Some(n));
    }
    if let Ok(p) = s.parse::<Port>() {
        assert_eq!(p.to_string().parse::<Port>().ok(), Some(p));
    }
    let _ = s.parse::<Selector>();
});
