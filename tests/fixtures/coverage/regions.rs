// Fixture for scripts/coverage-production.sh --self-test: test-only regions.
#[cfg(test)]
use std::collections::HashMap;

pub fn early() -> u32 {
    1
}

#[cfg(test)]
#[allow(dead_code)]
fn helper() -> u32 {
    2
}

pub struct S;

impl S {
    pub fn real(&self) -> &'static str {
        "}{ not a brace"
    }
    #[cfg(test)]
    fn only_test(&self) -> char {
        '}'
    }
    pub fn after(&self) -> u32 {
        3
    }
}

#[cfg(not(test))]
pub fn not_test() -> u32 {
    4
}

#[cfg(all(test, feature = "x"))]
const LIMIT: [u8; 2] = [1, 2];

#[cfg(test)]
pub use other::{a, b};

pub fn last() -> u32 {
    5 // #[cfg(test)] inside a comment is not an attribute
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t() {
        let s = "}";
        assert_eq!(early(), 1);
    }
}

pub struct Gated {
    #[cfg(test)]
    pub mock: bool,
    pub real: u32,
}

impl Gated {
    pub fn after_field(&self) -> u32 {
        6
    }
}

pub enum Kind {
    #[cfg(test)]
    OnlyTest,
    Real,
}

pub fn pick(k: Kind) -> u32 {
    match k {
        #[cfg(test)]
        Kind::OnlyTest => 7,
        Kind::Real => 8,
    }
}
