// Fixture for scripts/coverage-production.sh --self-test.
pub fn a() -> u32 {
    1
}
pub fn b(x: u32) -> u32 {
    if x > 1 {
        x
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_is_one() {
        assert_eq!(a(), 1);
    }
}
