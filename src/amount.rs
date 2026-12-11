//! Amounts as people type them on the command line, with an explicit unit.
//!
//! A bare whole number is ambiguous (2 BQP, or 2 base units, 10^8 times
//! less?), so it is refused rather than guessed: an amount is a decimal
//! (`2.0`, `0.00001`) or a number with `bqp` (`2bqp`, `2.5bqp`) for coins, or
//! a whole number with `base` (`2000base`) for base units. `0` alone is
//! accepted, being the same in both. Units are case-insensitive (`2BQP`,
//! `2000BASE`); leading zeros are allowed (`002bqp`); a decimal may omit its
//! whole part (`.5`) but not its fraction (`2.` is refused). Nothing above
//! `MAX_MONEY` is accepted. JSON-RPC parameters stay base-unit
//! integers; this rule is only for what a person types.

use crate::tx::{Amount, COIN, MAX_MONEY};

/// Parse an amount with its unit (see the module docs).
pub fn parse_amount(s: &str) -> Result<Amount, String> {
    let v = parse_unbounded(s)?;
    if v > MAX_MONEY {
        return Err(format!(
            "bad amount {s:?}: more than all the money there will ever be ({} BQP)",
            MAX_MONEY / COIN
        ));
    }
    Ok(v)
}

fn parse_unbounded(s: &str) -> Result<Amount, String> {
    let t = s.trim();
    let lower = t.to_ascii_lowercase();
    let bad = || format!("bad amount {s:?}");
    if let Some(n) = lower.strip_suffix("base") {
        if n.is_empty() || !n.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "{}: base units are a whole number, like 2000base",
                bad()
            ));
        }
        return n.parse().map_err(|_| bad());
    }
    let (coins, explicit) = match lower.strip_suffix("bqp") {
        Some(n) => (n, true),
        None => (lower.as_str(), false),
    };
    let (whole, frac) = match coins.split_once('.') {
        Some((w, f)) => (w, Some(f)),
        None => (coins, None),
    };
    if !explicit && frac.is_none() && whole != "0" {
        return Err(format!(
            "ambiguous amount {s:?}: write {t}.0 (or {t}bqp) for BQP, or {t}base for base units"
        ));
    }
    if whole.is_empty() && frac.is_none_or(str::is_empty) {
        return Err(bad());
    }
    if !whole.bytes().all(|b| b.is_ascii_digit()) {
        return Err(bad());
    }
    let w: Amount = if whole.is_empty() {
        0
    } else {
        whole.parse().map_err(|_| bad())?
    };
    let f: Amount = match frac {
        None => 0,
        Some(f) if f.is_empty() || f.len() > 8 || !f.bytes().all(|b| b.is_ascii_digit()) => {
            return Err(format!("{}: at most 8 decimal places", bad()));
        }
        Some(f) => format!("{f:0<8}").parse().map_err(|_| bad())?,
    };
    w.checked_mul(COIN)
        .and_then(|x| x.checked_add(f))
        .ok_or_else(|| format!("{}: too large", bad()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coins_and_base_units_with_their_unit() {
        for (s, v) in [
            ("2.0", 2 * COIN),
            ("1.5", 150_000_000),
            ("0.00001", 1_000),
            (".5", 50_000_000),
            ("2bqp", 2 * COIN),
            ("2.5BQP", 250_000_000),
            ("2000base", 2_000),
            ("2000BASE", 2_000),
            ("2BQP", 2 * COIN),
            ("002bqp", 2 * COIN),
            ("02000base", 2_000),
            ("0.5", 50_000_000),
            ("0", 0),
            ("0.0", 0),
            ("0base", 0),
            (" 3.0 ", 3 * COIN),
        ] {
            assert_eq!(parse_amount(s), Ok(v), "{s}");
        }
    }

    #[test]
    fn a_bare_whole_number_is_refused_with_both_spellings() {
        let e = parse_amount("2").unwrap_err();
        assert!(
            e.contains("2.0") && e.contains("2bqp") && e.contains("2base"),
            "{e}"
        );
        assert!(parse_amount("2000").is_err());
    }

    #[test]
    fn malformed_amounts_are_refused() {
        for s in [
            "",
            ".",
            "bqp",
            "base",
            "1.5base",
            "-1.0",
            "1.123456789",
            "2.",
            "1e3.0",
            "x.0",
            "99999999999999.0",
            "1.0bqpx",
            "2 bqp",
            "+1.0",
        ] {
            assert!(parse_amount(s).is_err(), "{s} accepted");
        }
    }

    #[test]
    fn nothing_above_max_money() {
        assert_eq!(parse_amount(&format!("{MAX_MONEY}base")), Ok(MAX_MONEY));
        let e = parse_amount(&format!("{}base", MAX_MONEY + 1)).unwrap_err();
        assert!(e.contains("more than all the money"), "{e}");
        assert!(parse_amount(&format!("{}.0", MAX_MONEY / COIN + 1)).is_err());
    }
}
