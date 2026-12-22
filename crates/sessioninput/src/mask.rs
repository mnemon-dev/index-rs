use std::borrow::Cow;
use std::sync::OnceLock;

use regex::Regex;

const FEAT_SECRET: u16 = 1 << 0;
const FEAT_PASS_KW: u16 = 1 << 1;
const FEAT_PASS_SEP: u16 = 1 << 2;
const FEAT_PASS_VAL: u16 = 1 << 3;
const FEAT_IBAN: u16 = 1 << 4;
const FEAT_SSN: u16 = 1 << 5;
const FEAT_EMAIL: u16 = 1 << 6;
const FEAT_ACCOUNT_KW: u16 = 1 << 7;
const FEAT_PASSPORT_KW: u16 = 1 << 8;
const FEAT_LICENSE_KW: u16 = 1 << 9;
const FEAT_CARD: u16 = 1 << 10;
const FEAT_PHONE: u16 = 1 << 11;
const FEAT_NUL: u16 = 1 << 12;

fn card_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?-u:\b[0-9](?:[ -]?[0-9]){12,18}\b)").unwrap())
}
fn ssn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?-u:\b[0-9]{3}-[0-9]{2}-[0-9]{4}\b)").unwrap())
}
fn iban_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u:\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b)")
            .unwrap()
    })
}
fn secret_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u:\bsk-[A-Za-z0-9_-]{20,}|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bxox[abprs]-[0-9]+-[A-Za-z0-9-]{10,}|\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})|(?-u:-----BEGIN [A-Z ]*PRIVATE KEY-----)(?s:.)*?(?:(?-u:-----END [A-Z ]*PRIVATE KEY-----)|$)").unwrap()
    })
}
fn password_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?-u:\b)((?i:password|passwd|passcode|pin(?: code)?))([\t\n\f\r ]*(?:(?i:is)|:|=)[\t\n\f\r ]*)([^\t\n\f\r "'.,;\[\]<>{}()]{4,})"#).unwrap()
    })
}
fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u:\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b)").unwrap()
    })
}
fn phone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?-u:(?:\+[0-9]{1,3}[ .-]?)?(?:\([0-9]{3}\)|\b[0-9]{3})[ .-][0-9]{3}[ .-][0-9]{4}\b)").unwrap()
    })
}
fn account_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)((?-u:\b)(?:bank[\t\n\f\r ]+)?(?:account|acct)(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)((?-u:[0-9](?:[ -]?[0-9]){7,16}\b))").unwrap()
    })
}
fn passport_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)((?-u:\b)passport(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)([A-Z0-9]{6,15})(?-u:\b)").unwrap()
    })
}
fn license_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)((?-u:\b)(?:driver'?s?[\t\n\f\r ]+)?licen[cs]e(?:[\t\n\f\r ]+(?:number|no\.?|#))?[\t\n\f\r ]*(?:is[\t\n\f\r ]+|:[\t\n\f\r ]*|=[\t\n\f\r ]*|#[\t\n\f\r ]*)?)([A-Z0-9][A-Z0-9-]{4,19})(?-u:\b)").unwrap()
    })
}

#[inline]
fn is_digit_byte(b: u8) -> bool {
    b.is_ascii_digit()
}

#[inline]
fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[inline]
fn is_email_local_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || b == b'.'
        || b == b'_'
        || b == b'%'
        || b == b'+'
        || b == b'-'
}

#[inline]
fn is_email_domain_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'.' || b == b'-'
}

#[inline]
fn is_phone_sep_byte(b: u8) -> bool {
    b == b' ' || b == b'.' || b == b'-'
}

fn has_password_value_byte(s: &str) -> bool {
    for &b in s.as_bytes() {
        if b.is_ascii_digit()
            || matches!(
                b,
                b'!' | b'@' | b'#' | b'$' | b'%' | b'^' | b'&' | b'*' | b'+' | b'=' | b'?' | b'~' | b'-'
            )
        {
            return true;
        }
    }
    false
}

const TAG_NONE: u8 = 0;
const TAG_DIGIT: u8 = 1;
const TAG_UPPER: u8 = 2;
const TAG_HYPHEN: u8 = 3;
const TAG_AT: u8 = 4;
const TAG_COLON: u8 = 5;
const TAG_EQ: u8 = 6;
const TAG_SYM: u8 = 7;
const TAG_UNDERSCORE: u8 = 8;
const TAG_LOWER_P: u8 = 9;
const TAG_LOWER_I: u8 = 10;
const TAG_LOWER_A: u8 = 11;
const TAG_LOWER_L: u8 = 12;
const TAG_UTF8_C5: u8 = 13;
const TAG_UTF8_E2: u8 = 14;
const TAG_NUL: u8 = 15;

const BYTE_TAG: [u8; 256] = {
    let mut t = [TAG_NONE; 256];
    t[0] = TAG_NUL;
    let mut b = b'0';
    while b <= b'9' {
        t[b as usize] = TAG_DIGIT;
        b += 1;
    }
    let mut u = b'A';
    while u <= b'Z' {
        t[u as usize] = TAG_UPPER;
        u += 1;
    }
    t[b'-' as usize] = TAG_HYPHEN;
    t[b'@' as usize] = TAG_AT;
    t[b':' as usize] = TAG_COLON;
    t[b'=' as usize] = TAG_EQ;
    t[b'!' as usize] = TAG_SYM;
    t[b'#' as usize] = TAG_SYM;
    t[b'$' as usize] = TAG_SYM;
    t[b'%' as usize] = TAG_SYM;
    t[b'^' as usize] = TAG_SYM;
    t[b'&' as usize] = TAG_SYM;
    t[b'*' as usize] = TAG_SYM;
    t[b'+' as usize] = TAG_SYM;
    t[b'?' as usize] = TAG_SYM;
    t[b'~' as usize] = TAG_SYM;
    t[b'_' as usize] = TAG_UNDERSCORE;
    t[b'p' as usize] = TAG_LOWER_P;
    t[b'i' as usize] = TAG_LOWER_I;
    t[b'a' as usize] = TAG_LOWER_A;
    t[b'l' as usize] = TAG_LOWER_L;
    t[0xC5] = TAG_UTF8_C5;
    t[0xE2] = TAG_UTF8_E2;
    t
};

#[inline]
fn is_id_val_cont_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b >= 0x80
}

#[inline]
fn check_kw_after_alnum_rule(text: &[u8], after_pos: usize, n: usize, min_direct_run: usize) -> bool {
    if after_pos >= n {
        return false;
    }
    let c = text[after_pos];
    if matches!(c, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r' | b':' | b'=' | b'#') {
        return true;
    }
    if (c | 0x20) == b'i'
        && after_pos + 1 < n
        && ((text[after_pos + 1] | 0x20) == b's' || text[after_pos + 1] == 0xC5)
    {
        return true;
    }
    if (c.is_ascii_alphanumeric() || c == 0xC5 || c == 0xE2) && after_pos + min_direct_run <= n {
        for &b in &text[after_pos + 1..after_pos + min_direct_run] {
            if !is_id_val_cont_byte(b) {
                return false;
            }
        }
        return true;
    }
    false
}

#[inline]
fn check_kw_after_digit_rule(text: &[u8], after_pos: usize, n: usize) -> bool {
    if after_pos >= n {
        return false;
    }
    let c = text[after_pos];
    if matches!(
        c,
        b' ' | b'\t' | b'\n' | b'\x0c' | b'\r' | b':' | b'=' | b'#' | b'0'..=b'9'
    ) {
        return true;
    }
    (c | 0x20) == b'i'
        && after_pos + 1 < n
        && ((text[after_pos + 1] | 0x20) == b's' || text[after_pos + 1] == 0xC5)
}

#[inline]
fn scan_pass_or_passport_kw(text: &[u8], i: usize, n: usize) -> u16 {
    let mut f = 0u16;
    if i == 0 || !is_word_byte(text[i - 1]) {
        if i + 8 <= n
            && (text[i + 1] | 0x20) == b'i'
            && (text[i + 2] | 0x20) == b'n'
            && (!is_word_byte(text[i + 3]) || (text[i + 3] | 0x20) == b'i')
        {
            f |= FEAT_PASS_KW;
        }
        if i + 11 <= n
            && (text[i + 1] | 0x20) == b'a'
            && (text[i + 2] | 0x20) == b's'
            && (text[i + 3] | 0x20) == b's'
        {
            let c4 = text[i + 4] | 0x20;
            if c4 == b'w' || c4 == b'c' {
                f |= FEAT_PASS_KW;
            } else if c4 == b'p'
                && i + 14 <= n
                && (text[i + 5] | 0x20) == b'o'
                && (text[i + 6] | 0x20) == b'r'
                && (text[i + 7] | 0x20) == b't'
                && check_kw_after_alnum_rule(text, i + 8, n, 6)
            {
                f |= FEAT_PASSPORT_KW;
            }
        }
    }
    f
}

#[inline]
fn scan_account_kw(text: &[u8], i: usize, n: usize) -> u16 {
    if (i == 0 || !is_word_byte(text[i - 1]))
        && i + 12 <= n
        && (text[i + 1] | 0x20) == b'c'
        && (text[i + 2] | 0x20) == b'c'
    {
        let c3 = text[i + 3] | 0x20;
        if c3 == b't' && check_kw_after_digit_rule(text, i + 4, n) {
            return FEAT_ACCOUNT_KW;
        }
        if c3 == b'o'
            && i + 15 <= n
            && (text[i + 4] | 0x20) == b'u'
            && (text[i + 5] | 0x20) == b'n'
            && (text[i + 6] | 0x20) == b't'
            && check_kw_after_digit_rule(text, i + 7, n)
        {
            return FEAT_ACCOUNT_KW;
        }
    }
    0
}

#[inline]
fn scan_license_kw(text: &[u8], i: usize, n: usize) -> u16 {
    if (i == 0 || !is_word_byte(text[i - 1]))
        && i + 12 <= n
        && (text[i + 1] | 0x20) == b'i'
        && (text[i + 2] | 0x20) == b'c'
        && (text[i + 3] | 0x20) == b'e'
        && (text[i + 4] | 0x20) == b'n'
        && ((text[i + 5] | 0x20) == b'c' || (text[i + 5] | 0x20) == b's')
        && (text[i + 6] | 0x20) == b'e'
        && check_kw_after_alnum_rule(text, i + 7, n, 5)
    {
        FEAT_LICENSE_KW
    } else {
        0
    }
}

#[inline]
fn check_phone_at_sep2(text: &[u8], i: usize, n: usize) -> bool {
    i >= 7
        && i + 4 < n
        && is_phone_sep_byte(text[i - 4])
        && is_digit_byte(text[i - 1])
        && is_digit_byte(text[i - 2])
        && is_digit_byte(text[i - 3])
        && is_digit_byte(text[i + 1])
        && is_digit_byte(text[i + 2])
        && is_digit_byte(text[i + 3])
        && is_digit_byte(text[i + 4])
        && (text[i - 5] == b')' || is_digit_byte(text[i - 5]))
}

fn scan_mask_features(src: &str) -> (u16, usize) {
    let text = src.as_bytes();
    let n = text.len();
    if n < 6 {
        let flags = if text.contains(&0) { FEAT_NUL } else { 0 };
        return (flags, 0);
    }
    let mut flags = 0u16;
    let mut digits = 0usize;
    let mut card_run = 0usize;
    let mut last_digit_idx = 0usize;
    let mut i = 0usize;
    while i < n {
        while i + 8 <= n {
            if (BYTE_TAG[text[i] as usize]
                | BYTE_TAG[text[i + 1] as usize]
                | BYTE_TAG[text[i + 2] as usize]
                | BYTE_TAG[text[i + 3] as usize]
                | BYTE_TAG[text[i + 4] as usize]
                | BYTE_TAG[text[i + 5] as usize]
                | BYTE_TAG[text[i + 6] as usize]
                | BYTE_TAG[text[i + 7] as usize])
                == 0
            {
                i += 8;
            } else {
                break;
            }
        }
        if i >= n {
            break;
        }
        let b = text[i];
        let tag = BYTE_TAG[b as usize];
        if tag == TAG_NONE {
            i += 1;
            continue;
        }
        if tag == TAG_DIGIT {
            digits += 1;
            flags |= FEAT_PASS_VAL;
            if card_run > 0
                && (i == last_digit_idx + 1
                    || (i == last_digit_idx + 2 && (text[i - 1] == b' ' || text[i - 1] == b'-')))
            {
                card_run += 1;
            } else {
                card_run = 1;
            }
            last_digit_idx = i;
            if card_run >= 13 {
                flags |= FEAT_CARD;
            }
            if i >= 8 && is_phone_sep_byte(text[i - 1]) && check_phone_at_sep2(text, i - 1, n) {
                flags |= FEAT_PHONE;
            }
            i += 1;
            continue;
        }
        match tag {
            TAG_NUL => {
                flags |= FEAT_NUL;
            }
            TAG_UPPER => {
                if i + 15 <= n
                    && text[i + 1].is_ascii_uppercase()
                    && is_digit_byte(text[i + 2])
                    && is_digit_byte(text[i + 3])
                    && (text[i + 4] == b' '
                        || text[i + 4].is_ascii_uppercase()
                        || is_digit_byte(text[i + 4]))
                    && (i == 0 || !is_word_byte(text[i - 1]))
                {
                    flags |= FEAT_IBAN;
                }
                match b {
                    b'A' => {
                        if i + 20 <= n
                            && text[i + 1] == b'K'
                            && text[i + 2] == b'I'
                            && text[i + 3] == b'A'
                            && (i == 0 || !is_word_byte(text[i - 1]))
                        {
                            flags |= FEAT_SECRET;
                        }
                        flags |= scan_account_kw(text, i, n);
                    }
                    b'J' => {
                        if i >= 2
                            && i + 30 <= n
                            && text[i - 2] == b'e'
                            && text[i - 1] == b'y'
                            && (i == 2 || !is_word_byte(text[i - 3]))
                        {
                            flags |= FEAT_SECRET;
                        }
                    }
                    b'P' => flags |= scan_pass_or_passport_kw(text, i, n),
                    b'I' => {
                        if i + 1 < n && (text[i + 1] | 0x20) == b's' {
                            flags |= FEAT_PASS_SEP;
                        }
                    }
                    b'L' => flags |= scan_license_kw(text, i, n),
                    _ => {}
                }
            }
            TAG_HYPHEN => {
                flags |= FEAT_PASS_VAL;
                if i >= 2
                    && i + 21 <= n
                    && text[i - 2] == b's'
                    && text[i - 1] == b'k'
                    && (i == 2 || !is_word_byte(text[i - 3]))
                {
                    flags |= FEAT_SECRET;
                }
                if i >= 4
                    && i + 13 <= n
                    && text[i - 4] == b'x'
                    && text[i - 3] == b'o'
                    && text[i - 2] == b'x'
                    && matches!(text[i - 1], b'a' | b'b' | b'p' | b'r' | b's')
                    && (i == 4 || !is_word_byte(text[i - 5]))
                {
                    flags |= FEAT_SECRET;
                }
                if i >= 3
                    && i + 7 < n
                    && text[i + 3] == b'-'
                    && text[i - 3] != b'9'
                    && is_digit_byte(text[i - 3])
                    && is_digit_byte(text[i - 2])
                    && is_digit_byte(text[i - 1])
                    && is_digit_byte(text[i + 1])
                    && is_digit_byte(text[i + 2])
                    && is_digit_byte(text[i + 4])
                    && is_digit_byte(text[i + 5])
                    && is_digit_byte(text[i + 6])
                    && is_digit_byte(text[i + 7])
                    && (i == 3 || !is_word_byte(text[i - 4]))
                    && (i + 8 == n || !is_word_byte(text[i + 8]))
                    && &text[i - 3..i] != b"000"
                    && &text[i - 3..i] != b"666"
                    && &text[i + 1..i + 3] != b"00"
                    && &text[i + 4..i + 8] != b"0000"
                {
                    flags |= FEAT_SSN;
                }
                if i + 27 <= n && &text[i + 1..i + 11] == b"----BEGIN " {
                    flags |= FEAT_SECRET;
                }
            }
            TAG_AT => {
                flags |= FEAT_PASS_VAL;
                if i >= 1
                    && i + 4 < n
                    && is_email_local_byte(text[i - 1])
                    && is_email_domain_byte(text[i + 1])
                {
                    flags |= FEAT_EMAIL;
                }
            }
            TAG_COLON => flags |= FEAT_PASS_SEP,
            TAG_EQ => flags |= FEAT_PASS_SEP | FEAT_PASS_VAL,
            TAG_SYM => flags |= FEAT_PASS_VAL,
            TAG_UNDERSCORE => {
                if i >= 3
                    && i + 37 <= n
                    && text[i - 3] == b'g'
                    && text[i - 2] == b'h'
                    && matches!(text[i - 1], b'p' | b'o' | b'u' | b's' | b'r')
                    && (i == 3 || !is_word_byte(text[i - 4]))
                {
                    flags |= FEAT_SECRET;
                }
            }
            TAG_LOWER_P => flags |= scan_pass_or_passport_kw(text, i, n),
            TAG_LOWER_I => {
                if i + 1 < n && (text[i + 1] | 0x20) == b's' {
                    flags |= FEAT_PASS_SEP;
                }
            }
            TAG_LOWER_A => flags |= scan_account_kw(text, i, n),
            TAG_LOWER_L => flags |= scan_license_kw(text, i, n),
            TAG_UTF8_C5 => {
                if i + 1 < n && text[i + 1] == 0xBF {
                    flags |= FEAT_PASS_KW
                        | FEAT_PASS_SEP
                        | FEAT_ACCOUNT_KW
                        | FEAT_PASSPORT_KW
                        | FEAT_LICENSE_KW;
                }
            }
            TAG_UTF8_E2 => {
                if i + 2 < n && text[i + 1] == 0x84 && text[i + 2] == 0xAA {
                    flags |= FEAT_PASS_KW
                        | FEAT_PASS_SEP
                        | FEAT_ACCOUNT_KW
                        | FEAT_PASSPORT_KW
                        | FEAT_LICENSE_KW;
                }
            }
            _ => {}
        }
        i += 1;
    }
    (flags, digits)
}

fn replace_matches_cow<'a, F>(text: Cow<'a, str>, re: &Regex, mut f: F) -> Cow<'a, str>
where
    F: FnMut(&str, &mut String) -> bool,
{
    let mut out = String::new();
    let mut changed = false;
    let mut last = 0usize;
    let mut tmp = String::new();
    {
        let s = text.as_ref();
        for m0 in re.find_iter(s) {
            tmp.clear();
            if !f(m0.as_str(), &mut tmp) {
                continue;
            }
            if !changed {
                out.reserve(s.len());
                changed = true;
            }
            out.push_str(&s[last..m0.start()]);
            out.push_str(&tmp);
            last = m0.end();
        }
        if changed {
            out.push_str(&s[last..]);
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        text
    }
}

fn replace_submatches_cow<'a, F>(text: Cow<'a, str>, re: &Regex, mut f: F) -> Cow<'a, str>
where
    F: FnMut(&regex::Captures<'_>, &mut String) -> bool,
{
    let mut out = String::new();
    let mut changed = false;
    let mut last = 0usize;
    let mut tmp = String::new();
    {
        let s = text.as_ref();
        for caps in re.captures_iter(s) {
            let m0 = caps.get(0).unwrap();
            tmp.clear();
            if !f(&caps, &mut tmp) {
                continue;
            }
            if !changed {
                out.reserve(s.len());
                changed = true;
            }
            out.push_str(&s[last..m0.start()]);
            out.push_str(&tmp);
            last = m0.end();
        }
        if changed {
            out.push_str(&s[last..]);
        }
    }
    if changed {
        Cow::Owned(out)
    } else {
        text
    }
}

fn replace_regex_all_cow<'a>(text: Cow<'a, str>, re: &Regex, rep: &str) -> Cow<'a, str> {
    match text {
        Cow::Borrowed(s) => re.replace_all(s, rep),
        Cow::Owned(s) => match re.replace_all(&s, rep) {
            Cow::Borrowed(_) => Cow::Owned(s),
            Cow::Owned(replaced) => Cow::Owned(replaced),
        },
    }
}

fn compact_last4_with_digit(s: &str) -> Option<[u8; 4]> {
    let mut last4 = [0u8; 4];
    let mut count = 0usize;
    let mut saw_digit = false;
    for &b in s.as_bytes() {
        if b == b' ' || b == b'-' {
            continue;
        }
        if b.is_ascii_digit() {
            saw_digit = true;
        }
        if count < 4 {
            last4[count] = b;
        } else {
            last4 = [last4[1], last4[2], last4[3], b];
        }
        count += 1;
    }
    if saw_digit && count >= 4 {
        Some(last4)
    } else {
        None
    }
}

fn mask_id_rule_cow<'a>(text: Cow<'a, str>, kind: &str, re: &Regex) -> Cow<'a, str> {
    replace_submatches_cow(text, re, |caps, sb| {
        let prefix = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let mut val = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        if val.ends_with('-') {
            val = val.trim_end_matches('-');
            if val.len() < 5 {
                return false;
            }
        }
        let Some(last4) = compact_last4_with_digit(val) else {
            return false;
        };
        sb.push_str(prefix);
        sb.push('[');
        sb.push_str(kind);
        sb.push_str(" ending ");
        sb.push_str(&String::from_utf8_lossy(&last4));
        sb.push(']');
        true
    })
}

fn apply_mask_rules_cow(input: &str, flags: u16, digits: usize) -> Cow<'_, str> {
    if flags == 0 {
        return Cow::Borrowed(input);
    }
    const PASS_MASK: u16 = FEAT_PASS_KW | FEAT_PASS_SEP | FEAT_PASS_VAL;
    let run_secret = flags & FEAT_SECRET != 0;
    let run_pass = flags & PASS_MASK == PASS_MASK;
    let run_iban = flags & FEAT_IBAN != 0;
    let run_ssn = flags & FEAT_SSN != 0;
    let run_email = flags & FEAT_EMAIL != 0;
    let run_acct = flags & FEAT_ACCOUNT_KW != 0 && digits >= 8;
    let run_passp = flags & FEAT_PASSPORT_KW != 0 && digits >= 1;
    let run_lic = flags & FEAT_LICENSE_KW != 0 && digits >= 1;
    let run_card = flags & FEAT_CARD != 0;
    let run_phone = flags & FEAT_PHONE != 0;
    if !run_secret
        && !run_pass
        && !run_iban
        && !run_ssn
        && !run_email
        && !run_acct
        && !run_passp
        && !run_lic
        && !run_card
        && !run_phone
    {
        return Cow::Borrowed(input);
    }
    let mut text = Cow::Borrowed(input);
    if run_secret {
        text = replace_regex_all_cow(text, secret_re(), "[secret]");
    }
    if run_pass {
        text = replace_submatches_cow(text, password_re(), |caps, sb| {
            let val = caps.get(3).map(|m| m.as_str()).unwrap_or("");
            if !has_password_value_byte(val) {
                return false;
            }
            sb.push_str(caps.get(1).map(|m| m.as_str()).unwrap_or(""));
            sb.push_str(caps.get(2).map(|m| m.as_str()).unwrap_or(""));
            sb.push_str("[hidden]");
            true
        });
    }
    if run_iban {
        text = replace_matches_cow(text, iban_re(), |m, sb| {
            let mut buf = [0u8; 36];
            let mut n = 0usize;
            for &b in m.as_bytes() {
                if b == b' ' {
                    continue;
                }
                if n >= buf.len() {
                    return false;
                }
                buf[n] = b;
                n += 1;
            }
            if !iban_valid_bytes(&buf[..n]) {
                return false;
            }
            sb.push_str("[IBAN ending ");
            sb.push_str(std::str::from_utf8(&buf[n - 4..n]).unwrap_or(""));
            sb.push(']');
            true
        });
    }
    if run_ssn {
        text = replace_matches_cow(text, ssn_re(), |m, sb| {
            let area = &m[0..3];
            let group = &m[4..6];
            let serial = &m[7..11];
            if area == "000"
                || area == "666"
                || area.starts_with('9')
                || group == "00"
                || serial == "0000"
            {
                return false;
            }
            sb.push_str("[SSN ending ");
            sb.push_str(serial);
            sb.push(']');
            true
        });
    }
    if run_email {
        text = replace_regex_all_cow(text, email_re(), "[email]");
    }
    if run_acct {
        text = mask_id_rule_cow(text, "account", account_re());
    }
    if run_passp {
        text = mask_id_rule_cow(text, "passport", passport_re());
    }
    if run_lic {
        text = mask_id_rule_cow(text, "license", license_re());
    }
    if run_card {
        text = replace_matches_cow(text, card_re(), |m, sb| {
            let mut digits_buf = [0u8; 20];
            let mut n = 0usize;
            let mut saw_space = false;
            let mut saw_hyphen = false;
            for &b in m.as_bytes() {
                match b {
                    b' ' => saw_space = true,
                    b'-' => saw_hyphen = true,
                    _ => {
                        if n >= digits_buf.len() {
                            return false;
                        }
                        digits_buf[n] = b;
                        n += 1;
                    }
                }
            }
            if (saw_space && saw_hyphen) || !luhn_valid_bytes(&digits_buf[..n]) {
                return false;
            }
            sb.push_str("[card ending ");
            sb.push_str(std::str::from_utf8(&digits_buf[n - 4..n]).unwrap_or(""));
            sb.push(']');
            true
        });
    }
    if run_phone {
        text = replace_matches_cow(text, phone_re(), |m_str, sb| {
            let m = m_str.as_bytes();
            let mut last4 = [0u8; 4];
            let mut pos = 4usize;
            for &b in m.iter().rev() {
                if is_digit_byte(b) {
                    pos -= 1;
                    last4[pos] = b;
                    if pos == 0 {
                        break;
                    }
                }
            }
            if pos > 0 {
                return false;
            }
            sb.push_str("[phone ending ");
            sb.push_str(std::str::from_utf8(&last4).unwrap_or(""));
            sb.push(']');
            true
        });
    }
    text
}

pub(crate) fn mask_sensitive_cow(input: &str) -> Cow<'_, str> {
    let (flags, digits) = scan_mask_features(input);
    apply_mask_rules_cow(input, flags & !FEAT_NUL, digits)
}

pub(crate) fn indexed_text_single_pass_cow(input: &str) -> Cow<'_, str> {
    let (flags, digits) = scan_mask_features(input);
    if flags & FEAT_NUL != 0 {
        let replaced = input.replace('\0', "\u{fffd}");
        let (rflags, rdigits) = scan_mask_features(&replaced);
        match apply_mask_rules_cow(&replaced, rflags & !FEAT_NUL, rdigits) {
            Cow::Borrowed(_) => Cow::Owned(replaced),
            Cow::Owned(masked) => Cow::Owned(masked),
        }
    } else {
        apply_mask_rules_cow(input, flags, digits)
    }
}

#[cfg(test)]
pub(crate) fn mask_sensitive(input: &str) -> String {
    mask_sensitive_cow(input).into_owned()
}

pub(crate) fn luhn_valid_bytes(digits: &[u8]) -> bool {
    let mut sum = 0i32;
    for (rev_idx, &b) in digits.iter().rev().enumerate() {
        let mut d = (b - b'0') as i32;
        if rev_idx % 2 == 1 {
            d *= 2;
            if d > 9 {
                d -= 9;
            }
        }
        sum += d;
    }
    sum % 10 == 0
}

pub(crate) fn iban_valid_bytes(iban: &[u8]) -> bool {
    if iban.len() < 15 || iban.len() > 34 {
        return false;
    }
    let mut remainder = 0i32;
    for i in 0..iban.len() {
        let mut idx = i + 4;
        if idx >= iban.len() {
            idx -= iban.len();
        }
        let c = iban[idx];
        match c {
            b'0'..=b'9' => remainder = (remainder * 10 + (c - b'0') as i32) % 97,
            b'A'..=b'Z' => remainder = (remainder * 100 + (c - b'A' + 10) as i32) % 97,
            _ => return false,
        }
    }
    remainder == 1
}
