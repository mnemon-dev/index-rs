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

fn card_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?-u:\b[0-9](?:[ -]?[0-9]){12,18}\b)").unwrap())
}
fn ssn_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(?-u:\b([0-9]{3})-([0-9]{2})-([0-9]{4})\b)").unwrap())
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

fn scan_mask_features(src: &str) -> (u16, usize) {
    let text = src.as_bytes();
    let n = text.len();
    if n < 6 {
        return (0, 0);
    }
    let mut flags = 0u16;
    let mut digits = 0usize;
    let mut card_run = 0usize;
    for i in 0..n {
        let b = text[i];
        if b.is_ascii_digit() {
            digits += 1;
            flags |= FEAT_PASS_VAL;
            card_run += 1;
            if card_run >= 13 {
                flags |= FEAT_CARD;
            }
            continue;
        }
        if card_run > 0 && (b == b' ' || b == b'-') && i + 1 < n && is_digit_byte(text[i + 1]) {
            // keep card_run
        } else {
            card_run = 0;
        }
        if b >= 0x80 {
            if (b == 0xC5 && i + 1 < n && text[i + 1] == 0xBF)
                || (b == 0xE2 && i + 2 < n && text[i + 1] == 0x84 && text[i + 2] == 0xAA)
            {
                flags |= FEAT_PASS_KW
                    | FEAT_PASS_SEP
                    | FEAT_ACCOUNT_KW
                    | FEAT_PASSPORT_KW
                    | FEAT_LICENSE_KW;
            }
            continue;
        }
        if b.is_ascii_uppercase()
            && i + 15 <= n
            && text[i + 1].is_ascii_uppercase()
            && is_digit_byte(text[i + 2])
            && is_digit_byte(text[i + 3])
            && (i == 0 || !is_word_byte(text[i - 1]))
        {
            flags |= FEAT_IBAN;
        }
        match b {
            b' ' | b'.' => {
                if i >= 7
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
                {
                    flags |= FEAT_PHONE;
                }
            }
            b'-' => {
                flags |= FEAT_PASS_VAL;
                if i >= 3
                    && i + 7 < n
                    && text[i + 3] == b'-'
                    && is_digit_byte(text[i - 3])
                    && is_digit_byte(text[i - 2])
                    && is_digit_byte(text[i - 1])
                    && is_digit_byte(text[i + 1])
                    && is_digit_byte(text[i + 2])
                    && is_digit_byte(text[i + 4])
                    && is_digit_byte(text[i + 5])
                    && is_digit_byte(text[i + 6])
                    && is_digit_byte(text[i + 7])
                {
                    flags |= FEAT_SSN;
                }
                if i >= 7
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
                {
                    flags |= FEAT_PHONE;
                }
                if i + 27 <= n && &text[i + 1..i + 11] == b"----BEGIN " {
                    flags |= FEAT_SECRET;
                }
            }
            b'@' => {
                flags |= FEAT_PASS_VAL;
                if i >= 1
                    && i + 4 < n
                    && is_email_local_byte(text[i - 1])
                    && is_email_domain_byte(text[i + 1])
                {
                    flags |= FEAT_EMAIL;
                }
            }
            b':' => flags |= FEAT_PASS_SEP,
            b'=' => flags |= FEAT_PASS_SEP | FEAT_PASS_VAL,
            b'!' | b'#' | b'$' | b'%' | b'^' | b'&' | b'*' | b'+' | b'?' | b'~' => {
                flags |= FEAT_PASS_VAL;
            }
            b's' => {
                if i + 23 <= n
                    && text[i + 1] == b'k'
                    && text[i + 2] == b'-'
                    && (i == 0 || !is_word_byte(text[i - 1]))
                {
                    flags |= FEAT_SECRET;
                }
            }
            b'g' => {
                if i + 40 <= n
                    && text[i + 1] == b'h'
                    && text[i + 3] == b'_'
                    && (i == 0 || !is_word_byte(text[i - 1]))
                    && matches!(text[i + 2], b'p' | b'o' | b'u' | b's' | b'r')
                {
                    flags |= FEAT_SECRET;
                }
            }
            b'x' => {
                if i + 17 <= n
                    && text[i + 1] == b'o'
                    && text[i + 2] == b'x'
                    && text[i + 4] == b'-'
                    && (i == 0 || !is_word_byte(text[i - 1]))
                    && matches!(text[i + 3], b'a' | b'b' | b'p' | b'r' | b's')
                {
                    flags |= FEAT_SECRET;
                }
            }
            b'e' => {
                if i + 32 <= n
                    && text[i + 1] == b'y'
                    && text[i + 2] == b'J'
                    && (i == 0 || !is_word_byte(text[i - 1]))
                {
                    flags |= FEAT_SECRET;
                }
            }
            b'p' | b'P' => {
                if i == 0 || !is_word_byte(text[i - 1]) {
                    if i + 8 <= n && (text[i + 1] | 0x20) == b'i' && (text[i + 2] | 0x20) == b'n' {
                        flags |= FEAT_PASS_KW;
                    }
                    if i + 11 <= n
                        && (text[i + 1] | 0x20) == b'a'
                        && (text[i + 2] | 0x20) == b's'
                        && (text[i + 3] | 0x20) == b's'
                    {
                        flags |= FEAT_PASS_KW;
                        if i + 14 <= n
                            && (text[i + 4] | 0x20) == b'p'
                            && (text[i + 5] | 0x20) == b'o'
                            && (text[i + 6] | 0x20) == b'r'
                            && (text[i + 7] | 0x20) == b't'
                        {
                            flags |= FEAT_PASSPORT_KW;
                        }
                    }
                }
            }
            b'i' | b'I' => {
                if i + 1 < n && (text[i + 1] | 0x20) == b's' {
                    flags |= FEAT_PASS_SEP;
                }
            }
            b'a' | b'A' => {
                if b == b'A'
                    && i + 20 <= n
                    && text[i + 1] == b'K'
                    && text[i + 2] == b'I'
                    && text[i + 3] == b'A'
                    && (i == 0 || !is_word_byte(text[i - 1]))
                {
                    flags |= FEAT_SECRET;
                }
                if (i == 0 || !is_word_byte(text[i - 1]))
                    && i + 12 <= n
                    && (text[i + 1] | 0x20) == b'c'
                    && (text[i + 2] | 0x20) == b'c'
                    && ((text[i + 3] | 0x20) == b't' || (text[i + 3] | 0x20) == b'o')
                {
                    flags |= FEAT_ACCOUNT_KW;
                }
            }
            b'l' | b'L' => {
                if (i == 0 || !is_word_byte(text[i - 1]))
                    && i + 12 <= n
                    && (text[i + 1] | 0x20) == b'i'
                    && (text[i + 2] | 0x20) == b'c'
                    && (text[i + 3] | 0x20) == b'e'
                    && (text[i + 4] | 0x20) == b'n'
                    && ((text[i + 5] | 0x20) == b'c' || (text[i + 5] | 0x20) == b's')
                    && (text[i + 6] | 0x20) == b'e'
                {
                    flags |= FEAT_LICENSE_KW;
                }
            }
            _ => {}
        }
    }
    (flags, digits)
}

fn replace_submatches<F>(text: &str, re: &Regex, mut f: F) -> String
where
    F: FnMut(&regex::Captures<'_>, &mut String) -> bool,
{
    let mut out = String::new();
    let mut changed = false;
    let mut last = 0usize;
    let mut tmp = String::new();
    for caps in re.captures_iter(text) {
        let m0 = caps.get(0).unwrap();
        tmp.clear();
        if !f(&caps, &mut tmp) {
            continue;
        }
        if !changed {
            out.reserve(text.len());
            changed = true;
        }
        out.push_str(&text[last..m0.start()]);
        out.push_str(&tmp);
        last = m0.end();
    }
    if !changed {
        return text.to_string();
    }
    out.push_str(&text[last..]);
    out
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

fn mask_id_rule(text: &str, kind: &str, re: &Regex) -> String {
    replace_submatches(text, re, |caps, sb| {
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

pub(crate) fn mask_sensitive(input: &str) -> String {
    let (flags, digits) = scan_mask_features(input);
    if flags == 0 {
        return input.to_string();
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
        return input.to_string();
    }
    let mut text = input.to_string();
    if run_secret {
        text = secret_re().replace_all(&text, "[secret]").into_owned();
    }
    if run_pass {
        text = replace_submatches(&text, password_re(), |caps, sb| {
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
        text = replace_submatches(&text, iban_re(), |caps, sb| {
            let m = caps.get(0).unwrap().as_str();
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
        text = replace_submatches(&text, ssn_re(), |caps, sb| {
            let area = caps.get(1).unwrap().as_str();
            let group = caps.get(2).unwrap().as_str();
            let serial = caps.get(3).unwrap().as_str();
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
        text = email_re().replace_all(&text, "[email]").into_owned();
    }
    if run_acct {
        text = mask_id_rule(&text, "account", account_re());
    }
    if run_passp {
        text = mask_id_rule(&text, "passport", passport_re());
    }
    if run_lic {
        text = mask_id_rule(&text, "license", license_re());
    }
    if run_card {
        text = replace_submatches(&text, card_re(), |caps, sb| {
            let m = caps.get(0).unwrap().as_str();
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
        text = replace_submatches(&text, phone_re(), |caps, sb| {
            let m = caps.get(0).unwrap().as_str().as_bytes();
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
