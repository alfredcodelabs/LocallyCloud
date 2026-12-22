//! Request policy for the stateless Secrets Manager password generator.
use rand::rngs::{OsRng, StdRng};
use rand::seq::SliceRandom;
use rand::SeedableRng;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::SecretsError;

const DEFAULT_LENGTH: usize = 32;
const MAX_LENGTH: usize = 4096;
const MAX_EXCLUDED_CHARACTERS: usize = 4096;
const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const NUMBERS: &[u8] = b"0123456789";
const PUNCTUATION: &[u8] = br##"!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##;

#[derive(Deserialize)]
#[serde(default, rename_all = "PascalCase", deny_unknown_fields)]
pub(super) struct Options {
    exclude_characters: String,
    exclude_lowercase: bool,
    exclude_uppercase: bool,
    exclude_numbers: bool,
    exclude_punctuation: bool,
    include_space: bool,
    password_length: usize,
    require_each_included_type: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            exclude_characters: String::new(),
            exclude_lowercase: false,
            exclude_uppercase: false,
            exclude_numbers: false,
            exclude_punctuation: false,
            include_space: false,
            password_length: DEFAULT_LENGTH,
            require_each_included_type: true,
        }
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Output<'a> {
    random_password: &'a str,
}

pub(super) fn generate(options: Options) -> Result<Vec<u8>, SecretsError> {
    let password = generate_value(options)?;
    super::serialize(Output {
        random_password: &password,
    })
}

// RDS excludes characters it does not accept in master passwords.
pub(super) fn generate_rds() -> Result<Zeroizing<String>, SecretsError> {
    const RDS_EXCLUDED_CHARACTERS: &str = r#"/"@"#;
    generate_value(Options {
        exclude_characters: RDS_EXCLUDED_CHARACTERS.to_owned(),
        ..Options::default()
    })
}

fn generate_value(options: Options) -> Result<Zeroizing<String>, SecretsError> {
    if !(1..=MAX_LENGTH).contains(&options.password_length)
        || options.exclude_characters.chars().count() > MAX_EXCLUDED_CHARACTERS
    {
        return Err(SecretsError::InvalidParameter);
    }

    let mut excluded = [false; 128];
    for byte in options.exclude_characters.bytes().filter(u8::is_ascii) {
        excluded[usize::from(byte)] = true;
    }
    let sets: Vec<Vec<_>> = [
        (options.exclude_lowercase, LOWERCASE),
        (options.exclude_uppercase, UPPERCASE),
        (options.exclude_numbers, NUMBERS),
        (options.exclude_punctuation, PUNCTUATION),
    ]
    .into_iter()
    .filter(|(omit, _)| !omit)
    .map(|(_, set)| {
        set.iter()
            .copied()
            .filter(|byte| !excluded[usize::from(*byte)])
            .collect()
    })
    .collect();
    if options.require_each_included_type && sets.iter().any(Vec::is_empty) {
        return Err(SecretsError::PasswordCharacterTypeExcluded);
    }

    let mut alphabet: Vec<_> = sets.iter().flatten().copied().collect();
    if alphabet.is_empty() {
        return Err(SecretsError::PasswordCharactersExcluded);
    }
    if options.require_each_included_type && options.password_length < sets.len() {
        return Err(SecretsError::PasswordLengthTooShort);
    }
    if options.include_space && !excluded[usize::from(b' ')] {
        alphabet.push(b' ');
    }

    let mut rng = StdRng::from_rng(OsRng).map_err(|_| SecretsError::Internal)?;
    let mut password = Zeroizing::new(Vec::with_capacity(options.password_length));
    if options.require_each_included_type {
        for set in &sets {
            password.push(*set.choose(&mut rng).ok_or(SecretsError::Internal)?);
        }
    }
    while password.len() < options.password_length {
        password.push(*alphabet.choose(&mut rng).ok_or(SecretsError::Internal)?);
    }
    password.shuffle(&mut rng);
    let password = std::str::from_utf8(&password).map_err(|_| SecretsError::Internal)?;
    Ok(Zeroizing::new(password.to_owned()))
}
