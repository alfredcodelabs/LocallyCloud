//! Search semantics from the Secrets Manager Filter API and search guide.
//! https://docs.aws.amazon.com/secretsmanager/latest/apireference/API_Filter.html
use serde::{Deserialize, Serialize};

use crate::error::SecretsError;
use crate::model::SecretRecord;

const MAX_FILTERS: usize = 10;
const MAX_VALUES: usize = 10;
const MAX_VALUE_CHARS: usize = 512;

#[derive(Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
enum FilterKey {
    Name,
    Description,
    TagKey,
    TagValue,
    PrimaryRegion,
    OwningService,
    All,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase", deny_unknown_fields)]
pub(crate) struct FilterInput {
    key: Option<FilterKey>,
    values: Option<Vec<String>>,
}

#[derive(Default, Serialize)]
pub(crate) struct Filters(Vec<Filter>);

#[derive(Serialize)]
struct Filter {
    key: FilterKey,
    values: Vec<Pattern>,
}

#[derive(Serialize)]
struct Pattern {
    text: String,
    negated: bool,
    #[serde(skip)]
    words: Vec<String>,
}

impl Filters {
    pub(crate) fn compile(input: Vec<FilterInput>) -> Result<Self, SecretsError> {
        if input.len() > MAX_FILTERS {
            return Err(SecretsError::InvalidParameter);
        }
        let filters = input
            .into_iter()
            .map(|filter| {
                let key = filter
                    .key
                    .ok_or(SecretsError::UnsupportedField("Filters without Key"))?;
                let values = filter
                    .values
                    .ok_or(SecretsError::UnsupportedField("Filters without Values"))?;
                if !(1..=MAX_VALUES).contains(&values.len()) {
                    return Err(SecretsError::InvalidParameter);
                }
                let values = values
                    .into_iter()
                    .map(|value| {
                        if value.chars().count() > MAX_VALUE_CHARS
                            || !value.bytes().all(|byte| {
                                byte.is_ascii_alphanumeric() || b" :_@/+=.-!".contains(&byte)
                            })
                        {
                            return Err(SecretsError::InvalidParameter);
                        }
                        let (negated, text) = match value.strip_prefix('!') {
                            Some(text) => (true, text.to_owned()),
                            None => (false, value),
                        };
                        let words = if matches!(key, FilterKey::All) {
                            let words = words(&text)
                                .into_iter()
                                .map(str::to_ascii_lowercase)
                                .collect::<Vec<_>>();
                            if words.is_empty() {
                                return Err(SecretsError::UnsupportedField(
                                    "Filters.all without search words",
                                ));
                            }
                            words
                        } else {
                            Vec::new()
                        };
                        Ok(Pattern {
                            text,
                            negated,
                            words,
                        })
                    })
                    .collect::<Result<_, _>>()?;
                Ok(Filter { key, values })
            })
            .collect::<Result<_, _>>()?;
        Ok(Self(filters))
    }

    pub(crate) fn matches(&self, record: &SecretRecord) -> bool {
        self.0.iter().all(|filter| {
            filter.values.iter().any(|pattern| {
                let matched = match filter.key {
                    FilterKey::Name => record.name.starts_with(&pattern.text),
                    FilterKey::Description => {
                        record.description.as_deref().is_some_and(|description| {
                            description
                                .get(..pattern.text.len())
                                .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&pattern.text))
                        })
                    }
                    FilterKey::TagKey => {
                        record.tags.keys().any(|key| key.starts_with(&pattern.text))
                    }
                    FilterKey::TagValue => record
                        .tags
                        .values()
                        .any(|value| value.starts_with(&pattern.text)),
                    FilterKey::OwningService => record
                        .owner
                        .as_ref()
                        .is_some_and(|owner| owner.service().starts_with(&pattern.text)),
                    FilterKey::PrimaryRegion => false,
                    FilterKey::All => std::iter::once(record.name.as_str())
                        .chain(record.description.as_deref())
                        .chain(record.tags.keys().map(String::as_str))
                        .chain(record.tags.values().map(String::as_str))
                        .any(|field| {
                            words(field).iter().any(|word| {
                                pattern
                                    .words
                                    .iter()
                                    .any(|pattern| word.eq_ignore_ascii_case(pattern))
                            })
                        }),
                };
                matched != pattern.negated
            })
        })
    }
}

fn words(value: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let mut start = None;
    let mut previous: Option<char> = None;
    let mut chars = value.char_indices().peekable();
    while let Some((index, character)) = chars.next() {
        if !character.is_ascii_alphanumeric() {
            if let Some(word) = start.take().and_then(|start| value.get(start..index)) {
                result.push(word);
            }
            previous = None;
            continue;
        }
        let boundary = previous.is_some_and(|previous| {
            previous.is_ascii_digit() != character.is_ascii_digit()
                || (previous.is_ascii_lowercase() && character.is_ascii_uppercase())
                || (previous.is_ascii_uppercase()
                    && character.is_ascii_uppercase()
                    && chars
                        .peek()
                        .is_some_and(|(_, next)| next.is_ascii_lowercase()))
        });
        if boundary {
            if let Some(word) = start.and_then(|start| value.get(start..index)) {
                result.push(word);
            }
            start = Some(index);
        } else if start.is_none() {
            start = Some(index);
        }
        previous = Some(character);
    }
    if let Some(word) = start.and_then(|start| value.get(start..)) {
        result.push(word);
    }
    result
}
