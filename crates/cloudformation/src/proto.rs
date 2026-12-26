//! Query-protocol request parsing (form-urlencoded body with indexed members).

use std::collections::BTreeMap;

/// A parsed Query request: the flat parameter map.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Query {
    #[serde(default)]
    pub(crate) documents: BTreeMap<String, String>,
    /// Trusted SSM results captured during change-set creation or lifecycle admission.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) resolved_ssm: BTreeMap<String, String>,
    pub params: BTreeMap<String, String>,
}

impl Query {
    pub fn parse(body: &[u8]) -> Self {
        Query {
            documents: Default::default(),
            resolved_ssm: Default::default(),
            params: parse_form(body),
        }
    }

    pub fn action(&self) -> Option<String> {
        self.params.get("Action").cloned()
    }

    pub fn get(&self, key: &str) -> Option<String> {
        self.params.get(key).cloned().filter(|s| !s.is_empty())
    }

    pub(crate) fn members(&self, name: &str) -> Result<Vec<String>, crate::error::CfnError> {
        let prefix = format!("{name}.member.");
        let mut members = BTreeMap::new();
        for (key, value) in &self.params {
            if let Some(index) = key.strip_prefix(&prefix) {
                let index = index
                    .parse::<usize>()
                    .ok()
                    .filter(|index| *index > 0)
                    .ok_or_else(|| {
                        crate::error::CfnError::Validation(format!("Invalid {name} member"))
                    })?;
                if value.is_empty() || members.insert(index, value.clone()).is_some() {
                    return Err(crate::error::CfnError::Validation(format!(
                        "Invalid {name} member"
                    )));
                }
            }
        }
        if members.keys().copied().ne(1..=members.len()) {
            return Err(crate::error::CfnError::Validation(format!(
                "Invalid {name} member indices"
            )));
        }
        Ok(members.into_values().collect())
    }

    /// Stack `Parameters.member.<n>.ParameterKey/ParameterValue`.
    pub fn parameters(&self) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut n = 1;
        while let Some(key) = self
            .params
            .get(&format!("Parameters.member.{n}.ParameterKey"))
        {
            let value = self
                .params
                .get(&format!("Parameters.member.{n}.ParameterValue"))
                .cloned()
                .unwrap_or_default();
            out.insert(key.clone(), value);
            n += 1;
        }
        out
    }

    pub(crate) fn tags_specified(&self) -> bool {
        self.params
            .keys()
            .any(|key| key == "Tags" || key.starts_with("Tags.member."))
    }

    /// Stack `Tags.member.<n>.Key/Value`.
    pub fn tags(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut n = 1;
        while let Some(key) = self.params.get(&format!("Tags.member.{n}.Key")) {
            let value = self
                .params
                .get(&format!("Tags.member.{n}.Value"))
                .cloned()
                .unwrap_or_default();
            out.push((key.clone(), value));
            n += 1;
        }
        out
    }
}

/// Parse a form-urlencoded body into a parameter map.
fn parse_form(body: &[u8]) -> BTreeMap<String, String> {
    let text = String::from_utf8_lossy(body);
    let mut map = BTreeMap::new();
    for (key, value) in form_pairs(&text) {
        map.insert(key, value);
    }
    map
}

pub(super) fn form_pairs(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    text.split('&').filter(|pair| !pair.is_empty()).map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (form_decode(key), form_decode(value))
    })
}

fn form_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h << 4) | l);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_action_and_stackname() {
        let q = Query::parse(b"Action=DescribeStacks&StackName=lc-compat-dev&Version=2010-05-15");
        assert_eq!(q.action().as_deref(), Some("DescribeStacks"));
        assert_eq!(q.get("StackName").as_deref(), Some("lc-compat-dev"));
    }

    #[test]
    fn parses_parameters_and_tags() {
        let q = Query::parse(
            b"Action=CreateStack&Parameters.member.1.ParameterKey=Env&Parameters.member.1.ParameterValue=dev&Tags.member.1.Key=team&Tags.member.1.Value=core",
        );
        assert_eq!(q.parameters().get("Env"), Some(&"dev".to_string()));
        assert_eq!(q.tags(), vec![("team".to_string(), "core".to_string())]);
    }

    #[test]
    fn url_decodes_template_body() {
        // '%7B' = '{', '%22' = '"'
        let q = Query::parse(b"Action=CreateStack&TemplateBody=%7B%22a%22%3A1%7D");
        assert_eq!(q.get("TemplateBody").as_deref(), Some("{\"a\":1}"));
    }
}
