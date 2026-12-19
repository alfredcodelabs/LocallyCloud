//! Constant-only execution parameter binding, shared by native Athena engines.
use super::{workgroups::Engine, AthenaError};

const MAX_BOUND_SQL_BYTES: usize = 1024 * 1024;
const MAX_PARAMETER_SQL_DEPTH: usize = 64;

#[derive(Clone, Copy)]
enum Parameter {
    Positional,
    Numbered(usize),
}

#[derive(Clone, Copy)]
enum Kind<'a> {
    Word(&'a str),
    Quoted(u8),
    Parameter(Parameter),
    Symbol(u8),
}

pub(super) struct Token<'a> {
    pub(super) start: usize,
    pub(super) end: usize,
    kind: Kind<'a>,
}

impl Token<'_> {
    pub(super) fn word(&self, expected: &str) -> bool {
        matches!(self.kind, Kind::Word(word) if word.eq_ignore_ascii_case(expected))
    }

    pub(super) fn symbol(&self, expected: u8) -> bool {
        matches!(self.kind, Kind::Symbol(symbol) if symbol == expected)
    }

    pub(super) fn string(&self, sql: &str) -> Option<String> {
        if !matches!(self.kind, Kind::Quoted(b'\'')) {
            return None;
        }
        sql.get(self.start + 1..self.end.checked_sub(1)?)
            .map(|value| value.replace("''", "'"))
    }
}

fn invalid(message: &str) -> AthenaError {
    AthenaError::InvalidRequest(message.into())
}

fn unsupported(message: &str) -> AthenaError {
    AthenaError::Unsupported(format!("ExecutionParameters: {message}"))
}

fn quoted_end(bytes: &[u8], mut position: usize, delimiter: u8) -> Option<usize> {
    position += 1;
    while let Some(byte) = bytes.get(position) {
        position += 1;
        if *byte == delimiter {
            if bytes.get(position) == Some(&delimiter) {
                position += 1;
            } else {
                return Some(position);
            }
        }
    }
    None
}

fn identifier_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$') || !byte.is_ascii()
}

pub(super) fn tokens(sql: &str) -> Result<(Vec<Token<'_>>, bool), AthenaError> {
    let bytes = sql.as_bytes();
    let mut result = Vec::new();
    let mut comments = false;
    let mut position = 0;
    let mut sql_depth = 0;
    while let Some(&byte) = bytes.get(position) {
        let start = position;
        let kind = match byte {
            byte if byte.is_ascii_whitespace() => {
                position += 1;
                continue;
            }
            b'-' if bytes.get(position + 1) == Some(&b'-') => {
                comments = true;
                position += 2;
                while bytes
                    .get(position)
                    .is_some_and(|byte| !matches!(*byte, b'\n' | b'\r'))
                {
                    position += 1;
                }
                continue;
            }
            b'/' if bytes.get(position + 1) == Some(&b'*') => {
                comments = true;
                position += 2;
                let mut depth = 1usize;
                while depth != 0 {
                    match (bytes.get(position), bytes.get(position + 1)) {
                        (Some(b'/'), Some(b'*')) => {
                            depth += 1;
                            position += 2;
                        }
                        (Some(b'*'), Some(b'/')) => {
                            depth -= 1;
                            position += 2;
                        }
                        (Some(_), _) => position += 1,
                        (None, _) => {
                            return Err(invalid("QueryString contains an unclosed comment"))
                        }
                    }
                }
                continue;
            }
            b'\'' | b'"' => {
                position = quoted_end(bytes, position, byte)
                    .ok_or_else(|| invalid("QueryString contains unclosed quoted text"))?;
                Kind::Quoted(byte)
            }
            b'(' => {
                if sql_depth == MAX_PARAMETER_SQL_DEPTH {
                    return Err(unsupported(&format!(
                        "native SQL parameter nesting budget of {MAX_PARAMETER_SQL_DEPTH} exceeded"
                    )));
                }
                sql_depth += 1;
                position += 1;
                Kind::Symbol(byte)
            }
            b')' => {
                sql_depth = sql_depth.saturating_sub(1);
                position += 1;
                Kind::Symbol(byte)
            }
            b'?' | b'$' => {
                position += 1;
                let number_start = position;
                while bytes.get(position).is_some_and(u8::is_ascii_digit) {
                    position += 1;
                }
                if bytes
                    .get(position)
                    .is_some_and(|byte| identifier_byte(*byte))
                {
                    return Err(unsupported(
                        "named or ambiguous placeholders are not supported",
                    ));
                }
                if position == number_start {
                    if byte == b'$' {
                        return Err(unsupported("named placeholders are not supported"));
                    }
                    Kind::Parameter(Parameter::Positional)
                } else {
                    let number = sql[number_start..position]
                        .parse::<usize>()
                        .ok()
                        .filter(|number| *number != 0)
                        .ok_or_else(|| {
                            invalid("ExecutionParameters has an invalid parameter number")
                        })?;
                    Kind::Parameter(Parameter::Numbered(number))
                }
            }
            byte if identifier_byte(byte) => {
                position += 1;
                while bytes
                    .get(position)
                    .is_some_and(|byte| identifier_byte(*byte))
                {
                    position += 1;
                }
                Kind::Word(&sql[start..position])
            }
            symbol => {
                position += 1;
                Kind::Symbol(symbol)
            }
        };
        result.push(Token {
            start,
            end: position,
            kind,
        });
    }
    Ok((result, comments))
}

fn literal(value: &str) -> bool {
    let value = value.trim();
    if value.parse::<f64>().is_ok_and(f64::is_finite) {
        return true;
    }
    let Ok((tokens, false)) = tokens(value) else {
        return false;
    };
    match tokens.as_slice() {
        [Token {
            kind: Kind::Quoted(b'\''),
            ..
        }] => true,
        [token] => ["NULL", "TRUE", "FALSE"]
            .iter()
            .any(|word| token.word(word)),
        [kind, Token {
            kind: Kind::Quoted(b'\''),
            ..
        }] => ["DATE", "TIME", "TIMESTAMP"]
            .iter()
            .any(|word| kind.word(word)),
        _ => false,
    }
}

fn scalar_type(tokens: &[Token<'_>]) -> bool {
    const SCALARS: &[&str] = &[
        "BOOLEAN",
        "BOOL",
        "TINYINT",
        "SMALLINT",
        "INTEGER",
        "INT",
        "BIGINT",
        "HUGEINT",
        "UTINYINT",
        "USMALLINT",
        "UINTEGER",
        "UBIGINT",
        "FLOAT",
        "REAL",
        "DOUBLE",
        "VARCHAR",
        "CHAR",
        "STRING",
        "TEXT",
        "DATE",
        "TIME",
        "TIMESTAMP",
        "TIMESTAMPTZ",
        "INTERVAL",
        "BLOB",
        "VARBINARY",
        "UUID",
        "DECIMAL",
        "NUMERIC",
    ];
    match tokens {
        [kind] => SCALARS.iter().any(|name| kind.word(name)),
        [double, precision] => double.word("DOUBLE") && precision.word("PRECISION"),
        [kind, zone, time, word] if kind.word("TIME") || kind.word("TIMESTAMP") => {
            (zone.word("WITH") || zone.word("WITHOUT")) && time.word("TIME") && word.word("ZONE")
        }
        [kind, open, precision, close] => {
            ["DECIMAL", "NUMERIC", "VARCHAR", "CHAR"]
                .iter()
                .any(|name| kind.word(name))
                && open.symbol(b'(')
                && digits(precision)
                && close.symbol(b')')
        }
        [kind, open, precision, comma, scale, close] => {
            (kind.word("DECIMAL") || kind.word("NUMERIC"))
                && open.symbol(b'(')
                && digits(precision)
                && comma.symbol(b',')
                && digits(scale)
                && close.symbol(b')')
        }
        _ => false,
    }
}

fn digits(token: &Token<'_>) -> bool {
    matches!(token.kind, Kind::Word(word) if !word.is_empty() && word.bytes().all(|byte| byte.is_ascii_digit()))
}

fn constant(value: &str) -> bool {
    if literal(value) {
        return true;
    }
    let Ok((tokens, false)) = tokens(value) else {
        return false;
    };
    let Some(first) = tokens.first() else {
        return false;
    };
    let Some(last) = tokens.last() else {
        return false;
    };
    if !first.word("CAST")
        || !tokens.get(1).is_some_and(|token| token.symbol(b'('))
        || !last.symbol(b')')
    {
        return false;
    }
    let Some(as_index) = tokens.iter().position(|token| token.word("AS")) else {
        return false;
    };
    let Some(inner) = tokens.get(2) else {
        return false;
    };
    literal(&value[inner.start..tokens[as_index].start])
        && scalar_type(&tokens[as_index + 1..tokens.len() - 1])
}

fn whole_parameter(tokens: &[Token<'_>]) -> bool {
    let end = tokens
        .iter()
        .rposition(|token| {
            !["ASC", "DESC", "NULLS", "FIRST", "LAST"]
                .iter()
                .any(|word| token.word(word))
        })
        .map_or(0, |index| index + 1);
    let tokens = &tokens[..end];
    let opening = tokens.iter().take_while(|token| token.symbol(b'(')).count();
    let closing = tokens
        .iter()
        .rev()
        .take_while(|token| token.symbol(b')'))
        .count();
    if opening != closing {
        return false;
    }
    matches!(
        tokens.get(opening..tokens.len().saturating_sub(closing)),
        Some([Token {
            kind: Kind::Parameter(_),
            ..
        }])
    )
}

fn parameter_item(tokens: &[Token<'_>]) -> bool {
    let mut start = 0;
    let mut depth = 0usize;
    for (index, token) in tokens.iter().enumerate() {
        match token.kind {
            Kind::Symbol(b'(') => depth += 1,
            Kind::Symbol(b')') if depth != 0 => depth -= 1,
            Kind::Symbol(b',') if depth == 0 => {
                if whole_parameter(&tokens[start..index]) {
                    return true;
                }
                start = index + 1;
            }
            _ if depth == 0
                && (token.symbol(b')')
                    || token.symbol(b';')
                    || [
                        "HAVING",
                        "LIMIT",
                        "OFFSET",
                        "FETCH",
                        "UNION",
                        "EXCEPT",
                        "INTERSECT",
                        "WINDOW",
                        "QUALIFY",
                        "ORDER",
                        "GROUP",
                    ]
                    .iter()
                    .any(|word| token.word(word))) =>
            {
                return whole_parameter(&tokens[start..index]);
            }
            _ => {}
        }
    }
    whole_parameter(&tokens[start..])
}

fn validate_positions(tokens: &[Token<'_>], engine: Engine) -> Result<(), AthenaError> {
    let positional = tokens
        .iter()
        .any(|token| matches!(token.kind, Kind::Parameter(Parameter::Positional)));
    if engine == Engine::DuckDB && positional && tokens.iter().any(|token| token.word("WINDOW")) {
        return Err(unsupported(
            "positional parameters in WINDOW queries are not supported",
        ));
    }
    for (index, token) in tokens.iter().enumerate() {
        if (token.word("ORDER") || token.word("GROUP"))
            && tokens.get(index + 1).is_some_and(|next| next.word("BY"))
            && parameter_item(&tokens[index + 2..])
        {
            return Err(unsupported(
                "whole ORDER BY or GROUP BY parameter items are not supported",
            ));
        }
        if token.word("DISTINCT")
            && tokens.get(index + 1).is_some_and(|next| next.word("ON"))
            && tokens.get(index + 2).is_some_and(|next| next.symbol(b'('))
            && parameter_item(&tokens[index + 3..])
        {
            return Err(unsupported(
                "whole DISTINCT ON parameter items are not supported",
            ));
        }
        if matches!(token.kind, Kind::Parameter(_))
            && (index
                .checked_sub(1)
                .and_then(|prior| tokens.get(prior))
                .is_some_and(|prior| {
                    prior.word("FROM")
                        || prior.word("JOIN")
                        || prior.word("AS")
                        || prior.symbol(b'.')
                })
                || tokens.get(index + 1).is_some_and(|next| next.symbol(b'.')))
        {
            return Err(unsupported(
                "parameters used as identifiers are not supported",
            ));
        }
    }
    Ok(())
}

pub(super) fn bind(
    sql: &str,
    parameters: &[String],
    engine: Engine,
) -> Result<String, AthenaError> {
    if parameters.is_empty() {
        return Ok(sql.to_owned());
    }
    if sql.len() > MAX_BOUND_SQL_BYTES {
        return Err(expansion_budget());
    }
    if parameters.iter().any(|value| !constant(value)) {
        return Err(invalid("ExecutionParameters values must be SQL constants"));
    }
    let (tokens, _) = tokens(sql)?;
    validate_positions(&tokens, engine)?;
    let mut positional = 0;
    let mut numbered = 0;
    let mut cursor = 0;
    let mut result = String::with_capacity(sql.len());
    for token in tokens {
        let number = match token.kind {
            Kind::Parameter(Parameter::Positional) => {
                positional += 1;
                positional
            }
            Kind::Parameter(Parameter::Numbered(number)) => {
                if engine != Engine::DuckDB {
                    return Err(unsupported("numbered placeholders require DuckDB"));
                }
                numbered = numbered.max(number);
                number
            }
            _ => continue,
        };
        if positional != 0 && numbered != 0 {
            return Err(unsupported(
                "mixed positional and numbered placeholders are not supported",
            ));
        }
        let value = parameters.get(number - 1).ok_or_else(|| {
            invalid("ExecutionParameters count does not match query placeholders")
        })?;
        append(&mut result, &sql[cursor..token.start])?;
        // Whitespace preserves token boundaries, including unary minus before a negative value.
        append(&mut result, " ")?;
        append(&mut result, value.trim())?;
        append(&mut result, " ")?;
        cursor = token.end;
    }
    if positional.max(numbered) != parameters.len() {
        return Err(invalid(
            "ExecutionParameters count does not match query placeholders",
        ));
    }
    append(&mut result, &sql[cursor..])?;
    Ok(result)
}

fn expansion_budget() -> AthenaError {
    unsupported(&format!(
        "expanded SQL exceeds native budget of {MAX_BOUND_SQL_BYTES} bytes"
    ))
}

fn append(output: &mut String, value: &str) -> Result<(), AthenaError> {
    if output
        .len()
        .checked_add(value.len())
        .is_none_or(|length| length > MAX_BOUND_SQL_BYTES)
    {
        return Err(expansion_budget());
    }
    output.push_str(value);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(items: &[&str]) -> Vec<String> {
        items.iter().map(|item| (*item).into()).collect()
    }

    // https://docs.aws.amazon.com/athena/latest/ug/duckdb-parameterized-queries.html
    #[test]
    fn quoted_text_comments_and_parameter_boundaries_are_preserved() {
        let query = "SELECT '?' AS \"a\"\"?\", -? -- don't bind ?\nFROM t /* outer ? /* nested ? */ */ WHERE n = ?";
        assert_eq!(bind(query, &values(&["-1", "'O''Brien'"]), Engine::V3).unwrap(),
            "SELECT '?' AS \"a\"\"?\", - -1  -- don't bind ?\nFROM t /* outer ? /* nested ? */ */ WHERE n =  'O''Brien' ");
        assert_eq!(
            bind("SELECT ? -- ?\r, ?", &values(&["1", "2"]), Engine::DuckDB).unwrap(),
            "SELECT  1  -- ?\r,  2 "
        );
        for query in [
            "SELECT ?",
            "SELECT 1 -- what?",
            "SELECT 'unterminated",
            "SELECT /* unfinished",
        ] {
            assert_eq!(bind(query, &[], Engine::DuckDB).unwrap(), query);
        }
    }

    #[test]
    fn constants_include_typed_literals_and_nonrecursive_scalar_casts() {
        for value in [
            "'abc'",
            "'O''Brien'",
            "-1.5",
            "1e3",
            "NULL",
            "TRUE",
            "FALSE",
            "DATE '2014-07-05'",
            "TIME '12:00:00'",
            "TIMESTAMP '2026-10-01 00:00:00'",
            "CAST('2014-07-05' AS DATE)",
            "CAST('18.75' AS DECIMAL(10,2))",
            "CAST('18' AS DECIMAL(10))",
            "CAST('abc' AS VARCHAR(10))",
            "CAST(3 AS DOUBLE PRECISION)",
        ] {
            assert!(constant(value), "{value}");
        }
        for value in [
            "column",
            "upper('a')",
            "1 + 1",
            "(SELECT 1)",
            "1 -- comment",
            "CAST(1 + 1 AS INT)",
            "CAST(CAST(1 AS INT) AS INT)",
            "CAST('a' AS unknown)",
            "NaN",
            "inf",
        ] {
            assert!(!constant(value), "{value}");
        }
    }

    #[test]
    fn engine_numbering_and_unsupported_positions_are_explicit() {
        assert_eq!(
            bind("SELECT $2, ?1, $2", &values(&["3", "100"]), Engine::DuckDB).unwrap(),
            "SELECT  100 ,  3 ,  100 "
        );
        for query in ["SELECT $0", "SELECT $3", "SELECT ?1, ?", "SELECT $name"] {
            assert!(
                bind(query, &values(&["1", "2"]), Engine::DuckDB).is_err(),
                "{query}"
            );
        }
        assert!(matches!(
            bind("SELECT $1", &values(&["1"]), Engine::V3),
            Err(AthenaError::Unsupported(_))
        ));
        for query in [
            "SELECT x FROM t ORDER BY ?",
            "SELECT x FROM t ORDER BY x, ? DESC NULLS LAST",
            "SELECT x FROM t GROUP BY ((?))",
            "SELECT DISTINCT ON (?) x FROM t",
            "SELECT ?, sum(x) OVER w FROM t WINDOW w AS (ROWS ? PRECEDING)",
            "SELECT * FROM ?",
        ] {
            assert!(
                matches!(
                    bind(query, &values(&["1", "2"]), Engine::DuckDB),
                    Err(AthenaError::Unsupported(_))
                ),
                "{query}"
            );
        }
        assert!(bind(
            "SELECT * FROM t WHERE x = ? ORDER BY x",
            &values(&["1"]),
            Engine::DuckDB
        )
        .is_ok());
        assert!(bind(
            "SELECT * FROM t ORDER BY ? + 1",
            &values(&["1"]),
            Engine::DuckDB
        )
        .is_ok());
    }
}
