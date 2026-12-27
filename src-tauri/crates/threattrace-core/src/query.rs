//! Bounded search-language parser and parameterized SQLite compiler.
//!
//! Identifiers are selected from a fixed allowlist. User values never become SQL.
use std::net::IpAddr;

use rusqlite::types::Value;

use crate::{CoreError, Result};

const MAX_QUERY_BYTES: usize = 4096;
const MAX_TOKENS: usize = 256;
const MAX_DEPTH: usize = 16;
const MAX_TERM_BYTES: usize = 512;

#[derive(Debug, Clone, PartialEq)]
pub enum Ast {
    All,
    Text(String),
    Field {
        field: String,
        operator: Operator,
        value: String,
    },
    And(Box<Ast>, Box<Ast>),
    Or(Box<Ast>, Box<Ast>),
    Not(Box<Ast>),
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Operator {
    Match,
    Equal,
    NotEqual,
    Greater,
    GreaterEqual,
    Less,
    LessEqual,
}

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Word(String),
    Quoted(String),
    And,
    Or,
    Not,
    Open,
    Close,
    Op(Operator),
}

#[derive(Debug, Default)]
pub struct CompiledQuery {
    pub sql: String,
    pub parameters: Vec<Value>,
}

fn invalid(message: &str) -> CoreError {
    CoreError::Validation(message.into())
}

fn lex(input: &str) -> Result<Vec<Token>> {
    if input.len() > MAX_QUERY_BYTES {
        return Err(invalid("Search is limited to 4096 bytes"));
    }
    let mut chars = input.chars().peekable();
    let mut tokens = Vec::new();
    while let Some(ch) = chars.next() {
        if ch.is_whitespace() {
            continue;
        }
        let token = match ch {
            '(' => Token::Open,
            ')' => Token::Close,
            ':' => Token::Op(Operator::Match),
            '=' => Token::Op(Operator::Equal),
            '!' => {
                if chars.next() != Some('=') {
                    return Err(invalid("Use NOT or != for negation"));
                }
                Token::Op(Operator::NotEqual)
            }
            '>' | '<' => {
                let equal = chars.peek() == Some(&'=');
                if equal {
                    chars.next();
                }
                Token::Op(match (ch, equal) {
                    ('>', true) => Operator::GreaterEqual,
                    ('>', false) => Operator::Greater,
                    ('<', true) => Operator::LessEqual,
                    _ => Operator::Less,
                })
            }
            '"' | '\'' => {
                let mut value = String::new();
                let mut closed = false;
                while let Some(next) = chars.next() {
                    if next == ch {
                        closed = true;
                        break;
                    }
                    if next == '\\' {
                        let escaped = chars
                            .next()
                            .ok_or_else(|| invalid("Incomplete quoted escape"))?;
                        if escaped != ch && escaped != '\\' {
                            return Err(invalid("Only quotes and backslashes may be escaped"));
                        }
                        value.push(escaped);
                    } else {
                        value.push(next);
                    }
                    if value.len() > MAX_TERM_BYTES {
                        return Err(invalid("Search terms are limited to 512 bytes"));
                    }
                }
                if !closed {
                    return Err(invalid("Unclosed quoted search value"));
                }
                Token::Quoted(value)
            }
            _ => {
                let mut word = String::from(ch);
                while let Some(&next) = chars.peek() {
                    if next.is_whitespace() || "():=<>!\"'".contains(next) {
                        break;
                    }
                    word.push(next);
                    chars.next();
                    if word.len() > MAX_TERM_BYTES {
                        return Err(invalid("Search terms are limited to 512 bytes"));
                    }
                }
                match word.to_ascii_uppercase().as_str() {
                    "AND" => Token::And,
                    "OR" => Token::Or,
                    "NOT" => Token::Not,
                    _ => Token::Word(word),
                }
            }
        };
        tokens.push(token);
        if tokens.len() > MAX_TOKENS {
            return Err(invalid("Search contains too many terms"));
        }
    }
    Ok(tokens)
}

struct Parser {
    tokens: Vec<Token>,
    at: usize,
}
impl Parser {
    fn peek(&self) -> Option<&Token> {
        self.tokens.get(self.at)
    }
    fn take(&mut self) -> Option<Token> {
        let value = self.tokens.get(self.at).cloned();
        self.at += usize::from(value.is_some());
        value
    }
    fn or(&mut self, depth: usize) -> Result<Ast> {
        let mut node = self.and(depth)?;
        while self.peek() == Some(&Token::Or) {
            self.take();
            node = Ast::Or(Box::new(node), Box::new(self.and(depth + 1)?));
        }
        Ok(node)
    }
    fn and(&mut self, depth: usize) -> Result<Ast> {
        let mut node = self.unary(depth)?;
        loop {
            match self.peek() {
                Some(Token::And) => {
                    self.take();
                }
                Some(Token::Word(_) | Token::Quoted(_) | Token::Open | Token::Not) => {}
                _ => break,
            }
            node = Ast::And(Box::new(node), Box::new(self.unary(depth + 1)?));
        }
        Ok(node)
    }
    fn unary(&mut self, depth: usize) -> Result<Ast> {
        if depth > MAX_DEPTH {
            return Err(invalid("Search nesting exceeds 16 levels"));
        }
        if self.peek() == Some(&Token::Not) {
            self.take();
            return Ok(Ast::Not(Box::new(self.unary(depth + 1)?)));
        }
        if self.peek() == Some(&Token::Open) {
            self.take();
            let ast = self.or(depth + 1)?;
            if self.take() != Some(Token::Close) {
                return Err(invalid("Search parentheses are unbalanced"));
            }
            return Ok(ast);
        }
        match self.take() {
            Some(Token::Quoted(value)) => Ok(Ast::Text(value)),
            Some(Token::Word(value)) => {
                if let Some(Token::Op(operator)) = self.peek().cloned() {
                    self.take();
                    let operand = match self.take() {
                        Some(Token::Word(value) | Token::Quoted(value)) => value,
                        _ => return Err(invalid("A field comparison requires a value")),
                    };
                    Ok(Ast::Field {
                        field: value,
                        operator,
                        value: operand,
                    })
                } else {
                    Ok(Ast::Text(value))
                }
            }
            _ => Err(invalid("Expected a search term or field comparison")),
        }
    }
}

/// Parse a bounded search string. Empty search matches every event.
pub fn parse(input: &str) -> Result<Ast> {
    let tokens = lex(input)?;
    if tokens.is_empty() {
        return Ok(Ast::All);
    }
    let mut parser = Parser { tokens, at: 0 };
    let ast = parser.or(0)?;
    if parser.peek().is_some() {
        return Err(invalid("Unexpected search operator or closing parenthesis"));
    }
    Ok(ast)
}

fn field_column(field: &str) -> Result<(&'static str, bool)> {
    match field {
        "id" => Ok(("e.id", true)),
        "timestamp" => Ok(("e.timestamp", true)),
        "ingested_at" | "ingestedAt" => Ok(("e.ingested_at", true)),
        "severity" => Ok(("e.severity", false)),
        "source" => Ok(("e.source", false)),
        "host" => Ok(("e.host", false)),
        "user" => Ok(("e.user", false)),
        "event_type" | "eventType" => Ok(("e.event_type", false)),
        "source_ip" | "sourceIp" => Ok(("e.source_ip", false)),
        "destination_ip" | "destinationIp" => Ok(("e.destination_ip", false)),
        "message" => Ok(("e.message", false)),
        "import_job_id" | "importJobId" => Ok(("e.import_job_id", false)),
        _ => Err(invalid(
            "Unknown search field; use a documented event field",
        )),
    }
}

fn number(value: &str, column: &str) -> Result<i64> {
    if let Ok(integer) = value.parse::<i64>() {
        return Ok(integer);
    }
    if column == "e.timestamp" || column == "e.ingested_at" {
        if let Ok(date) = chrono::DateTime::parse_from_rfc3339(value) {
            return Ok(date.timestamp_millis());
        }
    }
    Err(invalid(
        "Numeric fields require integers; timestamp fields also accept quoted RFC3339 dates",
    ))
}

fn escape_like(value: &str) -> String {
    let mut escaped = String::new();
    for character in value.chars() {
        match character {
            '*' => escaped.push('%'),
            '?' => escaped.push('_'),
            '%' | '_' | '\\' => {
                escaped.push('\\');
                escaped.push(character);
            }
            _ => escaped.push(character),
        }
    }
    escaped
}

fn compile_node(ast: &Ast, values: &mut Vec<Value>, depth: usize) -> Result<String> {
    if depth > MAX_TOKENS {
        return Err(invalid("Search expression is too complex"));
    }
    match ast {
        Ast::All => Ok("1=1".into()),
        Ast::Text(term) => {
            if term.is_empty() {
                return Err(invalid("Empty search terms are not supported"));
            }
            let (literal, prefix) = match term.strip_suffix('*') {
                Some(prefix) if !prefix.is_empty() => (prefix, true),
                _ => (term.as_str(), false),
            };
            if literal.contains(['*', '?']) {
                return Err(invalid("Free-text wildcards support a trailing *; use field wildcards for other patterns"));
            }
            let fts = format!(
                "\"{}\"{}",
                literal.replace('"', "\"\""),
                if prefix { "*" } else { "" }
            );
            values.push(Value::Text(fts));
            Ok("e.id IN (SELECT rowid FROM events_fts WHERE events_fts MATCH ?)".into())
        }
        Ast::Field {
            field,
            operator,
            value,
        } => {
            let (column, numeric) = field_column(field)?;
            if *operator == Operator::Match && value == "*" {
                return Ok(format!("({column} IS NOT NULL AND {column} != '')"));
            }
            if numeric {
                let integer = number(value, column)?;
                values.push(Value::Integer(integer));
            } else {
                if matches!(
                    operator,
                    Operator::Greater
                        | Operator::GreaterEqual
                        | Operator::Less
                        | Operator::LessEqual
                ) {
                    return Err(invalid(
                        "Ordering comparisons require id or timestamp fields",
                    ));
                }
                if *operator == Operator::Match
                    && matches!(column, "e.source_ip" | "e.destination_ip")
                    && value.contains('/')
                {
                    parse_cidr(value)?;
                    values.push(Value::Text(value.clone()));
                    return Ok(format!("tt_cidr_contains({column}, ?) = 1"));
                }
                if *operator == Operator::Match && value.contains(['*', '?']) {
                    values.push(Value::Text(escape_like(value)));
                    return Ok(format!("{column} LIKE ? ESCAPE '\\'"));
                }
                values.push(Value::Text(value.clone()));
            }
            let operation = match operator {
                Operator::Match | Operator::Equal => "=",
                Operator::NotEqual => "!=",
                Operator::Greater => ">",
                Operator::GreaterEqual => ">=",
                Operator::Less => "<",
                Operator::LessEqual => "<=",
            };
            Ok(format!("{column} {operation} ?"))
        }
        Ast::And(left, right) => Ok(format!(
            "({} AND {})",
            compile_node(left, values, depth + 1)?,
            compile_node(right, values, depth + 1)?
        )),
        Ast::Or(left, right) => Ok(format!(
            "({} OR {})",
            compile_node(left, values, depth + 1)?,
            compile_node(right, values, depth + 1)?
        )),
        Ast::Not(node) => Ok(format!(
            "(NOT COALESCE(({}), 0))",
            compile_node(node, values, depth + 1)?
        )),
    }
}

/// Compile only allowlisted identifiers and bound SQLite values.
pub fn compile(input: &str) -> Result<CompiledQuery> {
    let ast = parse(input)?;
    let mut parameters = Vec::new();
    let sql = compile_node(&ast, &mut parameters, 0)?;
    Ok(CompiledQuery { sql, parameters })
}

fn parse_cidr(cidr: &str) -> Result<(IpAddr, u8)> {
    let (network, prefix) = cidr
        .split_once('/')
        .ok_or_else(|| invalid("CIDR requires an address and prefix"))?;
    let address = network
        .parse::<IpAddr>()
        .map_err(|_| invalid("Invalid CIDR network address"))?;
    let bits = prefix
        .parse::<u8>()
        .map_err(|_| invalid("Invalid CIDR prefix"))?;
    let max = if address.is_ipv4() { 32 } else { 128 };
    if bits > max {
        return Err(invalid("CIDR prefix exceeds the address width"));
    }
    Ok((address, bits))
}

/// Pure address membership; missing or malformed event addresses never match.
pub fn cidr_contains(address: &str, cidr: &str) -> bool {
    let Ok(address) = address.parse::<IpAddr>() else {
        return false;
    };
    let Ok((network, prefix)) = parse_cidr(cidr) else {
        return false;
    };
    match (address, network) {
        (IpAddr::V4(address), IpAddr::V4(network)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - prefix)
            };
            u32::from(address) & mask == u32::from(network) & mask
        }
        (IpAddr::V6(address), IpAddr::V6(network)) => {
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            u128::from(address) & mask == u128::from(network) & mask
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn precedence_and_parentheses() {
        assert!(
            matches!(parse("a OR b AND NOT c").unwrap(),Ast::Or(_,right) if matches!(*right,Ast::And(_,_)))
        );
        assert!(
            matches!(parse("(a OR b) AND c").unwrap(),Ast::And(left,_) if matches!(*left,Ast::Or(_,_)))
        );
    }
    #[test]
    fn values_are_never_sql() {
        let compiled = compile("host=\"x'; DROP TABLE events; --\"").unwrap();
        assert_eq!(compiled.sql, "e.host = ?");
        assert_eq!(
            compiled.parameters,
            vec![Value::Text("x'; DROP TABLE events; --".into())]
        );
        assert!(compile("unknown_field:value").is_err());
    }
    #[test]
    fn wildcard_and_existence() {
        assert_eq!(compile("host:*").unwrap().parameters.len(), 0);
        assert_eq!(
            compile("message:*%_?*").unwrap().parameters,
            vec![Value::Text("%\\%\\__%".into())]
        );
        assert!(compile("message>123").is_err());
    }
    #[test]
    fn cidr_v4_v6_and_zero_prefix() {
        assert!(cidr_contains("10.20.30.40", "10.0.0.0/8"));
        assert!(!cidr_contains("11.20.30.40", "10.0.0.0/8"));
        assert!(cidr_contains("2001:db8::1", "2001:db8::/32"));
        assert!(!cidr_contains("2001:db9::1", "2001:db8::/32"));
        assert!(cidr_contains("127.0.0.1", "0.0.0.0/0"));
        assert!(!cidr_contains("bad", "0.0.0.0/0"));
        assert!(compile("source_ip:10.0.0.0/33").is_err());
    }
    #[test]
    fn bounds_and_malformed_expressions() {
        for input in ["(", "a OR", "host=", "\"unclosed", "a )", "a ! b"] {
            assert!(parse(input).is_err(), "{input}");
        }
        assert!(parse(&format!("{}a{}", "(".repeat(20), ")".repeat(20))).is_err());
        assert!(parse(&"a".repeat(4097)).is_err());
        assert!(parse(&format!("{}a", "NOT ".repeat(30))).is_err());
    }
    #[test]
    fn safe_fts_and_timestamp() {
        let query = compile("\"foo OR bar\" AND timestamp>=\"2026-01-01T00:00:00Z\"").unwrap();
        assert_eq!(query.parameters[0], Value::Text("\"foo OR bar\"".into()));
        assert!(matches!(query.parameters[1], Value::Integer(_)));
        assert_eq!(
            compile("power*").unwrap().parameters,
            vec![Value::Text("\"power\"*".into())]
        );
    }
}
