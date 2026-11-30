// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright the irlume contributors.

//! Typed D-Bus replies, as `busctl --json=short` prints them.
//!
//! A reply is one JSON object with exactly a `type`, the D-Bus signature, and
//! a `data`. A property's `data` is its value; a method call's `data` is an
//! array with one element per output argument. Nothing here is lenient: the
//! signature must be the one the systemd 252 contract names, and the value
//! must have that shape, or the reply is refused. No reply text is ever
//! parsed as output.

use super::admit::{Bind, Condition, ExecRow};
use serde_json::Value as Json;
use std::fmt;

/// A reply that is not what the contract says it is.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct Shape(pub(crate) String);

impl Shape {
    fn new(what: impl Into<String>) -> Self {
        Self(what.into())
    }
}

impl fmt::Display for Shape {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// One reply from the manager.
pub(crate) struct Reply {
    signature: String,
    data: Json,
}

/// A value decoded against a signature.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum Typed {
    /// A string, object path or signature.
    Text(String),
    /// A boolean.
    Bool(bool),
    /// An unsigned number (`y`, `q`, `u`, `t`) that fits its type.
    Uint(u64),
    /// A signed number (`n`, `i`, `x`) that fits its type.
    Int(i64),
    /// An array.
    List(Vec<Typed>),
    /// A struct.
    Row(Vec<Typed>),
}

impl Typed {
    pub(super) fn text(self) -> Result<String, Shape> {
        match self {
            Self::Text(text) => Ok(text),
            _ => Err(Shape::new("a string was expected")),
        }
    }

    pub(super) fn boolean(self) -> Result<bool, Shape> {
        match self {
            Self::Bool(value) => Ok(value),
            _ => Err(Shape::new("a boolean was expected")),
        }
    }

    pub(super) fn uint(self) -> Result<u64, Shape> {
        match self {
            Self::Uint(value) => Ok(value),
            _ => Err(Shape::new("an unsigned number was expected")),
        }
    }

    pub(super) fn list(self) -> Result<Vec<Typed>, Shape> {
        match self {
            Self::List(items) => Ok(items),
            _ => Err(Shape::new("an array was expected")),
        }
    }

    pub(super) fn row(self, arity: usize) -> Result<Vec<Typed>, Shape> {
        match self {
            Self::Row(items) if items.len() == arity => Ok(items),
            Self::Row(items) => Err(Shape::new(format!(
                "a struct of {arity} fields was expected, not {}",
                items.len()
            ))),
            _ => Err(Shape::new("a struct was expected")),
        }
    }

    /// Every item, each a string.
    pub(crate) fn texts(self) -> Result<Vec<String>, Shape> {
        self.list()?
            .into_iter()
            .map(Typed::text)
            .collect::<Result<Vec<_>, _>>()
    }

    /// Every item, each a struct of two strings.
    pub(crate) fn pairs(self) -> Result<Vec<(String, String)>, Shape> {
        self.list()?
            .into_iter()
            .map(|item| {
                let mut fields = item.row(2)?;
                let second = fields.pop().unwrap().text()?;
                let first = fields.pop().unwrap().text()?;
                Ok((first, second))
            })
            .collect()
    }

    /// Every item, each a struct of a string and a boolean.
    pub(crate) fn flagged(self) -> Result<Vec<(String, bool)>, Shape> {
        self.list()?
            .into_iter()
            .map(|item| {
                let mut fields = item.row(2)?;
                let flag = fields.pop().unwrap().boolean()?;
                let name = fields.pop().unwrap().text()?;
                Ok((name, flag))
            })
            .collect()
    }

    /// The unit's `Job`: no job is the id 0 with the root path.
    pub(crate) fn job(self) -> Result<Option<(u32, String)>, Shape> {
        let mut fields = self.row(2)?;
        let path = fields.pop().unwrap().text()?;
        let id = fields.pop().unwrap().uint()?;
        match (id, path.as_str()) {
            (0, "/") => Ok(None),
            (0, _) => Err(Shape::new("a job path with no job id")),
            (_, "/") => Err(Shape::new("a job id with no job path")),
            (id, _) => match u32::try_from(id) {
                Ok(id) => Ok(Some((id, path))),
                Err(_) => Err(Shape::new("a job id above 32 bits")),
            },
        }
    }

    /// The rows of a service `Exec*Ex` list: path, argument vector and flags
    /// for each. The times, the pid and the exit of a row are not kept.
    pub(crate) fn exec_rows(self) -> Result<Vec<ExecRow>, Shape> {
        self.list()?
            .into_iter()
            .map(|row| {
                let fields = row.row(10)?;
                let mut fields = fields.into_iter();
                let path = fields.next().unwrap().text()?;
                let argv = fields.next().unwrap().texts()?;
                let flags = fields.next().unwrap().texts()?;
                Ok(ExecRow { path, argv, flags })
            })
            .collect()
    }

    /// The rows of a socket `Exec*` list, which carry an extra boolean.
    pub(crate) fn socket_exec_rows(self) -> Result<Vec<ExecRow>, Shape> {
        self.list()?
            .into_iter()
            .map(|row| {
                let fields = row.row(10)?;
                let mut fields = fields.into_iter();
                let path = fields.next().unwrap().text()?;
                let argv = fields.next().unwrap().texts()?;
                let _ignore = fields.next().unwrap().boolean()?;
                Ok(ExecRow {
                    path,
                    argv,
                    flags: Vec::new(),
                })
            })
            .collect()
    }

    /// The rows of a `BindPaths=` list: source, destination, whether the
    /// source may be missing, and the numeric flags.
    pub(crate) fn binds(self) -> Result<Vec<Bind>, Shape> {
        self.list()?
            .into_iter()
            .map(|row| {
                let fields = row.row(4)?;
                let mut fields = fields.into_iter();
                let source = fields.next().unwrap().text()?;
                let destination = fields.next().unwrap().text()?;
                let ignore = fields.next().unwrap().boolean()?;
                let flags = fields.next().unwrap().uint()?;
                Ok(Bind {
                    source,
                    destination,
                    ignore,
                    flags,
                })
            })
            .collect()
    }

    /// The rows of `Unit.Conditions` or `Unit.Asserts`: setting, trigger,
    /// negation, parameter and the last result, which is not kept.
    pub(crate) fn conditions(self) -> Result<Vec<Condition>, Shape> {
        self.list()?
            .into_iter()
            .map(|row| {
                let fields = row.row(5)?;
                let mut fields = fields.into_iter();
                let kind = fields.next().unwrap().text()?;
                let trigger = fields.next().unwrap().boolean()?;
                let negate = fields.next().unwrap().boolean()?;
                let parameter = fields.next().unwrap().text()?;
                Ok(Condition {
                    kind,
                    trigger,
                    negate,
                    parameter,
                })
            })
            .collect()
    }

    /// The rows of the manager's `ListJobs`: each is a struct of five fields.
    pub(crate) fn job_rows(self) -> Result<Vec<Typed>, Shape> {
        self.list()
    }
}

/// Decode one reply's standard output. It must be exactly one JSON object
/// whose keys are `type` and `data`.
pub(crate) fn reply(stdout: &[u8]) -> Result<Reply, Shape> {
    let text = std::str::from_utf8(stdout).map_err(|_| Shape::new("the reply is not UTF-8"))?;
    let value: Json =
        serde_json::from_str(text).map_err(|_| Shape::new("the reply is not one JSON document"))?;
    let object = value
        .as_object()
        .ok_or_else(|| Shape::new("the reply is not a JSON object"))?;
    if object.len() != 2 || !object.contains_key("type") || !object.contains_key("data") {
        return Err(Shape::new(
            "the reply is not an object of exactly `type` and `data`",
        ));
    }
    let signature = object["type"]
        .as_str()
        .ok_or_else(|| Shape::new("the reply's `type` is not a string"))?
        .to_owned();
    Ok(Reply {
        signature,
        data: object["data"].clone(),
    })
}

impl Reply {
    /// The value of a property reply with this signature.
    pub(crate) fn property(self, signature: &str) -> Result<Typed, Shape> {
        if self.signature != signature {
            return Err(Shape::new(format!(
                "the reply's signature is {}, not {signature}",
                self.signature
            )));
        }
        decode(signature, &self.data)
    }

    /// The one output argument of a method reply with this signature.
    pub(crate) fn output(self, signature: &str) -> Result<Typed, Shape> {
        if self.signature != signature {
            return Err(Shape::new(format!(
                "the reply's signature is {}, not {signature}",
                self.signature
            )));
        }
        let mut outputs = decode(&format!("a{signature}"), &self.data)?.list()?;
        match (outputs.len(), outputs.pop()) {
            (1, Some(output)) => Ok(output),
            _ => Err(Shape::new(
                "the reply does not carry exactly one output argument",
            )),
        }
    }
}

/// A D-Bus type made of what the adapter reads.
enum Type {
    Text,
    Bool,
    Uint(u32),
    Int(u32),
    Array(Box<Type>),
    Struct(Vec<Type>),
}

impl Type {
    fn parse(signature: &[u8]) -> Result<Self, Shape> {
        let (parsed, rest) = Self::one(signature)?;
        if !rest.is_empty() {
            return Err(Shape::new("the signature has more than one type"));
        }
        Ok(parsed)
    }

    fn one(signature: &[u8]) -> Result<(Self, &[u8]), Shape> {
        let Some((code, rest)) = signature.split_first() else {
            return Err(Shape::new("an empty signature where a type is expected"));
        };
        let (parsed, rest) = match code {
            b's' | b'o' | b'g' => (Self::Text, rest),
            b'b' => (Self::Bool, rest),
            b'y' | b'q' | b'u' | b't' => (
                Self::Uint(match code {
                    b'y' => 8,
                    b'q' => 16,
                    b'u' => 32,
                    _ => 64,
                }),
                rest,
            ),
            b'n' | b'i' | b'x' => (
                Self::Int(match code {
                    b'n' => 16,
                    b'i' => 32,
                    _ => 64,
                }),
                rest,
            ),
            b'a' => {
                let (item, rest) = Self::one(rest)?;
                (Self::Array(Box::new(item)), rest)
            }
            b'(' => {
                let mut fields = Vec::new();
                let mut rest = rest;
                while rest.first() != Some(&b')') {
                    let (field, after) = Self::one(rest)?;
                    fields.push(field);
                    rest = after;
                }
                (Self::Struct(fields), &rest[1..])
            }
            _ => {
                return Err(Shape::new(format!(
                    "a type outside the contract, {}",
                    code.escape_ascii()
                )))
            }
        };
        Ok((parsed, rest))
    }

    fn decode(&self, data: &Json) -> Result<Typed, Shape> {
        let mismatch = |what: &str| Shape::new(format!("{what} where the signature has one"));
        Ok(match self {
            Self::Text => Typed::Text(
                data.as_str()
                    .ok_or_else(|| mismatch("a string"))?
                    .to_owned(),
            ),
            Self::Bool => Typed::Bool(data.as_bool().ok_or_else(|| mismatch("a boolean"))?),
            Self::Uint(bits) => Typed::Uint(
                data.as_u64()
                    .filter(|value| *bits == 64 || value & (u64::MAX << bits) == 0)
                    .ok_or_else(|| mismatch("an unsigned number of its type's width"))?,
            ),
            Self::Int(bits) => Typed::Int(
                data.as_i64()
                    .filter(|value| {
                        *bits == 64 || {
                            let limit = 1_i64 << (bits - 1);
                            (-limit..limit).contains(value)
                        }
                    })
                    .ok_or_else(|| mismatch("a signed number of its type's width"))?,
            ),
            Self::Array(item) => Typed::List(
                data.as_array()
                    .ok_or_else(|| mismatch("an array"))?
                    .iter()
                    .map(|element| item.decode(element))
                    .collect::<Result<_, _>>()?,
            ),
            Self::Struct(fields) => {
                let row = data
                    .as_array()
                    .filter(|row| row.len() == fields.len())
                    .ok_or_else(|| mismatch("a struct of the signature's fields"))?;
                Typed::Row(
                    fields
                        .iter()
                        .zip(row)
                        .map(|(field, value)| field.decode(value))
                        .collect::<Result<_, _>>()?,
                )
            }
        })
    }
}

/// Decode `data` against a signature of strings, numbers, arrays and
/// structs: what the properties the adapter reads use.
fn decode(signature: &str, data: &Json) -> Result<Typed, Shape> {
    Type::parse(signature.as_bytes())?.decode(data)
}
