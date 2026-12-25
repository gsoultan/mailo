//! What the parts of a template come to.

use core::cmp::Ordering;
use core::ops::Range;
use std::borrow::Cow;
use std::sync::Arc;

use crate::Data;
use crate::data::member;
use crate::date::Time;

/// Go's names for the types that data has.
const LIST: &str = "[]interface {}";
const MAP: &str = "map[string]interface {}";

#[derive(Debug, Clone)]
pub(super) enum Value<'a> {
    /// A variable that is not set yet.
    Unset,
    /// No value at all: a member that an object does not have, or `null`
    /// once a pipe is done with it.
    Missing,
    /// A member or an element, which to Go is an `interface {}`.
    Element(&'a Data),
    /// What is in an `interface {}`; never `null`.
    Data(&'a Data),
    Bool(bool),
    Int(i64),
    Float(f64),
    Complex(f64, f64),
    Byte(u8),
    /// A string of the template, or a part of one from the data.
    Bytes(&'a [u8]),
    /// A string in the scratch buffer.
    Text(usize, usize),
    /// Part of a list, and how many of its elements are in it. The others
    /// can be had back by slicing it again.
    List(&'a [Data], usize),
    Time(Time),
    Month(u32),
    Weekday(u32),
    /// A list or an object that a function made.
    Shared(Arc<Data>),
}

/// The value itself, wherever it is.
#[derive(Clone, Copy)]
pub(super) enum Shape<'v> {
    Nil,
    Bool(bool),
    Int(i64),
    Float(f64),
    Complex(f64, f64),
    Byte(u8),
    Str(&'v [u8]),
    List(&'v [Data]),
    Map(&'v [(String, Data)]),
    Time(&'v Time),
    Month(u32),
    Weekday(u32),
}

impl<'v> From<&'v Data> for Shape<'v> {
    fn from(data: &'v Data) -> Shape<'v> {
        match data {
            Data::Null => Shape::Nil,
            Data::Bool(value) => Shape::Bool(*value),
            Data::Int(value) => Shape::Int(*value),
            Data::Num(value) => Shape::Float(*value),
            Data::Str(value) => Shape::Str(value.as_bytes()),
            Data::Array(items) => Shape::List(items),
            Data::Object(members) => Shape::Map(members),
        }
    }
}

impl<'a> Value<'a> {
    /// `text` is the scratch buffer.
    pub fn shape<'v>(&'v self, text: &'v [u8]) -> Shape<'v> {
        match self {
            Value::Unset | Value::Missing => Shape::Nil,
            Value::Element(data) | Value::Data(data) => Shape::from(*data),
            Value::Bool(value) => Shape::Bool(*value),
            Value::Int(value) => Shape::Int(*value),
            Value::Float(value) => Shape::Float(*value),
            Value::Complex(real, imaginary) => Shape::Complex(*real, *imaginary),
            Value::Byte(value) => Shape::Byte(*value),
            Value::Bytes(value) => Shape::Str(value),
            Value::Text(start, end) => Shape::Str(text.get(*start..*end).unwrap_or_default()),
            Value::List(items, length) => Shape::List(items.get(..*length).unwrap_or_default()),
            Value::Time(time) => Shape::Time(time),
            Value::Month(month) => Shape::Month(*month),
            Value::Weekday(day) => Shape::Weekday(*day),
            Value::Shared(data) => Shape::from(&**data),
        }
    }

    /// What is in the `interface {}`, if it is one, as at the end of a pipe.
    pub fn settled(self) -> Value<'a> {
        match self {
            Value::Element(Data::Null) | Value::Data(Data::Null) => Value::Missing,
            Value::Element(data) => Value::Data(data),
            value => value,
        }
    }

    /// What a function returned, or a copy of a part of that.
    pub fn owned(data: Data) -> Value<'a> {
        match data {
            Data::Null => Value::Missing,
            Data::Bool(value) => Value::Bool(value),
            Data::Int(value) => Value::Int(value),
            Data::Num(value) => Value::Float(value),
            data => Value::Shared(Arc::new(data)),
        }
    }

    /// An element of a list.
    pub fn element(&self, index: usize) -> Option<Value<'a>> {
        match self {
            Value::Element(Data::Array(items)) | Value::Data(Data::Array(items)) => {
                items.get(index).map(Value::Element)
            }
            Value::List(items, length) if index < *length => items.get(index).map(Value::Element),
            Value::Shared(data) => match &**data {
                Data::Array(items) => items.get(index).cloned().map(Value::owned),
                _ => None,
            },
            _ => None,
        }
    }

    /// A member of an object.
    pub fn member(&self, name: &[u8]) -> Option<Value<'a>> {
        let name = core::str::from_utf8(name).ok()?;
        match self {
            Value::Element(Data::Object(members)) | Value::Data(Data::Object(members)) => {
                member(members, name).map(Value::Element)
            }
            Value::Shared(data) => match &**data {
                Data::Object(members) => member(members, name).cloned().map(Value::owned),
                _ => None,
            },
            _ => None,
        }
    }

    /// The part of a string or a list between two places, which can be made
    /// longer again up to `most`.
    pub fn part(&self, from: usize, to: usize, most: usize) -> Value<'a> {
        let list = |items: &'a [Data]| Value::List(items.get(from..most).unwrap_or_default(), to - from);
        match self {
            Value::Element(Data::Array(items)) | Value::Data(Data::Array(items)) => list(items),
            Value::List(items, _) => list(items),
            Value::Element(Data::Str(text)) | Value::Data(Data::Str(text)) => {
                Value::Bytes(text.as_bytes().get(from..to).unwrap_or_default())
            }
            Value::Bytes(text) => Value::Bytes(text.get(from..to).unwrap_or_default()),
            Value::Text(start, _) => Value::Text(start + from, start + to),
            Value::Shared(data) => match &**data {
                Data::Array(items) => Value::owned(Data::Array(items.get(from..to).unwrap_or_default().to_vec())),
                _ => Value::Missing,
            },
            _ => Value::Missing,
        }
    }

    /// Go's name for the type.
    pub fn type_name(&self) -> &'static str {
        match self {
            Value::Element(_) => "interface {}",
            Value::Unset | Value::Missing => "<nil>",
            value => value.shape(&[]).type_name(),
        }
    }
}

impl Shape<'_> {
    pub fn type_name(self) -> &'static str {
        match self {
            Shape::Nil => "<nil>",
            Shape::Bool(_) => "bool",
            Shape::Int(_) => "int",
            Shape::Float(_) => "float64",
            Shape::Complex(..) => "complex128",
            Shape::Byte(_) => "uint8",
            Shape::Str(_) => "string",
            Shape::List(_) => LIST,
            Shape::Map(_) => MAP,
            Shape::Time(_) => "usecases.zonedTime",
            Shape::Month(_) => "time.Month",
            Shape::Weekday(_) => "time.Weekday",
        }
    }

    /// What `if` makes of it.
    pub fn is_true(self) -> bool {
        match self {
            Shape::Nil => false,
            Shape::Bool(value) => value,
            Shape::Int(value) => value != 0,
            Shape::Float(value) => value != 0.0,
            Shape::Complex(real, imaginary) => real != 0.0 || imaginary != 0.0,
            Shape::Byte(value) => value != 0,
            Shape::Str(value) => !value.is_empty(),
            Shape::List(items) => !items.is_empty(),
            Shape::Map(members) => !members.is_empty(),
            Shape::Time(_) => true,
            Shape::Month(value) | Shape::Weekday(value) => value != 0,
        }
    }

    /// As data for a function that is not built in. A time becomes RFC 3339
    /// text, and what else data cannot hold becomes what it prints as.
    pub fn to_data(self) -> Data {
        match self {
            Shape::Nil => Data::Null,
            Shape::Bool(value) => Data::Bool(value),
            Shape::Int(value) => Data::Int(value),
            Shape::Byte(value) => Data::Int(value.into()),
            Shape::Float(value) => Data::Num(value),
            Shape::Str(value) => Data::Str(String::from_utf8_lossy(value).into_owned()),
            Shape::List(items) => Data::Array(items.to_vec()),
            Shape::Map(members) => Data::Object(members.to_vec()),
            Shape::Time(time) => {
                let mut text = Vec::new();
                write_rfc3339(time, &mut text);
                Data::Str(String::from_utf8_lossy(&text).into_owned())
            }
            Shape::Complex(..) | Shape::Month(_) | Shape::Weekday(_) => {
                let mut printer = super::printf::Printer::new(usize::MAX);
                printer.show(self);
                Data::Str(String::from_utf8_lossy(&printer.out).into_owned())
            }
        }
    }
}

/// An argument for a function that is not built in.
pub(super) fn as_data<'v>(value: &'v Value<'_>, text: &'v [u8]) -> Cow<'v, Data> {
    match value {
        Value::Element(data) | Value::Data(data) => Cow::Borrowed(data),
        Value::Shared(data) => Cow::Borrowed(data),
        value => Cow::Owned(value.shape(text).to_data()),
    }
}

pub(super) fn write_rfc3339(time: &Time, out: &mut Vec<u8>) {
    time.format_go("2006-01-02T15:04:05.999999999Z07:00", out);
}

const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const WEEKDAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// From 1.
pub(super) fn month_name(month: u32) -> &'static str {
    MONTHS.get((month as usize).wrapping_sub(1)).copied().unwrap_or("%!Month(0)")
}

/// From 0.
pub(super) fn weekday_name(day: u32) -> &'static str {
    WEEKDAYS.get(day as usize).copied().unwrap_or_default()
}

/// Append to `order` where the members of an object are, sorted by name. Of
/// members with the same name only the first is there.
pub(super) fn sort_members(members: &[(String, Data)], order: &mut Vec<u32>) -> Range<usize> {
    let name = |index: &u32| members.get(*index as usize).map(|(name, _)| name.as_str()).unwrap_or_default();
    let start = order.len();
    order.extend(0..members.len() as u32);
    let added = order.get_mut(start..).unwrap_or_default();
    if !added.is_sorted_by(|a, b| name(a) < name(b)) {
        added.sort_unstable_by(|a, b| match name(a).cmp(name(b)) {
            Ordering::Equal => a.cmp(b),
            order => order,
        });
        let mut kept = start;
        for from in start..order.len() {
            let Some(index) = order.get(from).copied() else { break };
            if kept > start && order.get(kept - 1).is_some_and(|last| name(last) == name(&index)) {
                continue;
            }
            if let Some(place) = order.get_mut(kept) {
                *place = index;
            }
            kept += 1;
        }
        order.truncate(kept);
    }
    start..order.len()
}

/// How much work it is to copy `data`.
pub(super) fn weight(data: &Data) -> usize {
    match data {
        Data::Str(text) => 1 + text.len() / 16,
        Data::Array(items) => 1 + items.iter().map(weight).sum::<usize>(),
        Data::Object(members) => {
            1 + members.iter().map(|(name, value)| 1 + name.len() / 16 + weight(value)).sum::<usize>()
        }
        _ => 1,
    }
}
