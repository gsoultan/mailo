//! The functions that every template can call.

use core::cmp::Ordering;

use super::escapers;
use super::printf::Printer;
use super::value::{Shape, Value, weekday_name};
use crate::date::{TimeArg, format_date_arg, in_zone_arg};
use crate::{Data, Error};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Builtin {
    And,
    Or,
    Not,
    Len,
    Index,
    Slice,
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
    Call,
    Html,
    Js,
    UrlQuery,
    Print,
    Printf,
    Println,
    FormatDate,
    InZone,
    /// What `print` prints. This stands in for an `html` or `urlquery` that
    /// comes first, whose escaping is left to the escapers.
    Spread,
}

/// How many arguments a function takes.
pub(super) struct Arity {
    pub least: usize,
    /// Whether it takes more than that.
    pub more: bool,
}

/// What a function returns: a value, or that it is the text it printed.
pub(super) enum Made<'a> {
    Value(Value<'a>),
    Printed,
}

/// What a member that is not there, or an element past the end, is.
pub(super) static NULL: Data = Data::Null;

impl Builtin {
    pub fn named(name: &str) -> Option<Builtin> {
        Some(match name {
            "and" => Builtin::And,
            "or" => Builtin::Or,
            "not" => Builtin::Not,
            "len" => Builtin::Len,
            "index" => Builtin::Index,
            "slice" => Builtin::Slice,
            "eq" => Builtin::Eq,
            "ne" => Builtin::Ne,
            "lt" => Builtin::Lt,
            "le" => Builtin::Le,
            "gt" => Builtin::Gt,
            "ge" => Builtin::Ge,
            "call" => Builtin::Call,
            "html" => Builtin::Html,
            "js" => Builtin::Js,
            "urlquery" => Builtin::UrlQuery,
            "print" => Builtin::Print,
            "printf" => Builtin::Printf,
            "println" => Builtin::Println,
            "formatDate" => Builtin::FormatDate,
            "inZone" => Builtin::InZone,
            _ => return None,
        })
    }

    pub fn arity(self) -> Arity {
        let (least, more) = match self {
            Builtin::Html | Builtin::Js | Builtin::UrlQuery | Builtin::Print | Builtin::Println | Builtin::Spread => {
                (0, true)
            }
            Builtin::And | Builtin::Or | Builtin::Index | Builtin::Slice | Builtin::Eq => (1, true),
            Builtin::Call | Builtin::Printf => (1, true),
            Builtin::FormatDate => (2, true),
            Builtin::Not | Builtin::Len => (1, false),
            Builtin::Ne | Builtin::Lt | Builtin::Le | Builtin::Gt | Builtin::Ge | Builtin::InZone => (2, false),
        };
        Arity { least, more }
    }

    /// Whether the argument at `index` has to be a string.
    pub fn wants_string(self, index: usize) -> bool {
        match self {
            Builtin::Printf => index == 0,
            Builtin::FormatDate | Builtin::InZone => index > 0,
            _ => false,
        }
    }

    /// Call it. `text` is the scratch buffer that values refer to, and what
    /// the function prints is left in `printer.out`.
    pub fn call<'a>(self, values: &[Value<'a>], text: &[u8], printer: &mut Printer) -> Result<Made<'a>, String> {
        let shape = |index: usize| values.get(index).map_or(Shape::Nil, |value| value.shape(text));
        let first = values.first().unwrap_or(&Value::Missing);
        let second = shape(1);
        let bool = |value| Ok(Made::Value(Value::Bool(value)));
        let shapes = values.iter().map(|value| value.shape(text));
        printer.out.clear();
        match self {
            // Those that stop early are dealt with where they are called.
            Builtin::And | Builtin::Or => Ok(Made::Value(first.clone())),
            Builtin::Not => bool(!shape(0).is_true()),
            Builtin::Len => len(first, text).map(|length| Made::Value(Value::Int(length as i64))),
            Builtin::Index => index(values, text).map(Made::Value),
            Builtin::Slice => slice(values, text).map(Made::Value),
            Builtin::Eq => {
                if values.len() < 2 {
                    return Err("missing argument for comparison".to_owned());
                }
                for value in shapes.skip(1) {
                    if equal(shape(0), value)? {
                        return bool(true);
                    }
                }
                bool(false)
            }
            Builtin::Ne => bool(!equal(shape(0), second)?),
            Builtin::Lt => bool(less(shape(0), second)?),
            Builtin::Le => bool(less(shape(0), second)? || equal(shape(0), second)?),
            Builtin::Gt => bool(!(less(shape(0), second)? || equal(shape(0), second)?)),
            Builtin::Ge => bool(!less(shape(0), second)?),
            // As are those that want to know how their arguments are written.
            Builtin::Call => Err("call of nil".to_owned()),
            Builtin::Html | Builtin::Js | Builtin::UrlQuery => {
                printer.sprint(shapes.map(|shape| if let Shape::Nil = shape { NO_VALUE } else { shape }), false);
                let plain = core::mem::take(&mut printer.spare);
                let plain = core::mem::replace(&mut printer.out, plain);
                printer.out.clear();
                match self {
                    Builtin::Html => escapers::html(&plain, &mut printer.out),
                    Builtin::Js => escapers::js(&plain, &mut printer.out),
                    _ => escapers::url_query(&plain, &mut printer.out),
                }
                printer.spare = plain;
                Ok(Made::Printed)
            }
            Builtin::Print | Builtin::Println | Builtin::Spread => {
                let line = self == Builtin::Println;
                printer.sprint(shapes, line);
                if line {
                    printer.out.push(b'\n');
                }
                Ok(Made::Printed)
            }
            Builtin::Printf => {
                let format = if let Shape::Str(format) = shape(0) { format } else { &[] };
                let count = values.len().saturating_sub(1);
                printer.sprintf(format, |index| (index < count).then(|| shape(index + 1)), count);
                Ok(Made::Printed)
            }
            Builtin::FormatDate => {
                let zone = if let Shape::Str(zone) = shape(2) { zone } else { &[] };
                let (layout, zone) = (string(second), String::from_utf8_lossy(zone));
                let zone = Some(&*zone);
                with_time(first, text, |time| format_date_arg(time, &layout, zone, &mut printer.out))?;
                Ok(Made::Printed)
            }
            Builtin::InZone => {
                let zone = string(second);
                with_time(first, text, |time| in_zone_arg(time, &zone)).map(|time| Made::Value(Value::Time(time)))
            }
        }
    }
}

/// How nothing at all prints, but for `print` and its like.
pub(super) const NO_VALUE: Shape<'static> = Shape::Str(b"<no value>");

fn string(shape: Shape<'_>) -> std::borrow::Cow<'_, str> {
    String::from_utf8_lossy(if let Shape::Str(text) = shape { text } else { &[] })
}

/// Hand a value to a function for dates.
fn with_time<T>(
    value: &Value<'_>,
    text: &[u8],
    use_it: impl FnOnce(TimeArg<'_>) -> Result<T, Error>,
) -> Result<T, String> {
    let done = match value.shape(text) {
        Shape::Nil => use_it(TimeArg::Nil),
        shape @ Shape::Str(_) => use_it(TimeArg::Str(&string(shape))),
        Shape::Float(number) => use_it(TimeArg::Num(number)),
        Shape::Int(number) => use_it(TimeArg::Num(number as f64)),
        shape => use_it(TimeArg::Other(shape.type_name())),
    };
    done.map_err(|error| match error {
        Error::Parse(message) | Error::Render(message) | Error::Json(message) => message,
    })
}

fn len(value: &Value<'_>, text: &[u8]) -> Result<usize, String> {
    match (value, value.shape(text)) {
        (_, Shape::Str(text)) => Ok(text.len()),
        (_, Shape::List(items)) => Ok(items.len()),
        (_, Shape::Map(members)) => Ok(members.len()),
        (Value::Element(_), Shape::Nil) => Err("len of nil pointer".to_owned()),
        (_, Shape::Nil) => Err("reflect: call of reflect.Value.Type on zero Value".to_owned()),
        (_, shape) => Err(format!("len of type {}", shape.type_name())),
    }
}

/// A whole number that says which element is wanted, of up to `most`.
fn position(shape: Shape<'_>, type_name: &str, most: usize) -> Result<usize, String> {
    let index = match shape {
        Shape::Int(index) => index,
        Shape::Byte(index) => index.into(),
        Shape::Month(index) | Shape::Weekday(index) => index.into(),
        Shape::Nil if type_name == "<nil>" => return Err("cannot index slice/array with nil".to_owned()),
        _ => return Err(format!("cannot index slice/array with type {type_name}")),
    };
    match usize::try_from(index) {
        Ok(index) if index <= most => Ok(index),
        _ => Err(format!("index out of range: {index}")),
    }
}

/// `index a 1 "b"` is `a[1]["b"]`.
fn index<'a>(values: &[Value<'a>], text: &[u8]) -> Result<Value<'a>, String> {
    let (item, indexes) = values.split_first().ok_or("index of untyped nil")?;
    if let Shape::Nil = item.shape(text) {
        return Err("index of untyped nil".to_owned());
    }
    let mut item = item.clone();
    for index in indexes {
        let index = index.shape(text);
        item = match item.shape(text) {
            Shape::Nil => return Err("index of nil pointer".to_owned()),
            Shape::Str(string) => {
                let at = position(index, index.type_name(), string.len())?;
                Value::Byte(*string.get(at).ok_or("reflect: string index out of range")?)
            }
            Shape::List(items) => {
                let at = position(index, index.type_name(), items.len())?;
                item.element(at).ok_or("reflect: slice index out of range")?
            }
            Shape::Map(_) => match index {
                Shape::Str(name) => item.member(name).unwrap_or(Value::Element(&NULL)),
                Shape::Nil => return Err("value is nil; should be of type string".to_owned()),
                _ => return Err(format!("value has type {}; should be string", index.type_name())),
            },
            shape => return Err(format!("can't index item of type {}", shape.type_name())),
        };
    }
    Ok(item)
}

/// `slice a 1 2` is `a[1:2]`.
fn slice<'a>(values: &[Value<'a>], text: &[u8]) -> Result<Value<'a>, String> {
    let (item, indexes) = values.split_first().ok_or("slice of untyped nil")?;
    let shape = item.shape(text);
    if let Shape::Nil = shape {
        return Err("slice of untyped nil".to_owned());
    }
    if indexes.len() > 3 {
        return Err(format!("too many slice indexes: {}", indexes.len()));
    }
    let (length, most) = match (item, shape) {
        (_, Shape::Str(_)) if indexes.len() == 3 => return Err("cannot 3-index slice a string".to_owned()),
        (_, Shape::Str(string)) => (string.len(), string.len()),
        (Value::List(items, length), _) => (*length, items.len()),
        (_, Shape::List(items)) => (items.len(), items.len()),
        _ => return Err(format!("can't slice item of type {}", shape.type_name())),
    };
    let mut bounds = [0, length, most];
    for (bound, index) in bounds.iter_mut().zip(indexes) {
        *bound = position(index.shape(text), index.type_name(), most)?;
    }
    let [from, to, most] = bounds;
    if from > to {
        return Err(format!("invalid slice index: {from} > {to}"));
    }
    if to > most {
        return Err(format!("invalid slice index: {to} > {most}"));
    }
    Ok(item.part(from, to, most))
}

/// The kinds of values that can be compared with their like.
#[derive(Clone, Copy)]
enum Basic<'v> {
    Bool(bool),
    Int(i64),
    Float(f64),
    Complex(f64, f64),
    Str(&'v [u8]),
}

fn basic(shape: Shape<'_>) -> Option<Basic<'_>> {
    Some(match shape {
        Shape::Bool(value) => Basic::Bool(value),
        Shape::Int(value) => Basic::Int(value),
        Shape::Byte(value) => Basic::Int(value.into()),
        Shape::Month(value) | Shape::Weekday(value) => Basic::Int(value.into()),
        Shape::Float(value) => Basic::Float(value),
        Shape::Complex(real, imaginary) => Basic::Complex(real, imaginary),
        Shape::Str(value) => Basic::Str(value),
        _ => return None,
    })
}

const INCOMPATIBLE: &str = "incompatible types for comparison";

fn equal(a: Shape<'_>, b: Shape<'_>) -> Result<bool, String> {
    Ok(match (a, b) {
        (Shape::Nil, Shape::Nil) => true,
        (Shape::Nil, _) | (_, Shape::Nil) => false,
        (Shape::Time(a), Shape::Time(b)) => a.same(b),
        _ => match (basic(a), basic(b)) {
            (Some(Basic::Bool(a)), Some(Basic::Bool(b))) => a == b,
            (Some(Basic::Int(a)), Some(Basic::Int(b))) => a == b,
            (Some(Basic::Float(a)), Some(Basic::Float(b))) => a == b,
            (Some(Basic::Complex(a, i)), Some(Basic::Complex(b, j))) => a == b && i == j,
            (Some(Basic::Str(a)), Some(Basic::Str(b))) => a == b,
            (None, None) => {
                let (type_a, type_b) = (a.type_name(), b.type_name());
                return Err(if type_a == type_b {
                    format!("non-comparable type {}: {type_b}", shown(b"%s", b))
                } else {
                    format!("non-comparable types {}: {type_a}, {type_b}: {}", shown(b"%s", a), shown(b"%v", b))
                });
            }
            _ => return Err(INCOMPATIBLE.to_owned()),
        },
    })
}

/// A value in a message, unless it is very long.
pub(super) fn shown(format: &[u8], shape: Shape<'_>) -> String {
    let mut printer = Printer::new(1 << 16);
    printer.sprintf(format, |_| Some(shape), 1);
    String::from_utf8_lossy(&printer.out).into_owned()
}

fn less(a: Shape<'_>, b: Shape<'_>) -> Result<bool, String> {
    const INVALID: &str = "invalid type for comparison";
    Ok(match (basic(a).ok_or(INVALID)?, basic(b).ok_or(INVALID)?) {
        (Basic::Int(a), Basic::Int(b)) => a < b,
        (Basic::Float(a), Basic::Float(b)) => a < b,
        (Basic::Str(a), Basic::Str(b)) => a.cmp(b) == Ordering::Less,
        (Basic::Bool(_), Basic::Bool(_)) | (Basic::Complex(..), Basic::Complex(..)) => return Err(INVALID.to_owned()),
        _ => return Err(INCOMPATIBLE.to_owned()),
    })
}

/// The methods of times that templates can call, but for `Format`.
pub(super) fn time_method<'a>(value: &Value<'a>, name: &str, printer: &mut Printer) -> Option<Made<'a>> {
    printer.out.clear();
    let int = |value: i64| Some(Made::Value(Value::Int(value)));
    let time = match value {
        Value::Time(time) => time,
        Value::Month(month) if name == "String" => {
            return Some(Made::Value(Value::Bytes(super::value::month_name(*month).as_bytes())));
        }
        Value::Weekday(day) if name == "String" => {
            return Some(Made::Value(Value::Bytes(weekday_name(*day).as_bytes())));
        }
        _ => return None,
    };
    let clock = time.clock();
    match name {
        "String" => {
            time.write_string(&mut printer.out);
            Some(Made::Printed)
        }
        "Year" => int(clock.year),
        "Month" => Some(Made::Value(Value::Month(clock.month))),
        "Day" => int(clock.day.into()),
        "Weekday" => Some(Made::Value(Value::Weekday(clock.weekday()))),
        "YearDay" => int(clock.year_day().into()),
        "Hour" => int(clock.hour.into()),
        "Minute" => int(clock.minute.into()),
        "Second" => int(clock.second.into()),
        "Nanosecond" => int(time.nanosecond().into()),
        "Unix" => int(time.unix()),
        "UnixMilli" => int(sub_second(time, 1_000)),
        "UnixMicro" => int(sub_second(time, 1_000_000)),
        "UnixNano" => int(sub_second(time, 1_000_000_000)),
        "IsZero" => Some(Made::Value(Value::Bool(time.unix() == YEAR_ONE && time.nanosecond() == 0))),
        _ => None,
    }
}

/// When Go's times start.
const YEAR_ONE: i64 = -62_135_596_800;

/// Since 1970, in units of which a second has so many.
fn sub_second(time: &crate::date::Time, units: i64) -> i64 {
    time.unix().wrapping_mul(units).wrapping_add(i64::from(time.nanosecond()) / (1_000_000_000 / units))
}
