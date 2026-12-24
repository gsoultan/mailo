//! The values a Go template works with, as `reflect.Value`s of the types
//! panmail's data decodes to: `map[string]interface {}`, `[]interface {}`,
//! `string`, `float64`, `bool` and nil, plus what templates and functions
//! make (`int` and other constants, strings, panmail's `zonedTime`).

use crate::Data;
use crate::date::Time;

#[derive(Debug, Clone)]
pub(crate) enum V<'a> {
    /// The zero `reflect.Value`: a missing map key, an absent value.
    Invalid,
    /// The executor's "no final argument" marker.
    Missing,
    /// A value of static type `interface {}` (a map or slice element);
    /// `None` is a nil interface.
    Iface(Option<&'a Data>),
    /// A concrete value from the data (never `Data::Null`).
    D(&'a Data),
    /// A `[]interface {}` that is a slice of the data.
    Items(&'a [Data]),
    /// A string from the template text.
    Str(&'a str),
    /// A string the render made, in the arena.
    Buf(u32, u32),
    Int(i64),
    Float(f64),
    Complex(f64, f64),
    Bool(bool),
    /// panmail's `zonedTime`.
    Time(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum K {
    Invalid,
    Bool,
    Int,
    Float,
    Complex,
    String,
    Map,
    Slice,
    Interface,
    Struct,
}

/// A data element as a value of static type `interface {}`.
pub(crate) fn iface(d: &Data) -> V<'_> {
    match d {
        Data::Null => V::Iface(None),
        d => V::Iface(Some(d)),
    }
}

impl<'a> V<'a> {
    pub fn kind(&self) -> K {
        match self {
            V::Invalid => K::Invalid,
            V::Missing => K::Struct,
            V::Iface(_) => K::Interface,
            V::D(d) => match d {
                Data::Null => K::Interface,
                Data::Bool(_) => K::Bool,
                Data::Int(_) | Data::Num(_) => K::Float,
                Data::Str(_) => K::String,
                Data::Array(_) => K::Slice,
                Data::Object(_) => K::Map,
            },
            V::Items(_) => K::Slice,
            V::Str(_) | V::Buf(..) => K::String,
            V::Int(_) => K::Int,
            V::Float(_) => K::Float,
            V::Complex(..) => K::Complex,
            V::Bool(_) => K::Bool,
            V::Time(_) => K::Struct,
        }
    }

    pub fn is_valid(&self) -> bool {
        !matches!(self, V::Invalid)
    }

    /// `reflect.Type.String()`.
    pub fn type_name(&self) -> &'static str {
        match self {
            V::Invalid => "<nil>",
            V::Missing => "template.missingValType",
            V::Iface(_) => "interface {}",
            V::D(d) => match d {
                Data::Null => "interface {}",
                Data::Bool(_) => "bool",
                Data::Int(_) | Data::Num(_) => "float64",
                Data::Str(_) => "string",
                Data::Array(_) => "[]interface {}",
                Data::Object(_) => "map[string]interface {}",
            },
            V::Items(_) => "[]interface {}",
            V::Str(_) | V::Buf(..) => "string",
            V::Int(_) => "int",
            V::Float(_) => "float64",
            V::Complex(..) => "complex128",
            V::Bool(_) => "bool",
            V::Time(_) => "usecases.zonedTime",
        }
    }

    /// `indirect`: through interfaces; the bool says a nil was met.
    pub fn indirect(self) -> (V<'a>, bool) {
        match self {
            V::Iface(None) => (V::Iface(None), true),
            V::Iface(Some(d)) => (V::D(d), false),
            v => (v, false),
        }
    }

    /// `indirectInterface`.
    pub fn indirect_interface(self) -> V<'a> {
        match self {
            V::Iface(None) => V::Invalid,
            V::Iface(Some(d)) => V::D(d),
            v => v,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            V::D(Data::Num(f)) | V::Float(f) => Some(*f),
            V::D(Data::Int(i)) => Some(*i as f64),
            _ => None,
        }
    }

    pub fn len(&self, arena: &[u8]) -> Option<usize> {
        Some(match self {
            V::D(Data::Str(s)) => s.len(),
            V::D(Data::Array(a)) => a.len(),
            V::D(Data::Object(m)) => m.len(),
            V::Items(a) => a.len(),
            V::Str(s) => s.len(),
            V::Buf(s, e) => arena.get(*s as usize..*e as usize)?.len(),
            _ => return None,
        })
    }
}

/// The text of a string value.
pub(crate) fn str_of<'x>(v: &'x V<'_>, arena: &'x [u8]) -> Option<&'x str> {
    match v {
        V::D(Data::Str(s)) => Some(s),
        V::Str(s) => Some(s),
        V::Buf(s, e) => arena.get(*s as usize..*e as usize).and_then(|b| core::str::from_utf8(b).ok()),
        _ => None,
    }
}

/// What a render makes: strings (`V::Buf` ranges) and times (`V::Time`
/// indexes). It reads as its bytes.
#[derive(Default, Debug)]
pub(crate) struct Heap {
    pub bytes: Vec<u8>,
    pub times: Vec<Time>,
}

impl core::ops::Deref for Heap {
    type Target = Vec<u8>;
    fn deref(&self) -> &Vec<u8> {
        &self.bytes
    }
}

impl core::ops::DerefMut for Heap {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        &mut self.bytes
    }
}

/// `isTrue`.
pub(crate) fn is_true(v: &V<'_>) -> Option<bool> {
    Some(match v {
        V::Invalid => false,
        V::Iface(d) => d.is_some(),
        V::D(d) => match d {
            Data::Null => false,
            Data::Bool(b) => *b,
            Data::Int(i) => *i != 0,
            Data::Num(f) => *f != 0.0,
            Data::Str(s) => !s.is_empty(),
            Data::Array(a) => !a.is_empty(),
            Data::Object(m) => !m.is_empty(),
        },
        V::Items(a) => !a.is_empty(),
        V::Str(s) => !s.is_empty(),
        V::Buf(s, e) => e > s,
        V::Int(i) => *i != 0,
        V::Float(f) => *f != 0.0,
        V::Complex(r, i) => *r != 0.0 || *i != 0.0,
        V::Bool(b) => *b,
        V::Time(_) | V::Missing => true,
    })
}
