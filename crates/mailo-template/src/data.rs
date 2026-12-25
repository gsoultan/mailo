//! Template data.

/// Template data: the shapes JSON (and protobuf `Struct`) values take.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum Data {
    /// `null`, or absent.
    #[default]
    Null,
    /// `true` / `false`.
    Bool(bool),
    /// An integer (from Rust callers; JSON numbers are [`Data::Num`]).
    Int(i64),
    /// A number.
    Num(f64),
    /// A string.
    Str(String),
    /// An array.
    Array(Vec<Data>),
    /// An object, in insertion order. Lookups take the first matching key.
    Object(Vec<(String, Data)>),
}

impl Data {
    /// The member `key` of an object.
    pub fn get(&self, key: &str) -> Option<&Data> {
        match self {
            Data::Object(members) => member(members, key),
            _ => None,
        }
    }

    /// Parse JSON text. Every number becomes a [`Data::Num`].
    pub fn from_json(text: &str) -> Result<Data, crate::Error> {
        crate::json::parse(text)
    }
}

pub(crate) fn member<'d>(members: &'d [(String, Data)], key: &str) -> Option<&'d Data> {
    members.iter().find(|(name, _)| name == key).map(|(_, value)| value)
}

impl From<&str> for Data {
    fn from(s: &str) -> Data {
        Data::Str(s.to_owned())
    }
}

impl From<String> for Data {
    fn from(s: String) -> Data {
        Data::Str(s)
    }
}

impl From<f64> for Data {
    fn from(n: f64) -> Data {
        Data::Num(n)
    }
}

impl From<i64> for Data {
    fn from(n: i64) -> Data {
        Data::Int(n)
    }
}

impl From<bool> for Data {
    fn from(b: bool) -> Data {
        Data::Bool(b)
    }
}
