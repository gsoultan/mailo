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
    member_named(members, key.as_bytes())
}

pub(crate) fn member_named<'d>(members: &'d [(String, Data)], key: &[u8]) -> Option<&'d Data> {
    members.iter().find(|(name, _)| same(name.as_bytes(), key)).map(|(_, value)| value)
}

/// `a == b`, without a call for the names that members usually have.
#[inline]
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    // The first and the last few bytes, which meet or overlap.
    match a.len() {
        8..=16 => a.first_chunk::<8>() == b.first_chunk() && a.last_chunk::<8>() == b.last_chunk(),
        4..=7 => a.first_chunk::<4>() == b.first_chunk() && a.last_chunk::<4>() == b.last_chunk(),
        1..=3 => a.first() == b.first() && a.get(a.len() / 2) == b.get(b.len() / 2) && a.last() == b.last(),
        _ => a == b,
    }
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
