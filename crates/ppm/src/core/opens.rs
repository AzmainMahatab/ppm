//! The links and files an application opens, and the arguments it is given one with.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Result, bail};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::de::{MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::core::wiring::OpenTarget;

pub use command_shim::TARGET;

/// The arguments an application is given a link or file with, one of which holds [`TARGET`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<String>", into = "Vec<String>")]
pub struct OpenArguments(Vec<String>);

impl OpenArguments {
    pub fn iter(&self) -> impl Iterator<Item = &String> {
        self.0.iter()
    }
}

/// The link or path alone.
impl Default for OpenArguments {
    fn default() -> Self {
        Self(vec![TARGET.to_string()])
    }
}

impl TryFrom<Vec<String>> for OpenArguments {
    type Error = anyhow::Error;

    fn try_from(arguments: Vec<String>) -> Result<Self> {
        let places: usize = arguments
            .iter()
            .map(|argument| argument.matches(TARGET).count())
            .sum();
        if places != 1 {
            bail!("The arguments {arguments:?} must hold '{TARGET}' once, for the link or file");
        }
        Ok(Self(arguments))
    }
}

impl From<OpenArguments> for Vec<String> {
    fn from(arguments: OpenArguments) -> Self {
        arguments.0
    }
}

/// What an application opens. In a list, everything is given as the only argument; as an object,
/// each link or file type has its own.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Opens(BTreeMap<OpenTarget, OpenArguments>);

impl Opens {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn targets(&self) -> impl Iterator<Item = &OpenTarget> {
        self.0.keys()
    }

    pub fn arguments(&self, target: &OpenTarget) -> Option<&OpenArguments> {
        self.0.get(target)
    }

    /// Adds `target`, unless the application's entry already says how it opens it.
    pub(crate) fn add(&mut self, target: OpenTarget, arguments: OpenArguments) {
        self.0.entry(target).or_insert(arguments);
    }
}

impl Serialize for Opens {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        let default = OpenArguments::default();
        match self.0.values().all(|arguments| *arguments == default) {
            true => serializer.collect_seq(self.0.keys()),
            false => serializer.collect_map(&self.0),
        }
    }
}

impl<'de> Deserialize<'de> for Opens {
    /// Why by hand: an untagged enum would hide which name is wrong, and why.
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct OpensVisitor;

        impl<'de> Visitor<'de> for OpensVisitor {
            type Value = Opens;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a list of links and file types, or an object with the arguments of each")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, mut names: A) -> std::result::Result<Opens, A::Error> {
                let mut opens = Opens::default();
                while let Some(target) = names.next_element()? {
                    opens.add(target, OpenArguments::default());
                }
                Ok(opens)
            }

            fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> std::result::Result<Opens, A::Error> {
                let mut opens = Opens::default();
                while let Some((target, arguments)) = entries.next_entry()? {
                    opens.add(target, arguments);
                }
                Ok(opens)
            }
        }

        deserializer.deserialize_any(OpensVisitor)
    }
}

impl JsonSchema for Opens {
    fn schema_name() -> Cow<'static, str> {
        "Opens".into()
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        #[derive(JsonSchema)]
        #[serde(untagged)]
        #[expect(dead_code, reason = "only its schema is used")]
        enum Form {
            Names(BTreeSet<String>),
            Arguments(BTreeMap<String, Vec<String>>),
        }
        Form::json_schema(generator)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_list_and_an_object_say_how_each_target_is_given() {
        let target = |name: &str| OpenTarget::try_from(name.to_string()).expect("a target");
        let names: Opens = serde_json::from_value(json!(["HTTPS", ".pdf"])).expect("a list");
        assert_eq!(
            names.arguments(&target("https")),
            Some(&OpenArguments(vec!["{target}".to_string()]))
        );
        assert_eq!(
            serde_json::to_value(&names).expect("JSON"),
            json!([".pdf", "https"])
        );

        let object = json!({"zoommtg": ["--url={target}"]});
        let given: Opens = serde_json::from_value(object.clone()).expect("an object");
        assert_eq!(
            given.arguments(&target("zoommtg")),
            Some(&OpenArguments(vec!["--url={target}".to_string()]))
        );
        assert_eq!(serde_json::to_value(&given).expect("JSON"), object);
    }

    #[test]
    fn a_mistake_is_named() {
        for (opens, cause) in [
            (json!(["pdf/x"]), "'pdf/x' is neither"),
            (json!({"https": ["--open"]}), "must hold '{target}' once"),
            (
                json!({"https": ["{target}", "{target}"]}),
                "must hold '{target}' once",
            ),
            (json!("https"), "a list of links and file types"),
        ] {
            let error = serde_json::from_value::<Opens>(opens)
                .expect_err("a mistake")
                .to_string();
            assert!(error.contains(cause), "{error}");
        }
    }
}
