//! Resolve provider metadata in the order of OpenID Federation 1.0, section 6.1.4.

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use rscodec::json;

use super::super::{Client, DISCOVERY_BYTES_MAX, Jar, LISTS, Par, text, tls::Aliases};
use super::{check, strings};
use crate::jose;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Text,
    Flag,
    List,
    Aliases,
}

fn field(name: &str) -> Option<Field> {
    match name {
        "issuer"
        | "authorization_endpoint"
        | "token_endpoint"
        | "jwks_uri"
        | "pushed_authorization_request_endpoint"
        | "end_session_endpoint" => Some(Field::Text),
        "authorization_response_iss_parameter_supported"
        | "tls_client_certificate_bound_access_tokens"
        | "backchannel_logout_supported"
        | "request_parameter_supported"
        | "require_pushed_authorization_requests"
        | "require_signed_request_object" => Some(Field::Flag),
        "client_registration_types_supported" => Some(Field::List),
        "mtls_endpoint_aliases" => Some(Field::Aliases),
        _ => LISTS.contains(&name).then_some(Field::List),
    }
}

#[derive(Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Flag(bool),
    List(Vec<String>),
    Aliases(Aliases),
    Remove,
}

impl Value {
    fn read(field: Field, value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        Ok(match field {
            Field::Text => Self::Text(text(value.str()?)?),
            Field::Flag => Self::Flag(value.bool()?),
            Field::List => Self::List(strings(value)?),
            Field::Aliases => Self::Aliases(Aliases::read(value)?),
        })
    }
}

#[derive(Default)]
pub(super) struct Provider(BTreeMap<String, Value>);

impl Provider {
    pub(super) fn read(value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let mut fields = BTreeMap::new();
        let mut members = value.members()?;
        while let Some((name, mut value)) = members.next()? {
            let name = text(name)?;
            check(value.kind()? != json::Kind::Null && !matches!(name.as_str(), "jwks" | "signed_jwks_uri"))?;
            if let Some(kind) = field(&name) {
                fields.insert(name, Value::read(kind, value)?);
            }
        }
        Ok(Self(fields))
    }

    pub(super) fn issuer(&self) -> Option<&str> {
        match self.0.get("issuer")? {
            Value::Text(id) => Some(id),
            _ => None,
        }
    }

    /// Only the immediate superior can override individual fields. Apply the merged policy once.
    pub(super) fn resolve(&self, overrides: &Self, policy: Policy, client: &Client) -> Result<String, json::Error> {
        let mut fields = self.0.clone();
        fields.extend(overrides.0.clone());
        for (name, rule) in policy.0 {
            if let Some(value) = rule.apply(fields.remove(&name))? {
                fields.insert(name, value);
            }
        }
        check(
            matches!(fields.get("client_registration_types_supported"), Some(Value::List(types))
            if types.iter().any(|value| value == "automatic")),
        )?;
        let requires = |name: &str| fields.get(name) == Some(&Value::Flag(true));
        check(!requires("require_signed_request_object") || client.jar == Jar::Signed)?;
        check(!requires("require_pushed_authorization_requests") || client.par == Par::Pushed)?;
        // Feed the same discovery checks as an ordinary provider, including the configured algorithms.
        jose::object(DISCOVERY_BYTES_MAX, |out| {
            for (name, value) in fields {
                let slot = out.member(&name);
                match value {
                    Value::Text(value) => slot.str(&value)?,
                    Value::Flag(value) => slot.bool(value)?,
                    Value::Aliases(aliases) => slot.object(|object| {
                        if let Some(url) = aliases.token {
                            object.member("token_endpoint").str(&url)?;
                        }
                        if let Some(url) = aliases.par {
                            object.member("pushed_authorization_request_endpoint").str(&url)?;
                        }
                        Ok(())
                    })?,
                    Value::List(items) => {
                        slot.array(|array| items.iter().try_for_each(|item| array.item().str(item)))?
                    }
                    Value::Remove => return Err(super::INVALID),
                }
            }
            Ok(())
        })
    }
}

#[derive(Default)]
pub(super) struct Policy(BTreeMap<String, Rule>);

impl Policy {
    pub(super) fn read(value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let mut rules = BTreeMap::new();
        let mut members = value.members()?;
        while let Some((name, value)) = members.next()? {
            let name = text(name)?;
            let kind = field(&name).ok_or(super::INVALID)?;
            let rule = Rule::read(kind, value)?;
            rule.validate()?;
            rules.insert(name, rule);
        }
        Ok(Self(rules))
    }

    pub(super) fn merge(&mut self, lower: &Self) -> Result<(), json::Error> {
        for (name, rule) in &lower.0 {
            self.0.entry(name.clone()).or_default().merge(rule)?;
        }
        Ok(())
    }
}

/// Operators with different merge rules stay separate until application.
#[derive(Default)]
struct Rule {
    value: Option<Value>,
    add: Option<Vec<String>>,
    default: Option<Value>,
    one_of: Option<Vec<String>>,
    subset: Option<Vec<String>>,
    superset: Option<Vec<String>>,
    essential: bool,
}

impl Rule {
    fn read(kind: Field, value: json::Value<'_, '_, '_>) -> Result<Self, json::Error> {
        let mut rule = Self::default();
        let mut members = value.members()?;
        while let Some((name, mut value)) = members.next()? {
            if name == "value" {
                rule.value = Some(if value.kind()? == json::Kind::Null {
                    Value::Remove
                } else {
                    Value::read(kind, value)?
                });
            } else if name == "default" {
                rule.default = Some(Value::read(kind, value)?);
            } else if name == "essential" {
                rule.essential = value.bool()?;
            } else if name == "one_of" {
                check(kind == Field::Text)?;
                rule.one_of = Some(strings(value)?);
            } else if name == "add" || name == "subset_of" || name == "superset_of" {
                check(kind == Field::List)?;
                let list = Some(strings(value)?);
                if name == "add" {
                    rule.add = list;
                } else if name == "subset_of" {
                    rule.subset = list;
                } else {
                    rule.superset = list;
                }
            }
            // Section 6.1.3.2 ignores unknown operators. The statement reader rejects critical extensions.
        }
        Ok(rule)
    }

    fn validate(&self) -> Result<(), json::Error> {
        if self.value == Some(Value::Remove) {
            check(
                !self.essential
                    && self.default.is_none()
                    && self.add.is_none()
                    && self.one_of.is_none()
                    && self.subset.is_none()
                    && self.superset.is_none(),
            )?;
        }
        if let Some(choices) = &self.one_of {
            check(!choices.is_empty())?;
            if let Some(Value::Text(value)) = &self.value {
                check(choices.contains(value))?;
            }
        }
        if let Some(Value::List(fixed)) = &self.value {
            check(contains(fixed, &self.add) && contains(fixed, &self.superset))?;
            check(self.subset.as_ref().is_none_or(|allowed| subset(fixed, allowed)))?;
        }
        if let Some(allowed) = &self.subset {
            check(contains(allowed, &self.add) && contains(allowed, &self.superset))?;
        }
        Ok(())
    }

    fn merge(&mut self, lower: &Self) -> Result<(), json::Error> {
        for (old, new) in [(&mut self.value, &lower.value), (&mut self.default, &lower.default)] {
            if let Some(value) = new {
                check(old.get_or_insert_with(|| value.clone()) == value)?;
            }
        }
        for (old, new) in [(&mut self.add, &lower.add), (&mut self.superset, &lower.superset)] {
            if let Some(items) = new {
                union(old.get_or_insert_default(), items);
            }
        }
        for (old, new) in [(&mut self.one_of, &lower.one_of), (&mut self.subset, &lower.subset)] {
            if let Some(items) = new {
                match old {
                    Some(old) => old.retain(|value| items.contains(value)),
                    None => *old = Some(items.clone()),
                }
            }
        }
        self.essential |= lower.essential;
        self.validate()
    }

    fn apply(self, original: Option<Value>) -> Result<Option<Value>, json::Error> {
        let mut result = self.value.or(original).filter(|value| *value != Value::Remove);
        if let Some(items) = self.add {
            let Value::List(values) = result.get_or_insert_with(|| Value::List(Vec::new())) else {
                return Err(super::INVALID);
            };
            union(values, &items);
        }
        let mut result = result.or(self.default);
        match &mut result {
            Some(Value::Text(value)) => check(self.one_of.is_none_or(|choices| choices.contains(value)))?,
            Some(Value::List(values)) => {
                if let Some(allowed) = self.subset {
                    values.retain(|value| allowed.contains(value));
                }
                check(contains(values, &self.superset))?;
            }
            None => check(!self.essential)?,
            _ => {}
        }
        Ok(result)
    }
}

fn contains(values: &[String], required: &Option<Vec<String>>) -> bool {
    required.as_ref().is_none_or(|items| subset(items, values))
}

fn subset(items: &[String], values: &[String]) -> bool {
    items.iter().all(|item| values.contains(item))
}

fn union(values: &mut Vec<String>, items: &[String]) {
    for item in items {
        if !values.contains(item) {
            values.push(item.clone());
        }
    }
}
