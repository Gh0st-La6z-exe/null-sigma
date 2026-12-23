// =============================================================================
// Sigma Rule Engine — Streaming Bounded YAML Deserializer
// =============================================================================
// Wraps `serde_norway::Deserializer` in a `serde::Deserializer` adapter that
// enforces total visited node, cumulative string-byte, and container nesting
// depth budgets *during* deserialization — before `serde_norway::Value` trees
// (such as `SigmaRule::custom_fields` or `Detection::identifiers`) are
// materialized on the heap.
//
// This stops YAML alias amplification bombs and deeply nested payloads fast
// while preserving `#![forbid(unsafe_code)]`.
// =============================================================================

use crate::parser::{ParseError, ParseLimits};
use crate::types::SigmaRule;
use serde::de::{
    self, Deserialize, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess,
    VariantAccess, Visitor,
};
use std::cell::RefCell;
use std::fmt;

/// Deserialize a [`SigmaRule`] from YAML while enforcing streaming node,
/// string-byte, and nesting-depth budgets from [`ParseLimits`].
pub(crate) fn deserialize_rule(yaml: &str, limits: ParseLimits) -> Result<SigmaRule, ParseError> {
    let budget = DeserializeBudget::new(limits);
    let de = serde_norway::Deserializer::from_str(yaml);
    let bounded = BoundedDeserializer {
        inner: de,
        budget: &budget,
    };

    let result = SigmaRule::deserialize(bounded);
    if let Some(limit_err) = budget.take_error() {
        return Err(limit_err);
    }
    result.map_err(|e| ParseError::YamlError(e.to_string()))
}

#[derive(Debug)]
struct BudgetState {
    nodes: usize,
    max_nodes: usize,
    string_bytes: usize,
    max_string_bytes: usize,
    depth: usize,
    max_depth: usize,
    exceeded: Option<ParseError>,
}

struct DeserializeBudget {
    state: RefCell<BudgetState>,
}

impl DeserializeBudget {
    fn new(limits: ParseLimits) -> Self {
        Self {
            state: RefCell::new(BudgetState {
                nodes: 0,
                max_nodes: limits.max_yaml_nodes,
                string_bytes: 0,
                max_string_bytes: limits.max_yaml_string_bytes,
                depth: 0,
                max_depth: limits.max_yaml_depth,
                exceeded: None,
            }),
        }
    }

    fn take_error(&self) -> Option<ParseError> {
        self.state.borrow_mut().exceeded.take()
    }

    fn remaining_nodes(&self) -> usize {
        let state = self.state.borrow();
        state.max_nodes.saturating_sub(state.nodes)
    }

    fn check_exceeded<E: de::Error>(&self) -> Result<(), E> {
        let state = self.state.borrow();
        if let Some(ref err) = state.exceeded {
            return Err(E::custom(err));
        }
        Ok(())
    }

    fn charge_node<E: de::Error>(&self) -> Result<(), E> {
        let mut state = self.state.borrow_mut();
        if let Some(ref err) = state.exceeded {
            return Err(E::custom(err));
        }
        let next_nodes = state.nodes.saturating_add(1);
        if next_nodes > state.max_nodes {
            let err = ParseError::YamlNodeLimitExceeded {
                nodes: next_nodes,
                max_nodes: state.max_nodes,
            };
            let de_err = E::custom(&err);
            state.exceeded = Some(err);
            return Err(de_err);
        }
        state.nodes = next_nodes;
        Ok(())
    }

    fn charge_bytes<E: de::Error>(&self, len: usize) -> Result<(), E> {
        let mut state = self.state.borrow_mut();
        if let Some(ref err) = state.exceeded {
            return Err(E::custom(err));
        }
        let next_bytes = state.string_bytes.saturating_add(len);
        if next_bytes > state.max_string_bytes {
            let err = ParseError::YamlStringBytesLimitExceeded {
                bytes: next_bytes,
                max_bytes: state.max_string_bytes,
            };
            let de_err = E::custom(&err);
            state.exceeded = Some(err);
            return Err(de_err);
        }
        state.string_bytes = next_bytes;
        Ok(())
    }

    fn enter_container<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
        self.charge_node::<E>()?;
        let mut state = self.state.borrow_mut();
        let next_depth = state.depth.saturating_add(1);
        if next_depth > state.max_depth {
            let err = ParseError::YamlDepthLimitExceeded {
                depth: next_depth,
                max_depth: state.max_depth,
            };
            let de_err = E::custom(&err);
            state.exceeded = Some(err);
            return Err(de_err);
        }
        state.depth = next_depth;
        Ok(DepthGuard { budget: self })
    }

    fn exit_container(&self) {
        let mut state = self.state.borrow_mut();
        state.depth = state.depth.saturating_sub(1);
    }
}

struct DepthGuard<'a> {
    budget: &'a DeserializeBudget,
}

impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
        self.budget.exit_container();
    }
}

struct BoundedDeserializer<'a, D> {
    inner: D,
    budget: &'a DeserializeBudget,
}

macro_rules! forward_deserialize {
    ($($method:ident),* $(,)?) => {
        $(
            fn $method<V>(self, visitor: V) -> Result<V::Value, Self::Error>
            where
                V: Visitor<'de>,
            {
                self.budget.check_exceeded::<Self::Error>()?;
                self.inner.$method(BoundedVisitor {
                    inner: visitor,
                    budget: self.budget,
                })
            }
        )*
    };
}

impl<'de, D> Deserializer<'de> for BoundedDeserializer<'_, D>
where
    D: Deserializer<'de>,
{
    type Error = D::Error;

    forward_deserialize!(
        deserialize_any,
        deserialize_bool,
        deserialize_i8,
        deserialize_i16,
        deserialize_i32,
        deserialize_i64,
        deserialize_i128,
        deserialize_u8,
        deserialize_u16,
        deserialize_u32,
        deserialize_u64,
        deserialize_u128,
        deserialize_f32,
        deserialize_f64,
        deserialize_char,
        deserialize_str,
        deserialize_string,
        deserialize_bytes,
        deserialize_byte_buf,
        deserialize_option,
        deserialize_unit,
        deserialize_seq,
        deserialize_map,
        deserialize_identifier,
    );

    fn deserialize_unit_struct<V>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_unit_struct(
            name,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_newtype_struct<V>(
        self,
        name: &'static str,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_newtype_struct(
            name,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_tuple<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_tuple(
            len,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_tuple_struct<V>(
        self,
        name: &'static str,
        len: usize,
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_tuple_struct(
            name,
            len,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_struct<V>(
        self,
        name: &'static str,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_struct(
            name,
            fields,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_enum<V>(
        self,
        name: &'static str,
        variants: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.deserialize_enum(
            name,
            variants,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn deserialize_ignored_any<V>(self, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        // Route ignored fields (e.g., unknown keys in `LogSource`) through
        // `deserialize_any` so alias amplification or deep nesting inside
        // ignored subtrees cannot bypass the streaming budgets.
        self.deserialize_any(visitor)
    }

    fn is_human_readable(&self) -> bool {
        self.inner.is_human_readable()
    }
}

struct BoundedVisitor<'a, V> {
    inner: V,
    budget: &'a DeserializeBudget,
}

macro_rules! forward_scalar_visit {
    ($($method:ident($ty:ty)),* $(,)?) => {
        $(
            fn $method<E>(self, v: $ty) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                self.budget.charge_node::<E>()?;
                self.inner.$method(v)
            }
        )*
    };
}

impl<'de, V> Visitor<'de> for BoundedVisitor<'_, V>
where
    V: Visitor<'de>,
{
    type Value = V::Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.inner.expecting(formatter)
    }

    forward_scalar_visit!(
        visit_bool(bool),
        visit_i8(i8),
        visit_i16(i16),
        visit_i32(i32),
        visit_i64(i64),
        visit_i128(i128),
        visit_u8(u8),
        visit_u16(u16),
        visit_u32(u32),
        visit_u64(u64),
        visit_u128(u128),
        visit_f32(f32),
        visit_f64(f64),
    );

    fn visit_char<E>(self, v: char) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len_utf8())?;
        self.inner.visit_char(v)
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_str(v)
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_borrowed_str(v)
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_string(v)
    }

    fn visit_bytes<E>(self, v: &[u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_bytes(v)
    }

    fn visit_borrowed_bytes<E>(self, v: &'de [u8]) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_borrowed_bytes(v)
    }

    fn visit_byte_buf<E>(self, v: Vec<u8>) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.budget.charge_bytes::<E>(v.len())?;
        self.inner.visit_byte_buf(v)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.inner.visit_none()
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.visit_some(BoundedDeserializer {
            inner: deserializer,
            budget: self.budget,
        })
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        self.budget.charge_node::<E>()?;
        self.inner.visit_unit()
    }

    fn visit_newtype_struct<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.visit_newtype_struct(BoundedDeserializer {
            inner: deserializer,
            budget: self.budget,
        })
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let _guard = self.budget.enter_container::<A::Error>()?;
        self.inner.visit_seq(BoundedSeqAccess {
            inner: seq,
            budget: self.budget,
        })
    }

    fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let _guard = self.budget.enter_container::<A::Error>()?;
        self.inner.visit_map(BoundedMapAccess {
            inner: map,
            budget: self.budget,
        })
    }

    fn visit_enum<A>(self, data: A) -> Result<Self::Value, A::Error>
    where
        A: EnumAccess<'de>,
    {
        self.inner.visit_enum(BoundedEnumAccess {
            inner: data,
            budget: self.budget,
        })
    }
}

struct BoundedSeed<'a, T> {
    inner: T,
    budget: &'a DeserializeBudget,
}

impl<'de, T> DeserializeSeed<'de> for BoundedSeed<'_, T>
where
    T: DeserializeSeed<'de>,
{
    type Value = T::Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        self.inner.deserialize(BoundedDeserializer {
            inner: deserializer,
            budget: self.budget,
        })
    }
}

struct BoundedSeqAccess<'a, A> {
    inner: A,
    budget: &'a DeserializeBudget,
}

impl<'de, A> SeqAccess<'de> for BoundedSeqAccess<'_, A>
where
    A: SeqAccess<'de>,
{
    type Error = A::Error;

    fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.next_element_seed(BoundedSeed {
            inner: seed,
            budget: self.budget,
        })
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner
            .size_hint()
            .map(|hint| hint.min(self.budget.remaining_nodes()))
    }
}

struct BoundedMapAccess<'a, A> {
    inner: A,
    budget: &'a DeserializeBudget,
}

impl<'de, A> MapAccess<'de> for BoundedMapAccess<'_, A>
where
    A: MapAccess<'de>,
{
    type Error = A::Error;

    fn next_key_seed<K>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error>
    where
        K: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.next_key_seed(BoundedSeed {
            inner: seed,
            budget: self.budget,
        })
    }

    fn next_value_seed<V>(&mut self, seed: V) -> Result<V::Value, Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.next_value_seed(BoundedSeed {
            inner: seed,
            budget: self.budget,
        })
    }

    fn next_entry_seed<K, V>(
        &mut self,
        kseed: K,
        vseed: V,
    ) -> Result<Option<(K::Value, V::Value)>, Self::Error>
    where
        K: DeserializeSeed<'de>,
        V: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.next_entry_seed(
            BoundedSeed {
                inner: kseed,
                budget: self.budget,
            },
            BoundedSeed {
                inner: vseed,
                budget: self.budget,
            },
        )
    }

    fn size_hint(&self) -> Option<usize> {
        self.inner
            .size_hint()
            .map(|hint| hint.min(self.budget.remaining_nodes()))
    }
}

struct BoundedEnumAccess<'a, A> {
    inner: A,
    budget: &'a DeserializeBudget,
}

impl<'a, 'de, A> EnumAccess<'de> for BoundedEnumAccess<'a, A>
where
    A: EnumAccess<'de>,
{
    type Error = A::Error;
    type Variant = BoundedVariantAccess<'a, A::Variant>;

    fn variant_seed<V>(self, seed: V) -> Result<(V::Value, Self::Variant), Self::Error>
    where
        V: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        let (val, variant) = self.inner.variant_seed(BoundedSeed {
            inner: seed,
            budget: self.budget,
        })?;
        Ok((
            val,
            BoundedVariantAccess {
                inner: variant,
                budget: self.budget,
            },
        ))
    }
}

struct BoundedVariantAccess<'a, A> {
    inner: A,
    budget: &'a DeserializeBudget,
}

impl<'de, A> VariantAccess<'de> for BoundedVariantAccess<'_, A>
where
    A: VariantAccess<'de>,
{
    type Error = A::Error;

    fn unit_variant(self) -> Result<(), Self::Error> {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.unit_variant()
    }

    fn newtype_variant_seed<T>(self, seed: T) -> Result<T::Value, Self::Error>
    where
        T: DeserializeSeed<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.newtype_variant_seed(BoundedSeed {
            inner: seed,
            budget: self.budget,
        })
    }

    fn tuple_variant<V>(self, len: usize, visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.tuple_variant(
            len,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }

    fn struct_variant<V>(
        self,
        fields: &'static [&'static str],
        visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        self.budget.check_exceeded::<Self::Error>()?;
        self.inner.struct_variant(
            fields,
            BoundedVisitor {
                inner: visitor,
                budget: self.budget,
            },
        )
    }
}
