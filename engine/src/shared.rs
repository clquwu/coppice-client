//! Private copy-on-write containers. Their serialization matches the underlying value.
//! Superseded shared secrets lose their last reference before a persistence/witness call.
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::{Deref, DerefMut},
    sync::{Arc, OnceLock},
};
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(transparent)]
pub(crate) struct Map<K: Ord, V>(Arc<BTreeMap<K, V>>);
impl<K: Ord, V> Clone for Map<K, V> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<K: Ord, V> Default for Map<K, V> {
    fn default() -> Self {
        Self(Arc::new(BTreeMap::new()))
    }
}
impl<K: Ord, V> Map<K, V> {
    pub fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn new() -> Self {
        Self::default()
    }
}
impl<K: Ord + Clone, V: Clone> Map<K, V> {
    pub fn insert(&mut self, k: K, v: impl Into<V>) -> Option<V> {
        Arc::make_mut(&mut self.0).insert(k, v.into())
    }
    /// Leaves a shared map alone when it doesn't have the key, instead of copying it first.
    pub fn remove<Q: Ord + ?Sized>(&mut self, k: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
    {
        if !self.0.contains_key(k) {
            return None;
        }
        Arc::make_mut(&mut self.0).remove(k)
    }
    pub fn into_values(self) -> std::collections::btree_map::IntoValues<K, V> {
        Arc::unwrap_or_clone(self.0).into_values()
    }
}
impl<K: Ord, V> Deref for Map<K, V> {
    type Target = BTreeMap<K, V>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<K: Ord + Clone, V: Clone> DerefMut for Map<K, V> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}
impl<K: Ord, V> From<BTreeMap<K, V>> for Map<K, V> {
    fn from(v: BTreeMap<K, V>) -> Self {
        Self(Arc::new(v))
    }
}
impl<K: Ord, V, const N: usize> From<[(K, V); N]> for Map<K, V> {
    fn from(v: [(K, V); N]) -> Self {
        v.into_iter().collect()
    }
}
impl<K: Ord, V> FromIterator<(K, V)> for Map<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(i: T) -> Self {
        BTreeMap::from_iter(i).into()
    }
}
impl<K: Ord + Clone, V: Clone> IntoIterator for Map<K, V> {
    type Item = (K, V);
    type IntoIter = std::collections::btree_map::IntoIter<K, V>;
    fn into_iter(self) -> Self::IntoIter {
        Arc::unwrap_or_clone(self.0).into_iter()
    }
}
impl<'a, K: Ord, V> IntoIterator for &'a Map<K, V> {
    type Item = (&'a K, &'a V);
    type IntoIter = std::collections::btree_map::Iter<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
impl<'a, K: Ord + Clone, V: Clone> IntoIterator for &'a mut Map<K, V> {
    type Item = (&'a K, &'a mut V);
    type IntoIter = std::collections::btree_map::IterMut<'a, K, V>;
    fn into_iter(self) -> Self::IntoIter {
        Arc::make_mut(&mut self.0).iter_mut()
    }
}
impl<K: Ord + Clone, V: Clone> From<Map<K, V>> for BTreeMap<K, V> {
    fn from(v: Map<K, V>) -> Self {
        Arc::unwrap_or_clone(v.0)
    }
}
impl<K: crate::codec::Wire + Ord, V: crate::codec::Wire> crate::codec::Wire for Map<K, V> {
    fn put(&self, w: &mut Vec<u8>) {
        self.0.put(w)
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> crate::Result<Self> {
        Ok(<BTreeMap<K, V> as crate::codec::Wire>::get(r)?.into())
    }
}
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(transparent)]
pub(crate) struct Set<T: Ord>(Arc<BTreeSet<T>>);
impl<T: Ord> Clone for Set<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl<T: Ord> Default for Set<T> {
    fn default() -> Self {
        Self(Arc::new(BTreeSet::new()))
    }
}
impl<T: Ord> Set<T> {
    pub fn same_allocation(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
    pub fn new() -> Self {
        Self::default()
    }
}
impl<T: Ord> Deref for Set<T> {
    type Target = BTreeSet<T>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl<T: Ord + Clone> DerefMut for Set<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}
impl<T: Ord> From<BTreeSet<T>> for Set<T> {
    fn from(v: BTreeSet<T>) -> Self {
        Self(Arc::new(v))
    }
}
impl<T: Ord, const N: usize> From<[T; N]> for Set<T> {
    fn from(v: [T; N]) -> Self {
        v.into_iter().collect()
    }
}
impl<T: Ord> FromIterator<T> for Set<T> {
    fn from_iter<I: IntoIterator<Item = T>>(i: I) -> Self {
        BTreeSet::from_iter(i).into()
    }
}
impl<T: Ord + Clone> IntoIterator for Set<T> {
    type Item = T;
    type IntoIter = std::collections::btree_set::IntoIter<T>;
    fn into_iter(self) -> Self::IntoIter {
        Arc::unwrap_or_clone(self.0).into_iter()
    }
}
impl<'a, T: Ord> IntoIterator for &'a Set<T> {
    type Item = &'a T;
    type IntoIter = std::collections::btree_set::Iter<'a, T>;
    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}
impl<T: Ord + Clone> From<Set<T>> for BTreeSet<T> {
    fn from(v: Set<T>) -> Self {
        Arc::unwrap_or_clone(v.0)
    }
}
#[derive(Default, Debug)]
struct Memo {
    wire_bytes: OnceLock<usize>,
    catalog_id: OnceLock<crate::Id>,
    catalog_valid: OnceLock<()>,
}
#[derive(Serialize, Deserialize, Debug)]
#[serde(transparent)]
pub(crate) struct Value<T>(Arc<T>, #[serde(skip)] Arc<Memo>);
impl<T: PartialEq> PartialEq for Value<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}
impl<T: Eq> Eq for Value<T> {}
impl<T> Clone for Value<T> {
    fn clone(&self) -> Self {
        Self(self.0.clone(), self.1.clone())
    }
}
impl<T> From<T> for Value<T> {
    fn from(v: T) -> Self {
        Self(Arc::new(v), Arc::default())
    }
}
impl<T: crate::codec::Wire> Value<T> {
    pub fn wire_bytes(&self) -> usize {
        *self.1.wire_bytes.get_or_init(|| self.0.encode().len())
    }
}
impl Value<crate::model::Catalog> {
    pub fn id(&self) -> crate::Id {
        *self.1.catalog_id.get_or_init(|| self.0.id())
    }
    pub fn validate(&self) -> crate::Result<()> {
        if self.1.catalog_valid.get().is_none() {
            self.0.validate()?;
            let _ = self.1.catalog_valid.set(());
        }
        Ok(())
    }
}
impl<T> Deref for Value<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}
impl<T: Clone> DerefMut for Value<T> {
    fn deref_mut(&mut self) -> &mut T {
        // Mutation must invalidate every derived value, including when this Arc is unique.
        self.1 = Arc::default();
        Arc::make_mut(&mut self.0)
    }
}
impl<T: Default> Default for Value<T> {
    fn default() -> Self {
        T::default().into()
    }
}
impl<T: crate::codec::Wire> crate::codec::Wire for Value<T> {
    fn put(&self, w: &mut Vec<u8>) {
        self.0.put(w)
    }
    fn get(r: &mut crate::codec::Reader<'_>) -> crate::Result<Self> {
        Ok(T::get(r)?.into())
    }
}
impl<'a, T> IntoIterator for &'a Value<T>
where
    &'a T: IntoIterator,
{
    type Item = <&'a T as IntoIterator>::Item;
    type IntoIter = <&'a T as IntoIterator>::IntoIter;
    fn into_iter(self) -> Self::IntoIter {
        (&*self.0).into_iter()
    }
}

impl<T> FromIterator<T> for Value<Vec<T>> {
    fn from_iter<I: IntoIterator<Item = T>>(i: I) -> Self {
        Vec::from_iter(i).into()
    }
}
impl<T: Clone> From<Value<Vec<T>>> for Vec<T> {
    fn from(v: Value<Vec<T>>) -> Self {
        Arc::unwrap_or_clone(v.0)
    }
}

#[cfg(test)]
impl<K: Ord, V> Map<K, V> {
    pub(crate) fn weak(&self) -> std::sync::Weak<BTreeMap<K, V>> {
        Arc::downgrade(&self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removing_a_missing_key_copies_nothing() {
        let first: Map<u8, u8> = [(1, 1), (2, 2)].into();
        let mut second = first.clone();
        assert_eq!(second.remove(&3), None);
        assert!(second.same_allocation(&first));
        assert_eq!(second.remove(&2), Some(2));
        assert!(!second.same_allocation(&first));
        assert_eq!((first.len(), second.len()), (2, 1));
    }
}
