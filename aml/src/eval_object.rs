//! Interpreter objects. Public `crate::Value` remains an owned snapshot.
//!
//! ACPICA keeps buffer/package descriptors alive across method arguments and
//! Index references (`dsmthdat.c`, `exoparg2.c`, `exstore.c`). Cloning an Object
//! preserves that identity; Store's copy is explicit. No object lock crosses
//! evaluation, namespace lookup, allocation of nested objects, or region IO.
//!
//! Linux reference: b90c984d615e8ce2af96f5b1411a962d83fed2ad,
//! drivers/acpi/acpica/{dsmthdat.c,exoparg2.c,exstore.c,exstorob.c} for
//! argument/reference/Store identity, dspkginit.c::acpi_ds_build_internal_package_obj
//! for NULL package slots, and exoparg1.c / exresolv.c for rejecting their reads.
//! Independently implemented Rust descriptors; allocation limits are NARF policy.

use crate::shared::{try_shared_vec_of, SharedString, SharedVec};
use crate::{AmlError, NameValue, Value};
use alloc::sync::{Arc, Weak};
use narf_lib::sync::SharedRegistryLock;
use narf_memory::SharedAlloc;

// Interpreter objects escape the ACPI domain (live namespace
// values, package elements, references held by callers), so
// their descriptors and payloads allocate on the shared seam,
// never ACPI-tagged. See `crate::shared`.
pub(super) type Slot = Arc<SharedRegistryLock<Object>, SharedAlloc>;
pub(super) type Bytes = Arc<SharedRegistryLock<SharedVec<u8>>, SharedAlloc>;
type Elements = Arc<SharedRegistryLock<SharedVec<Object>>, SharedAlloc>;
// Serialize package edge admission with insertion, including stores into
// different packages on different CPUs. No evaluation/region IO occurs here.
static PACKAGE_STORE_GATE: SharedRegistryLock<()> = SharedRegistryLock::new(());

#[derive(Clone, Debug)]
pub(crate) enum Object {
    Uninitialized,
    Integer(u64),
    String(Bytes),
    Buffer(Bytes),
    Package(Elements),
    Reference(Reference),
}

#[derive(Clone, Debug)]
pub(crate) enum Reference {
    Slot(Weak<SharedRegistryLock<Object>, SharedAlloc>),
    Named(SharedString),
    Byte(Bytes, usize),
    Element(Elements, usize),
}

impl Object {
    pub(super) fn buffer(bytes: SharedVec<u8>) -> Self {
        Self::Buffer(Arc::new_in(SharedRegistryLock::new(bytes), SharedAlloc))
    }
    pub(super) fn string(string: SharedString) -> Self {
        Self::String(Arc::new_in(
            SharedRegistryLock::new(string.into_bytes()),
            SharedAlloc,
        ))
    }
    pub(super) fn package(values: SharedVec<Self>) -> Self {
        Self::Package(Arc::new_in(SharedRegistryLock::new(values), SharedAlloc))
    }
    pub(super) fn slot(value: Self) -> Slot {
        Arc::new_in(SharedRegistryLock::new(value), SharedAlloc)
    }
    pub(super) fn from_value(value: Value) -> Result<Self, AmlError> {
        Self::from_value_at(value, 0)
    }
    fn from_value_at(value: Value, depth: u32) -> Result<Self, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        Ok(match value {
            Value::Integer(value) => Self::Integer(value),
            Value::String(value) => Self::string(value),
            Value::Buffer(value) => Self::buffer(value),
            Value::Package(values) => Self::package(try_shared_vec_of(
                values
                    .into_iter()
                    .map(|v| Self::from_value_at(v, depth + 1)),
            )?),
        })
    }
    pub(super) fn snapshot(&self) -> Result<Value, AmlError> {
        self.snapshot_at(0)
    }
    /// Snapshot that keeps named-object references as
    /// `Value::String(absolute_path)` instead of dereferencing
    /// them. `_DSD` graph references (`remote-endpoint` =
    /// `Package() { \_SB.PCI0.ISP, "port@4", "endpoint@0" }`)
    /// name a Device, which has no value to dereference to —
    /// the ordinary snapshot fails on it. Callers that parse
    /// reference-bearing packages (ACPI property/graph data)
    /// use this form; every other reference kind dereferences
    /// exactly as [`Self::snapshot`] does.
    pub(super) fn snapshot_with_named_references(&self) -> Result<Value, AmlError> {
        self.snapshot_with_named_references_at(0)
    }
    fn snapshot_with_named_references_at(&self, depth: u32) -> Result<Value, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        Ok(match self {
            Self::Reference(Reference::Named(path)) => Value::String(path.clone()),
            Self::Package(elements) => {
                let elements = elements.lock().clone();
                Value::Package(try_shared_vec_of(
                    elements
                        .iter()
                        .map(|v| v.snapshot_with_named_references_at(depth + 1)),
                )?)
            }
            Self::Reference(reference) => reference
                .read()?
                .snapshot_with_named_references_at(depth + 1)?,
            _ => self.snapshot_at(depth)?,
        })
    }
    fn snapshot_at(&self, depth: u32) -> Result<Value, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        Ok(match self {
            Self::Uninitialized => return Err(AmlError::UninitializedElement),
            Self::Integer(value) => Value::Integer(*value),
            Self::String(bytes) => Value::String(SharedString::from_utf8_lossy(&bytes.lock())),
            Self::Buffer(bytes) => Value::Buffer(bytes.lock().clone()),
            Self::Package(elements) => {
                let elements = elements.lock().clone();
                Value::Package(try_shared_vec_of(
                    elements.iter().map(|v| v.snapshot_at(depth + 1)),
                )?)
            }
            Self::Reference(reference) => reference.read()?.snapshot_at(depth + 1)?,
        })
    }
    pub(super) fn resolve(&self) -> Result<Self, AmlError> {
        match self.resolve_for_type()? {
            Self::Uninitialized => Err(AmlError::UninitializedElement),
            value => Ok(value),
        }
    }
    // ObjectType inspects a NULL package element without reading its value.
    pub(super) fn resolve_for_type(&self) -> Result<Self, AmlError> {
        let mut value = self.clone();
        for _ in 0..crate::MAX_EVAL_NESTING {
            match value {
                Self::Reference(reference) => value = reference.read()?,
                _ => return Ok(value),
            }
        }
        Err(AmlError::RecursionDepthExceeded)
    }
    /// ACPICA Store copies aggregates, but preserves an explicit reference
    /// stored in a Local. Method argument setup instead clones object handles.
    pub(super) fn copy_for_local(&self) -> Result<Self, AmlError> {
        self.copy_at(0)
    }
    fn copy_at(&self, depth: u32) -> Result<Self, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        Ok(match self {
            Self::Uninitialized => Self::Uninitialized,
            Self::Integer(value) => Self::Integer(*value),
            Self::String(bytes) => Self::String(Arc::new_in(
                SharedRegistryLock::new(bytes.lock().clone()),
                SharedAlloc,
            )),
            Self::Buffer(bytes) => Self::buffer(bytes.lock().clone()),
            Self::Package(values) => {
                let values = values.lock().clone();
                Self::package(try_shared_vec_of(
                    values.iter().map(|value| value.copy_at(depth + 1)),
                )?)
            }
            Self::Reference(reference) => Self::Reference(reference.clone()),
        })
    }
    fn retains_package(&self, destination: &Elements, depth: u32) -> Result<bool, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        let package = match self {
            Self::Package(package) | Self::Reference(Reference::Element(package, _)) => package,
            _ => return Ok(false),
        };
        if Arc::ptr_eq(package, destination) {
            return Ok(true);
        }
        let children = package.lock().clone();
        for child in children {
            if child.retains_package(destination, depth + 1)? {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(super) fn as_integer(&self) -> u64 {
        match self {
            Self::Integer(value) => *value,
            Self::Buffer(bytes) => bytes
                .lock()
                .iter()
                .take(8)
                .enumerate()
                .fold(0, |value, (i, b)| value | (u64::from(*b) << (i * 8))),
            // Operands reach integer conversion only after resolve().
            _ => 0,
        }
    }
    pub(super) fn index(&self, index: usize) -> Result<Reference, AmlError> {
        match self.resolve()? {
            Self::Buffer(bytes) | Self::String(bytes) => {
                if index >= bytes.lock().len() {
                    return Err(AmlError::OperandValue);
                }
                Ok(Reference::Byte(bytes, index))
            }
            Self::Package(elements) => {
                if index >= elements.lock().len() {
                    return Err(AmlError::OperandValue);
                }
                Ok(Reference::Element(elements, index))
            }
            _ => Err(AmlError::TypeMismatch),
        }
    }
    pub(crate) fn name_snapshot(&self) -> Result<NameValue, AmlError> {
        self.name_snapshot_at(0)
    }
    fn name_snapshot_at(&self, depth: u32) -> Result<NameValue, AmlError> {
        if depth >= crate::MAX_EVAL_NESTING {
            return Err(AmlError::RecursionDepthExceeded);
        }
        Ok(match self {
            Self::Uninitialized => NameValue::Uninitialized,
            Self::Integer(value) => NameValue::Integer(*value),
            Self::String(bytes) => NameValue::String(SharedString::from_utf8_lossy(&bytes.lock())),
            Self::Buffer(bytes) => NameValue::Buffer(bytes.lock().clone()),
            Self::Package(elements) => {
                let elements = elements.lock().clone();
                NameValue::Package(try_shared_vec_of(
                    elements
                        .iter()
                        .map(|value| value.name_snapshot_at(depth + 1)),
                )?)
            }
            Self::Reference(reference) => reference.read()?.name_snapshot_at(depth + 1)?,
        })
    }
}

impl Reference {
    pub(super) fn read(&self) -> Result<Object, AmlError> {
        match self {
            Self::Slot(slot) => slot
                .upgrade()
                .map(|slot| slot.lock().clone())
                .ok_or(AmlError::TypeMismatch),
            Self::Named(path) => super::named_object(path),
            Self::Byte(bytes, index) => bytes
                .lock()
                .get(*index)
                .copied()
                .map(|byte| Object::Integer(u64::from(byte)))
                .ok_or(AmlError::OperandValue),
            Self::Element(elements, index) => elements
                .lock()
                .get(*index)
                .cloned()
                .ok_or(AmlError::OperandValue),
        }
    }
    pub(super) fn write(&self, source: Object) -> Result<(), AmlError> {
        match self {
            Self::Slot(slot) => {
                let slot = slot.upgrade().ok_or(AmlError::TypeMismatch)?;
                let value = source.copy_for_local()?;
                *slot.lock() = value;
            }
            Self::Named(path) => super::store_named_object(path, source)?,
            Self::Byte(bytes, index) => {
                let value = source.resolve()?;
                let byte = match value {
                    Object::Integer(value) => value as u8,
                    Object::Buffer(value) | Object::String(value) => value
                        .lock()
                        .first()
                        .copied()
                        .ok_or(AmlError::OperandValue)?,
                    _ => return Err(AmlError::TypeMismatch),
                };
                *bytes.lock().get_mut(*index).ok_or(AmlError::OperandValue)? = byte;
            }
            Self::Element(elements, index) => {
                // Package Store replaces the element without type conversion.
                // Copy before locking the destination. Preserve explicit Index
                // references, but reject a strong cycle through a parent package.
                let value = source.copy_for_local()?;
                let _gate = PACKAGE_STORE_GATE.lock();
                if value.retains_package(elements, 0)? {
                    return Err(AmlError::OperandValue);
                }
                *elements
                    .lock()
                    .get_mut(*index)
                    .ok_or(AmlError::OperandValue)? = value;
            }
        }
        Ok(())
    }
}
