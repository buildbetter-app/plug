//! A room is a Yjs document with one top-level Y.Text named "text".
//! Snapshots and incremental updates both use the Yjs v1 binary encoding.
use plug_model::ApiError;
use yrs::updates::decoder::Decode;
use yrs::{Doc, GetString, OffsetKind, Options, ReadTxn, StateVector, Text, Transact, Update};

use crate::invalid;

pub struct CrdtRoom {
    doc: Doc,
}

impl Default for CrdtRoom {
    fn default() -> Self {
        Self {
            doc: Doc::with_options(Options {
                offset_kind: OffsetKind::Utf16,
                ..Options::default()
            }),
        }
    }
}

impl CrdtRoom {
    pub fn from_snapshot(bytes: &[u8]) -> Result<Self, ApiError> {
        let room = Self::default();
        room.import(bytes)?;
        Ok(room)
    }

    /// Give a pre-CRDT field a reproducible initial history. Future edits always
    /// use the independently generated client ID of the restored room.
    pub fn from_plain_text(text: &str) -> Result<Self, ApiError> {
        if text.is_empty() {
            return Ok(Self::default());
        }
        let seed = Doc::with_client_id(1);
        seed.get_or_insert_text("text")
            .insert(&mut seed.transact_mut(), 0, text);
        Self::from_snapshot(
            &seed
                .transact()
                .encode_state_as_update_v1(&StateVector::default()),
        )
    }

    fn import(&self, bytes: &[u8]) -> Result<(), ApiError> {
        let update = Update::decode_v1(bytes).map_err(invalid)?;
        let text = self.doc.get_or_insert_text("text");
        let mut tx = self.doc.transact_mut();
        tx.apply_update(update).map_err(invalid)?;
        if tx.store().pending_update().is_some() || tx.store().pending_ds().is_some() {
            return Err(invalid("CRDT update is missing causal dependencies"));
        }
        if tx.root_refs().any(|(name, _)| name != "text")
            || text.len(&tx) as usize != text.get_string(&tx).encode_utf16().count()
        {
            return Err(invalid(
                "room requires a single text field with no embedded objects",
            ));
        }
        Ok(())
    }

    pub fn plain_text(&self) -> String {
        let text = self.doc.get_or_insert_text("text");
        text.get_string(&self.doc.transact())
    }

    pub fn export_snapshot(&self) -> Vec<u8> {
        self.doc
            .transact()
            .encode_state_as_update_v1(&StateVector::default())
    }

    /// Reject incomplete updates without leaving partially imported state in the room.
    pub fn apply_update(&mut self, bytes: &[u8]) -> Result<(), ApiError> {
        let next = Self::from_snapshot(&self.export_snapshot())?;
        next.import(bytes)?;
        *self = next;
        Ok(())
    }

    /// Replace the smallest contiguous span at Unicode scalar boundaries. Keep
    /// character identities and formatting in both unchanged ends of the Y.Text.
    pub fn reconcile_plain_text(&mut self, replacement: &str) -> Result<(), ApiError> {
        let current = self.plain_text();
        if current == replacement {
            return Ok(());
        }
        let prefix: usize = current
            .chars()
            .zip(replacement.chars())
            .take_while(|(a, b)| a == b)
            .map(|(c, _)| c.len_utf8())
            .sum();
        let old_tail = &current[prefix..];
        let new_tail = &replacement[prefix..];
        let suffix: usize = old_tail
            .chars()
            .rev()
            .zip(new_tail.chars().rev())
            .take_while(|(a, b)| a == b)
            .map(|(c, _)| c.len_utf8())
            .sum();
        let index = u32::try_from(current[..prefix].encode_utf16().count()).map_err(invalid)?;
        let removed = u32::try_from(old_tail[..old_tail.len() - suffix].encode_utf16().count())
            .map_err(invalid)?;
        let inserted = &new_tail[..new_tail.len() - suffix];
        let text = self.doc.get_or_insert_text("text");
        let mut tx = self.doc.transact_mut();
        if removed > 0 {
            text.remove_range(&mut tx, index, removed);
        }
        if !inserted.is_empty() {
            text.insert(&mut tx, index, inserted);
        }
        Ok(())
    }
}
