//! Private versioned receipt format. This is not a request or result wire format.

use super::*;
use crate::store::module_secrets::MODULE_SECRET_MAX_MODULE_ID_BYTES;

const VERSION: u8 = 2;
// Old readers must stop on this tag, not mistake a skip for an empty placement.
const SKIP_VERSION: u8 = 3;

impl RestoreSummary {
    pub(in crate::recovery) fn encode_receipt_summary(&self) -> Vec<u8> {
        if let Some(skip) = self.skipped() {
            let mut bytes = vec![SKIP_VERSION];
            if let Some(id) = skip.needs_key_id() {
                bytes.extend(id.as_bytes());
            }
            return bytes;
        }
        let mut bytes = vec![VERSION];
        for row in self.counts {
            for count in row {
                bytes.extend(count.to_be_bytes());
            }
        }
        bytes.extend(self.omitted.to_be_bytes());
        bytes.extend((self.entries.len() as u16).to_be_bytes());
        for entry in &self.entries {
            bytes.extend([entry.kind as u8, entry.decision as u8]);
            bytes.extend(entry.position.to_be_bytes());
            match (&entry.module_id, entry.chat_number) {
                (Some(owner), _) => {
                    let id = owner.as_str().as_bytes();
                    bytes.extend([2, id.len() as u8]);
                    bytes.extend(id);
                }
                (None, Some(number)) => {
                    bytes.push(1);
                    bytes.extend(number.to_be_bytes());
                }
                (None, None) => bytes.push(0),
            }
        }
        bytes
    }

    pub(in crate::recovery) fn decode_receipt_summary(
        mut bytes: &[u8],
    ) -> Result<Self, RestoreSummaryError> {
        match read::<1>(&mut bytes)? {
            [SKIP_VERSION] if bytes.is_empty() => return Self::skip_earlier_key(None),
            [SKIP_VERSION] => {
                let id = std::str::from_utf8(bytes).map_err(|_| RestoreSummaryError)?;
                return Self::skip_earlier_key(Some(id));
            }
            [VERSION] => (),
            _ => return Err(RestoreSummaryError),
        }
        let mut counts = Counts::default();
        for row in &mut counts {
            for count in row {
                *count = u64::from_be_bytes(read(&mut bytes)?);
            }
        }
        let omitted = u64::from_be_bytes(read(&mut bytes)?);
        let len = usize::from(u16::from_be_bytes(read(&mut bytes)?));
        if len > MAX_RESTORE_SUMMARY_ENTRIES {
            return Err(RestoreSummaryError);
        }
        let mut summary = Self {
            counts,
            entries: Vec::new(),
            omitted,
            skipped: None,
        };
        let (table_counts, listable) = summary.tally()?;
        summary.entries.reserve_exact(len);
        for _ in 0..len {
            summary.entries.push(decode_entry(&mut bytes)?);
        }
        if !bytes.is_empty() {
            return Err(RestoreSummaryError);
        }
        summary.validate_entries(table_counts, listable)?;
        Ok(summary)
    }
}

fn decode_entry(bytes: &mut &[u8]) -> Result<RestoreSummaryEntry, RestoreSummaryError> {
    let [kind, decision] = read::<2>(bytes)?;
    let kind = *RestoreItemType::ALL
        .get(usize::from(kind))
        .ok_or(RestoreSummaryError)?;
    let decision = usize::from(decision);
    if decision >= DECISIONS.len() {
        return Err(RestoreSummaryError);
    }
    let position = u64::from_be_bytes(read(bytes)?);
    let (chat_number, module_id) = match read::<1>(bytes)? {
        [0] => (None, None),
        [1] if kind == RestoreItemType::ChatKey => (Some(u64::from_be_bytes(read(bytes)?)), None),
        [2] if kind == RestoreItemType::ModuleItem => {
            let [len] = read::<1>(bytes)?;
            let len = usize::from(len);
            if len > MODULE_SECRET_MAX_MODULE_ID_BYTES {
                return Err(RestoreSummaryError);
            }
            let (id, rest) = bytes.split_at_checked(len).ok_or(RestoreSummaryError)?;
            *bytes = rest;
            let id = std::str::from_utf8(id).map_err(|_| RestoreSummaryError)?;
            (
                None,
                Some(ModuleSecretOwner::new(id).map_err(|_| RestoreSummaryError)?),
            )
        }
        _ => return Err(RestoreSummaryError),
    };
    Ok(RestoreSummaryEntry {
        kind,
        position,
        decision,
        chat_number,
        module_id,
    })
}

fn read<const N: usize>(bytes: &mut &[u8]) -> Result<[u8; N], RestoreSummaryError> {
    let (value, rest) = bytes.split_first_chunk().ok_or(RestoreSummaryError)?;
    *bytes = rest;
    Ok(*value)
}
