//! Encrypts the secrets of the configuration with AES-256-GCM.

use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{StoreError, read_optional, write_atomically};

const KEY_LEN: usize = 32;

pub(super) struct Key(RandomizedNonceKey);

impl Key {
    fn new(bytes: &[u8]) -> Result<Self, StoreError> {
        RandomizedNonceKey::new(&AES_256_GCM, bytes)
            .map(Self)
            .map_err(|_| StoreError::Encryption)
    }

    /// Reads a base64 key of 32 bytes, if the file exists.
    pub(super) fn read(path: &Path) -> Result<Option<Self>, StoreError> {
        let Some(text) = read_optional(path)? else {
            return Ok(None);
        };
        let bytes = STANDARD
            .decode(text.trim())
            .ok()
            .filter(|bytes| bytes.len() == KEY_LEN)
            .ok_or_else(|| {
                let reason = "not a base64 key of 32 bytes".to_owned();
                StoreError::Corrupted(path.to_owned(), reason)
            })?;
        Self::new(&bytes).map(Some)
    }

    /// Creates a random key and saves it.
    pub(super) fn generate(path: &Path) -> Result<Self, StoreError> {
        let mut bytes = [0; KEY_LEN];
        aws_lc_rs::rand::fill(&mut bytes).map_err(|_| StoreError::Encryption)?;
        write_atomically(path, STANDARD.encode(bytes).as_bytes())
            .map_err(|error| StoreError::Io(path.to_owned(), error))?;
        Self::new(&bytes)
    }

    /// Encrypts a text. `place` names where it is kept: it opens nowhere else,
    /// so that a secret cannot be moved to another target.
    pub(super) fn seal(&self, place: &str, clear: &str) -> Result<String, StoreError> {
        let mut data = clear.as_bytes().to_vec();
        let nonce = self
            .0
            .seal_in_place_append_tag(Aad::from(place.as_bytes()), &mut data)
            .map_err(|_| StoreError::Encryption)?;
        let mut sealed = nonce.as_ref().to_vec();
        sealed.extend(data);
        Ok(STANDARD.encode(sealed))
    }

    /// Decrypts what [`Key::seal`] produced for `place`.
    pub(super) fn open(&self, place: &str, sealed: &str) -> Result<String, StoreError> {
        let mut data = STANDARD.decode(sealed).map_err(|_| StoreError::WrongKey)?;
        if data.len() < NONCE_LEN {
            return Err(StoreError::WrongKey);
        }
        let mut encrypted = data.split_off(NONCE_LEN);
        let nonce = Nonce::try_assume_unique_for_key(&data).map_err(|_| StoreError::WrongKey)?;
        let clear = self
            .0
            .open_in_place(nonce, Aad::from(place.as_bytes()), &mut encrypted)
            .map_err(|_| StoreError::WrongKey)?;
        String::from_utf8(clear.to_vec()).map_err(|_| StoreError::WrongKey)
    }
}
