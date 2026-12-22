//! Encrypts the secrets of the configuration with AES-256-GCM.

use std::fs;
use std::io;
use std::path::Path;

use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use super::{StoreError, write_atomically};
use crate::config::Secret;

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
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(StoreError::Io(path.to_owned(), error)),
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

    /// Encrypts a secret in clear. `place` names where it is kept: it opens
    /// nowhere else, so that it cannot be moved to another target.
    pub(super) fn seal(&self, place: &str, secret: &mut Secret) -> Result<(), StoreError> {
        let Some(clear) = secret.expose() else {
            return Ok(());
        };
        let mut data = clear.as_bytes().to_vec();
        let nonce = self
            .0
            .seal_in_place_append_tag(Aad::from(place.as_bytes()), &mut data)
            .map_err(|_| StoreError::Encryption)?;
        let mut sealed = nonce.as_ref().to_vec();
        sealed.extend(data);
        *secret = Secret::from_sealed(STANDARD.encode(sealed));
        Ok(())
    }

    /// Decrypts a secret sealed for `place`.
    pub(super) fn open(&self, place: &str, secret: &mut Secret) -> Result<(), StoreError> {
        let Some(sealed) = secret.sealed() else {
            return Ok(());
        };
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
        let clear = std::str::from_utf8(clear).map_err(|_| StoreError::WrongKey)?;
        *secret = Secret::new(clear);
        Ok(())
    }
}
