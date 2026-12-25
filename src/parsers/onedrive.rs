//! OneDrive logs (.odl, .odlgz, .odlsent and .aold).

use std::collections::HashMap;
use std::io::Read;

use aes::cipher::{BlockDecrypt, KeyInit};
use base64::Engine;

use crate::bytes::{utf16, Bytes};
use crate::datetime::Dt;
use crate::engine::{Ctx, Result};
use crate::value::EventData;

const PARSER: &str = "onedrive_log";

/// Decrypts AES-256-CBC data with PKCS #7 padding.
fn decrypt(key: &aes::Aes256, data: &[u8]) -> Option<Vec<u8>> {
    let mut previous = [0u8; 16];
    let mut out = Vec::with_capacity(data.len());
    for block in data.chunks_exact(16) {
        let mut decrypted = aes::Block::clone_from_slice(block);
        key.decrypt_block(&mut decrypted);
        out.extend(decrypted.iter().zip(previous).map(|(a, b)| a ^ b));
        previous.copy_from_slice(block);
    }
    let padding = *out.last()? as usize;
    let size = out.len().checked_sub(padding).filter(|_| (1..=128).contains(&padding))?;
    if out[size..].iter().any(|b| *b as usize != padding) {
        return None;
    }
    out.truncate(size);
    Some(out)
}

/// Decrypts a part of a parameter, `None` when it is not encrypted.
fn decrypt_token(key: &aes::Aes256, token: &str) -> Option<String> {
    const MINIMUM_SIZE: usize = 22;
    if token.len() < MINIMUM_SIZE {
        return None;
    }
    let config = base64::engine::GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true);
    let engine = base64::engine::GeneralPurpose::new(&base64::alphabet::URL_SAFE, config);
    let data = engine.decode(token).ok().filter(|data| data.len() % 16 == 0)?;
    let text = decrypt(key, &data)?;
    (text.len() % 2 == 0).then(|| utf16(&text))
}

/// Replaces the parts of a parameter that are separated by path or URL delimiters.
fn replace_tokens(text: &str, replace: impl Fn(&str) -> Option<String>) -> String {
    let mut out = String::with_capacity(text.len());
    for token in text.split_inclusive(['%', '\\', '/', ':', '?', '.']) {
        let size = token.trim_end_matches(['%', '\\', '/', ':', '?', '.']).len();
        let (token, delimiter) = token.split_at(size);
        match replace(token) {
            Some(replacement) => out.push_str(&replacement),
            None => out.push_str(token),
        }
        out.push_str(delimiter);
    }
    out
}

fn read_strings(data: &[u8]) -> Vec<String> {
    let mut strings = Vec::new();
    let mut offset = 0;
    while offset < data.len() {
        let text = data.u32(offset).and_then(|size| data.at(offset + 4, size as usize));
        offset += 4;
        if let Some(text) = text.ok().filter(|text| text.is_ascii()) {
            strings.push(String::from_utf8_lossy(text).into_owned());
            offset += text.len();
        }
    }
    strings
}

fn read_key(ctx: &Ctx) -> Option<aes::Aes256> {
    let data = ctx.entry.sibling("general.keystore")?.read().ok()?;
    let store: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let key = base64::engine::general_purpose::STANDARD.decode(store[0]["Key"].as_str()?).ok()?;
    let key = aes::Aes256::new_from_slice(&key).ok();
    if key.is_none() {
        ctx.warn(PARSER, "unsupported key in general.keystore");
    }
    key
}

fn read_obfuscated_strings(ctx: &Ctx) -> Option<HashMap<String, String>> {
    let data = ctx.entry.sibling("ObfuscationStringMap.txt")?.read().ok()?;
    let mut strings = HashMap::new();
    for line in utf16(&data).lines() {
        if let Some((obfuscated, original)) = line.trim_end().split_once('\t').filter(|(_, text)| !text.contains('\t')) {
            strings.entry(obfuscated.to_owned()).or_insert_with(|| original.to_owned());
        }
    }
    Some(strings)
}

pub fn parse(ctx: &Ctx) -> Result<()> {
    const FIRST_BLOCK_OFFSET: usize = 256;
    const BLOCK_HEADER_SIZE: usize = 56;
    const BLOCK_SIGNATURE: u64 = 0xffee_ddcc;

    let mut decompressed = Vec::new();
    let mut data = ctx.data.tail(FIRST_BLOCK_OFFSET);
    if data.starts_with(b"\x1f\x8b\x08") {
        if let Err(e) = flate2::read::GzDecoder::new(data).read_to_end(&mut decompressed) {
            ctx.warn(PARSER, format!("unable to decompress data with error: {}", e));
        }
        data = &decompressed;
    }
    let key = read_key(ctx);
    let strings = read_obfuscated_strings(ctx);

    let mut offset = 0;
    while offset + BLOCK_HEADER_SIZE < data.len() {
        let header = &data[offset..offset + BLOCK_HEADER_SIZE];
        if header.u64(0)? != BLOCK_SIGNATURE {
            return Err(format!("unsupported data block signature at offset: 0x{:08x}", offset).into());
        }
        let block = data.at(offset + BLOCK_HEADER_SIZE, header.u32(48)? as usize)?;
        offset += BLOCK_HEADER_SIZE + block.len();
        let filename = block.at(4, block.u32(0)? as usize)?;
        let function = 8 + filename.len();
        let function_name = block.at(function + 4, block.u32(function)? as usize)?;
        let raw_parameters = block.tail(function + 4 + function_name.len());

        let mut parameters = read_strings(raw_parameters);
        for parameter in &mut parameters {
            if let Some(key) = &key {
                *parameter = replace_tokens(parameter, |token| decrypt_token(key, token));
            }
            if let Some(strings) = &strings {
                *parameter = replace_tokens(parameter, |token| strings.get(token).cloned());
            }
        }
        ctx.emit(
            PARSER,
            EventData::new("windows:onedrive:log")
                .with("code_filename", String::from_utf8_lossy(filename))
                .with("code_function_name", String::from_utf8_lossy(function_name))
                .with("decoded_parameters", parameters)
                .with("raw_parameters", crate::bytes::hex(raw_parameters))
                .with("recorded_time", Dt::posix_ms(header.u64(8)?)),
        );
    }
    Ok(())
}
