/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the Apache License, Version 2.0. See LICENSE.txt in the project root for license information.
 *  This software incorporates material from third parties. See NOTICE.txt for details.
 *--------------------------------------------------------------------------------------------*/

//! Responsible for performing preflate and recreation on a chunk by chunk basis

#[cfg(test)]
use crate::estimator::preflate_parameter_estimator::estimate_preflate_parameters;
use std::io::{BufRead, Cursor};

use crate::cabac::vp8::{VP8Reader, VP8Writer};
use bitcode::{Decode, Encode};

use crate::{
    PreflateConfig, Result,
    cabac_codec::{PredictionDecoderCabac, PredictionEncoderCabac},
    deflate::{
        deflate_constants::MAX_BLOCKS_PER_CHUNK,
        deflate_reader::DeflateParser,
        deflate_token::{DeflateTokenBlock, DeflateTokenBlockType},
        deflate_writer::DeflateWriter,
    },
    estimator::preflate_parameter_estimator::{
        TokenPredictorParameters, estimate_preflate_parameters_with_mode,
    },
    preflate_error::{AddContext, ExitCode, PreflateError},
    preflate_input::{PlainText, PreflateInput},
    statistical_codec::{CodecCorrection, PredictionDecoder, PredictionEncoder},
    token_predictor::TokenPredictor,
};

/// Version byte written in front of the serialized `ReconstructionData`. Bump this whenever the
/// corrections format changes in a way that other versions cannot decode.
///
/// The high bit is set because unversioned blobs from 0.7 and earlier start with a small bitcode
/// byte (0x00 or 0x01 in practice), so they are rejected here instead of being misinterpreted.
pub(crate) const RECONSTRUCTION_DATA_VERSION: u8 = 0x81;
// Same payload schema, explicitly different prediction semantics. Old readers
// reject this version; new readers retain the exact 0x81 prediction behavior.
const OFFSET_SEARCH_VERSION: u8 = 0x82;

/// the data required to reconstruct the deflate stream exactly the way that it was
#[derive(Encode, Decode)]
struct ReconstructionData {
    pub parameters: TokenPredictorParameters,
    pub corrections: Vec<u8>,
}

impl ReconstructionData {
    pub fn write(&self) -> Vec<u8> {
        let mut data = vec![RECONSTRUCTION_DATA_VERSION];
        data.extend_from_slice(&bitcode::encode(self));
        data
    }

    fn write_with_mode(&self, offset_search: bool) -> Vec<u8> {
        let mut data = self.write();
        if offset_search {
            data[0] = OFFSET_SEARCH_VERSION;
        }
        data
    }

    pub fn read(data: &[u8]) -> Result<Self> {
        let result: Self = match data.split_first() {
            Some((&RECONSTRUCTION_DATA_VERSION, payload)) | Some((&OFFSET_SEARCH_VERSION, payload)) => {
                bitcode::decode(payload).map_err(|e| {
                    PreflateError::new(
                        ExitCode::InvalidCompressedWrapper,
                        format!("{:?}", e).as_str(),
                    )
                })
            }
            Some((&version, _)) => Err(PreflateError::new(
                ExitCode::InvalidCompressedWrapper,
                format!(
                    "unsupported corrections version {version:#04x}, expected {RECONSTRUCTION_DATA_VERSION:#04x} or {OFFSET_SEARCH_VERSION:#04x}"
                )
                .as_str(),
            )),
            None => Err(PreflateError::new(
                ExitCode::InvalidCompressedWrapper,
                "empty corrections",
            )),
        }?;
        result.parameters.validate()?;
        if data[0] == OFFSET_SEARCH_VERSION {
            use crate::estimator::{
                add_policy_estimator::DictionaryAddPolicy, preflate_parse_config::MatchingType,
            };
            let p = &result.parameters;
            if p.hash_algorithm
                != (crate::HashAlgorithm::Zlib {
                    hash_mask: 32767,
                    hash_shift: 5,
                })
                || p.add_policy != DictionaryAddPolicy::AddAll
                || p.matching_type
                    != (MatchingType::Lazy {
                        good_length: 32,
                        max_lazy: 258,
                    })
                || p.window_bits < 9
                || p.max_chain != 4096
                || p.min_len != 3
                || !(3..=258).contains(&p.nice_length)
                || p.strategy
                    != crate::estimator::preflate_parameter_estimator::PreflateStrategy::Default
            {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Invalid offset-search parameters",
                ));
            }
        }
        Ok(result)
    }
}

/// Result of a call to PreflateStreamProcessor::decompress
pub struct PreflateStreamChunkResult {
    /// the extra data that is needed to reconstruct the deflate stream exactly as it was written
    pub corrections: Vec<u8>,

    /// the number of bytes that were processed from the compressed stream (this will be exactly the
    /// data that will be recreated using the cabac_encoded data)
    pub compressed_size: usize,

    /// the parameters that were used to compress the stream. Only returned for the first
    /// chunk that is passed in.
    pub parameters: Option<TokenPredictorParameters>,

    pub blocks: Vec<DeflateTokenBlock>,
}

pub(crate) fn charge_effort(effort: &mut Option<u64>, amount: u64) -> Result<()> {
    if let Some(remaining) = effort {
        if let Some(balance) = remaining.checked_sub(amount) {
            *remaining = balance;
        } else {
            *remaining = 0;
            return Err(PreflateError::new(
                ExitCode::CompressionEffortLimit,
                "Compression effort limit exceeded",
            ));
        }
    }
    Ok(())
}

fn charge_prediction_effort(
    effort: &mut Option<u64>,
    blocks: &[DeflateTokenBlock],
    max_chain: u32,
) -> Result<()> {
    let mut tokens = 0u64;
    let mut stored = 0u64;
    for block in blocks {
        match &block.block_type {
            DeflateTokenBlockType::Stored { uncompressed } => {
                stored = stored.saturating_add(uncompressed.len() as u64);
            }
            DeflateTokenBlockType::Huffman {
                tokens: block_tokens,
                ..
            } => {
                tokens = tokens.saturating_add(block_tokens.len() as u64);
            }
        }
    }
    charge_effort(
        effort,
        stored.saturating_add(tokens.saturating_mul(u64::from(max_chain) * 2 + 8)),
    )
}

/// Takes a stream of deflate compressed data removes the deflate compression, recording the data
/// that can be used to reconstruct it along with the plain-text.
#[derive(Debug)]
pub struct PreflateStreamProcessor {
    predictor: Option<TokenPredictor>,
    validator: Option<RecreateStreamProcessor>,
    parser: DeflateParser,
    max_chain_length: u32,
    correction_limit: usize,
    remaining_effort: Option<u64>,
}

impl PreflateStreamProcessor {
    /// Creates a new PreflateStreamProcessor
    /// plain_text_limit: the maximum size of the plain text that will decompressed to memory
    /// verify: if true, the decompressed data will be recompressed and compared to the original as it is run
    pub fn new(config: &PreflateConfig) -> Self {
        Self {
            predictor: None,
            parser: DeflateParser::new(config.plain_text_limit),
            max_chain_length: config.max_chain_length,
            correction_limit: config.correction_limit,
            remaining_effort: config.compression_effort_limit,
            validator: if config.verify_compression {
                Some(RecreateStreamProcessor::with_config(*config))
            } else {
                None
            },
        }
    }

    pub fn is_done(&self) -> bool {
        self.parser.is_done()
    }

    pub fn plain_text(&self) -> &PlainText {
        &self.parser.plain_text()
    }

    pub fn shrink_to_dictionary(&mut self) {
        self.parser.shrink_to_dictionary();
    }

    pub fn detach_plain_text(self) -> PlainText {
        self.parser.detach_plain_text()
    }

    /// decompresses a deflate stream and returns the plaintext and cabac_encoded data that can be used to reconstruct it
    pub fn decompress(&mut self, compressed_data: &[u8]) -> Result<PreflateStreamChunkResult> {
        let mut effort = self.remaining_effort;
        let result = self.decompress_with_effort(compressed_data, &mut effort);
        self.remaining_effort = effort;
        result
    }

    /// Analyzes a stream while charging the optional compression-only work budget.
    pub fn decompress_with_effort(
        &mut self,
        compressed_data: &[u8],
        effort: &mut Option<u64>,
    ) -> Result<PreflateStreamChunkResult> {
        let contents = self.parser.parse_with_effort(compressed_data, effort)?;

        if self.predictor.is_none() {
            // Seven hash-table candidates, plus at most one interior-hash probe
            // per plaintext byte for the offset-chain candidate.
            charge_effort(
                effort,
                (self.parser.plain_text().len() as u64).saturating_mul(8),
            )?;
        }

        let mut cabac_encoded = Vec::new();

        let mut cabac_encoder =
            PredictionEncoderCabac::new(VP8Writer::new(&mut cabac_encoded).unwrap());

        if let Some(predictor) = &mut self.predictor {
            charge_prediction_effort(effort, &contents.blocks, self.max_chain_length)?;
            let mut input = PreflateInput::new(&self.parser.plain_text());

            // we are missing the last couple hashes in the dictionary since we didn't
            // have the full plaintext yet.
            predictor.add_missing_previous_hash(&input);

            predict_blocks_with_effort(
                &contents.blocks,
                predictor,
                &mut cabac_encoder,
                &mut input,
                effort,
            )?;

            cabac_encoder.finish();
            if cabac_encoded.len() > self.correction_limit {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Correction size limit exceeded",
                ));
            }

            if let Some(validator) = &mut self.validator {
                let (recompressed, _rec_blocks) = validator.recompress(
                    &mut Cursor::new(self.parser.plain_text().text()),
                    &cabac_encoded,
                )?;

                #[cfg(test)]
                for i in 0..contents.blocks.len() {
                    crate::utils::assert_block_eq(&contents.blocks[i], &_rec_blocks[i]);
                }

                // we should always succeed here in test code
                #[cfg(test)]
                crate::utils::assert_eq_array(
                    &recompressed,
                    &compressed_data[..contents.compressed_size],
                );

                if recompressed[..] != compressed_data[..contents.compressed_size] {
                    return Err(PreflateError::new(
                        ExitCode::RoundtripMismatch,
                        "recompressed data does not match original",
                    ));
                }
            }

            Ok(PreflateStreamChunkResult {
                corrections: cabac_encoded,
                compressed_size: contents.compressed_size,
                parameters: None,
                blocks: contents.blocks,
            })
        } else {
            let (params, offset_search) =
                estimate_preflate_parameters_with_mode(&contents, &self.parser.plain_text())
                    .context()?;

            if params.max_chain > self.max_chain_length {
                return Err(PreflateError::new(
                    ExitCode::NoCompressionCandidates,
                    format!(
                        "max_chain {} is larger than configured max_chain_length {}",
                        params.max_chain, self.max_chain_length
                    ),
                ));
            }

            charge_prediction_effort(effort, &contents.blocks, params.max_chain)?;
            let mut input = PreflateInput::new(&self.parser.plain_text());

            let mut token_predictor = TokenPredictor::new_with_mode(&params, offset_search);

            predict_blocks_with_effort(
                &contents.blocks,
                &mut token_predictor,
                &mut cabac_encoder,
                &mut input,
                effort,
            )?;

            cabac_encoder.finish();
            if cabac_encoded.len() > self.correction_limit {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Correction size limit exceeded",
                ));
            }

            let reconstruction_data = ReconstructionData {
                parameters: params,
                corrections: cabac_encoded,
            }
            .write_with_mode(offset_search);
            if reconstruction_data.len() > self.correction_limit {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Correction size limit exceeded",
                ));
            }

            self.predictor = Some(token_predictor);

            if let Some(validator) = &mut self.validator {
                let (recompressed, _rec_blocks) = validator.recompress(
                    &mut Cursor::new(self.parser.plain_text().text()),
                    &reconstruction_data,
                )?;

                #[cfg(test)]
                for i in 0..contents.blocks.len() {
                    crate::utils::assert_block_eq(&contents.blocks[i], &_rec_blocks[i]);
                }

                // we should always succeed here in test code
                #[cfg(test)]
                crate::utils::assert_eq_array(
                    &recompressed,
                    &compressed_data[..contents.compressed_size],
                );

                if recompressed[..] != compressed_data[..contents.compressed_size] {
                    return Err(PreflateError::new(
                        ExitCode::RoundtripMismatch,
                        "recompressed data does not match original",
                    ));
                }
            }

            Ok(PreflateStreamChunkResult {
                corrections: reconstruction_data,
                compressed_size: contents.compressed_size,
                parameters: Some(params),
                blocks: contents.blocks,
            })
        }
    }
}

/// Decompresses a deflate stream and returns the plaintext and diff data that can be used to reconstruct it
/// via recreate_whole_deflate_stream
pub fn preflate_whole_deflate_stream(
    compressed_data: &[u8],
    config: &PreflateConfig,
) -> Result<(PreflateStreamChunkResult, PlainText)> {
    let mut state = PreflateStreamProcessor::new(config);
    let r = state.decompress(compressed_data)?;

    Ok((r, state.parser.detach_plain_text()))
}

/// recreates the original deflate stream, piece-by-piece
#[derive(Debug)]
pub struct RecreateStreamProcessor {
    predictor: Option<TokenPredictor>,
    writer: DeflateWriter,
    plain_text: PlainText,
    config: PreflateConfig,
}

impl RecreateStreamProcessor {
    pub fn new() -> Self {
        Self::with_config(PreflateConfig::default())
    }

    pub fn with_config(config: PreflateConfig) -> Self {
        Self {
            predictor: None,
            writer: DeflateWriter::new(),
            plain_text: PlainText::new(),
            config,
        }
    }

    pub fn recompress(
        &mut self,
        plain_text: &mut impl BufRead,
        corrections: &[u8],
    ) -> Result<(Vec<u8>, Vec<DeflateTokenBlock>)> {
        if corrections.len() > self.config.correction_limit {
            return Err(PreflateError::new(
                ExitCode::InvalidPredictionData,
                "Correction size limit exceeded",
            ));
        }
        loop {
            let buf = plain_text.fill_buf().context()?;
            let buf_len = buf.len();
            if buf_len == 0 {
                break;
            }

            if buf_len
                > self
                    .config
                    .plain_text_limit
                    .saturating_sub(self.plain_text.len())
            {
                return Err(PreflateError::new(
                    ExitCode::PlainTextLimit,
                    "Reconstruction plaintext limit exceeded",
                ));
            }
            self.plain_text.check_growth(buf_len)?;
            self.plain_text.append(buf);

            plain_text.consume(buf_len);
        }

        let mut input = PreflateInput::new(&self.plain_text);

        if let Some(predictor) = &mut self.predictor {
            let mut cabac_decoder =
                PredictionDecoderCabac::new(VP8Reader::new(Cursor::new(corrections))?)?;

            predictor.add_missing_previous_hash(&input);

            let blocks =
                recreate_blocks(predictor, &mut cabac_decoder, &mut self.writer, &mut input)
                    .context()?;

            self.plain_text.shrink_to_dictionary();

            self.writer.flush();

            Ok((self.writer.detach_output(), blocks))
        } else {
            let r = ReconstructionData::read(corrections)?;
            if r.corrections.len() > self.config.correction_limit {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Decoded correction size limit exceeded",
                ));
            }
            if r.parameters.max_chain > self.config.max_chain_length {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Reconstruction chain depth limit exceeded",
                ));
            }

            let mut predictor = TokenPredictor::new_with_mode(
                &r.parameters,
                corrections[0] == OFFSET_SEARCH_VERSION,
            );

            let mut cabac_decoder =
                PredictionDecoderCabac::new(VP8Reader::new(Cursor::new(r.corrections))?)?;

            let blocks = recreate_blocks(
                &mut predictor,
                &mut cabac_decoder,
                &mut self.writer,
                &mut input,
            )
            .context()?;

            self.predictor = Some(predictor);

            self.plain_text.shrink_to_dictionary();

            self.writer.flush();

            Ok((self.writer.detach_output(), blocks))
        }
    }
}

/// recompresses a deflate stream using the cabac_encoded data that was returned from decompress_deflate_stream
pub fn recreate_whole_deflate_stream(
    plain_text: &[u8],
    prediction_corrections: &[u8],
) -> Result<Vec<u8>> {
    let mut state = RecreateStreamProcessor::new();

    let (recompressed, _) =
        state.recompress(&mut Cursor::new(&plain_text), prediction_corrections)?;

    Ok(recompressed)
}

/// takes a deflate compressed stream, analyzes it, decoompresses it, and records
/// any differences in the encoder codec
#[cfg(test)]
fn encode_mispredictions(
    deflate: &crate::deflate::deflate_reader::DeflateContents,
    plain_text: &PlainText,
    params: &TokenPredictorParameters,
    encoder: &mut impl PredictionEncoder,
) -> Result<()> {
    let mut input = PreflateInput::new(plain_text);

    let mut token_predictor = TokenPredictor::new(&params);

    predict_blocks(&deflate.blocks, &mut token_predictor, encoder, &mut input)?;

    Ok(())
}

fn predict_blocks_with_effort(
    blocks: &[DeflateTokenBlock],
    predictor: &mut TokenPredictor,
    codec: &mut impl PredictionEncoder,
    input: &mut PreflateInput,
    effort: &mut Option<u64>,
) -> Result<()> {
    if !predictor.uses_offset_search() {
        return predict_blocks(blocks, predictor, codec, input);
    }
    predictor.set_auxiliary_effort(*effort);
    let result = predict_blocks(blocks, predictor, codec, input);
    *effort = predictor.auxiliary_effort_remaining();
    result
}

fn predict_blocks(
    blocks: &[DeflateTokenBlock],
    token_predictor: &mut TokenPredictor,
    encoder: &mut impl PredictionEncoder,
    input: &mut PreflateInput,
) -> Result<()> {
    if blocks.len() > MAX_BLOCKS_PER_CHUNK {
        return Err(PreflateError::new(
            ExitCode::InvalidPredictionData,
            "Block count exceeds per-chunk limit",
        ));
    }
    for i in 0..blocks.len() {
        token_predictor.predict_block(&blocks[i], encoder, input, i == blocks.len() - 1)?;
        // end of stream normally is the last block
        encoder.encode_correction_bool(
            CodecCorrection::EndOfChunk,
            i == blocks.len() - 1,
            input.remaining() == 0,
        );
    }
    assert!(input.remaining() == 0);
    Ok(())
}

#[cfg(test)]
fn decode_mispredictions(
    params: &TokenPredictorParameters,
    input: &mut PreflateInput,
    decoder: &mut impl crate::statistical_codec::PredictionDecoder,
) -> Result<(Vec<u8>, Vec<DeflateTokenBlock>)> {
    let mut deflate_writer: DeflateWriter = DeflateWriter::new();
    let mut predictor = TokenPredictor::new(&params);

    let output_blocks = recreate_blocks(&mut predictor, decoder, &mut deflate_writer, input)?;

    deflate_writer.flush();

    Ok((deflate_writer.detach_output(), output_blocks))
}

fn recreate_blocks<D: PredictionDecoder>(
    token_predictor: &mut TokenPredictor,
    decoder: &mut D,
    deflate_writer: &mut DeflateWriter,
    input: &mut PreflateInput,
) -> Result<Vec<DeflateTokenBlock>> {
    let mut output_blocks = Vec::new();
    loop {
        if output_blocks.len() == MAX_BLOCKS_PER_CHUNK {
            return Err(PreflateError::new(
                ExitCode::InvalidPredictionData,
                "Block count exceeds per-chunk limit",
            ));
        }
        let block = token_predictor.recreate_block(decoder, input)?;

        deflate_writer.encode_block(&block)?;

        output_blocks.push(block);

        // end of stream normally is the last block
        let last =
            decoder.decode_correction_bool(CodecCorrection::EndOfChunk, input.remaining() == 0)?;

        if last {
            if input.remaining() != 0 {
                return Err(PreflateError::new(
                    ExitCode::InvalidPredictionData,
                    "Chunk leaves plaintext unconsumed",
                ));
            }
            break;
        }
    }
    Ok(output_blocks)
}

/// decompresses a deflate stream and returns the plaintext and cabac_encoded data that can be used to reconstruct it
/// This version uses DebugWriter and DebugReader, which are slower but can be used to debug the cabac encoding errors.
#[cfg(test)]
fn decompress_deflate_stream_assert(
    compressed_data: &[u8],
    verify: bool,
) -> Result<(PreflateStreamChunkResult, PlainText)> {
    use crate::cabac::debug::{DebugReader, DebugWriter};
    use crate::deflate::deflate_reader::parse_deflate_whole;

    use crate::preflate_error::AddContext;

    let mut cabac_encoded = Vec::new();

    let mut cabac_encoder =
        PredictionEncoderCabac::new(DebugWriter::new(&mut cabac_encoded).unwrap());

    let (contents, plain_text) = parse_deflate_whole(compressed_data)?;

    let params = estimate_preflate_parameters(&contents, &plain_text).context()?;

    encode_mispredictions(&contents, &plain_text, &params, &mut cabac_encoder)?;
    assert_eq!(contents.compressed_size, compressed_data.len());
    cabac_encoder.finish();

    let reconstruction_data = ReconstructionData {
        parameters: params,
        corrections: cabac_encoded,
    }
    .write();

    if verify {
        let r = ReconstructionData::read(&reconstruction_data)?;

        let mut cabac_decoder =
            PredictionDecoderCabac::new(DebugReader::new(Cursor::new(&r.corrections)).unwrap())?;

        let params = r.parameters;
        let mut input = PreflateInput::new(&plain_text);
        let (recompressed, _recreated_blocks) =
            decode_mispredictions(&params, &mut input, &mut cabac_decoder)?;

        if recompressed[..] != compressed_data[..] {
            return Err(PreflateError::new(
                ExitCode::RoundtripMismatch,
                "recompressed data does not match original",
            ));
        }
    }

    Ok((
        PreflateStreamChunkResult {
            corrections: reconstruction_data,
            compressed_size: contents.compressed_size,
            parameters: Some(params),
            blocks: contents.blocks,
        },
        plain_text,
    ))
}

#[test]
fn verify_roundtrip_assert() {
    crate::init_logging();

    use crate::utils::read_file;

    let v = read_file("compressed_zlib_level1.deflate");

    let (r, plain_text) = decompress_deflate_stream_assert(&v, true).unwrap();
    let recompressed = recompress_deflate_stream_assert(&plain_text, &r.corrections).unwrap();
    assert!(v == recompressed);
}

#[test]
fn verify_roundtrip_zlib() {
    crate::init_logging();

    for i in 0..9 {
        verify_file(&format!("compressed_zlib_level{}.deflate", i));
    }
}

#[test]
fn verify_roundtrip_flate2() {
    crate::init_logging();

    for i in 0..9 {
        verify_file(&format!("compressed_flate2_level{}.deflate", i));
    }
}

#[test]
fn verify_roundtrip_libdeflate() {
    crate::init_logging();

    for i in 0..9 {
        verify_file(&format!("compressed_libdeflate_level{}.deflate", i));
    }
}

#[test]
fn reconstruction_data_version() {
    use crate::utils::read_file;

    let v = read_file("compressed_zlib_level1.deflate");
    let (r, plain_text) = preflate_whole_deflate_stream(&v, &PreflateConfig::default()).unwrap();
    assert_eq!(r.corrections[0], RECONSTRUCTION_DATA_VERSION);

    let parsed = ReconstructionData::read(&r.corrections).unwrap();

    // blobs written before the version byte existed are plain bitcode
    let unversioned = bitcode::encode(&parsed);
    let mut wrong_version = r.corrections.clone();
    wrong_version[0] = 0xff;

    for bad in [&unversioned[..], &wrong_version[..], &[]] {
        let e = recreate_whole_deflate_stream(plain_text.text(), bad).unwrap_err();
        assert_eq!(e.exit_code(), ExitCode::InvalidCompressedWrapper);
    }
}

/// Adobe PDF Library 25/26 emits libdeflate-style streams whose final token is a
/// length 3 match covering the last 3 bytes of the plaintext. Stock libdeflate never
/// matches in the last 4 bytes, but the libdeflate model's length 3 hash table can
/// still find this match (see `HashChain::min_lookup_bytes`).
#[test]
fn verify_roundtrip_adobe_tail3() {
    crate::init_logging();

    use crate::utils::read_file;
    let v = read_file("compressed_adobe_tail3.deflate");

    let (r, plain_text) = preflate_whole_deflate_stream(&v, &PreflateConfig::default()).unwrap();
    let recompressed = recreate_whole_deflate_stream(plain_text.text(), &r.corrections).unwrap();

    assert_eq!(r.compressed_size, v.len());
    assert!(v == recompressed);
}

#[cfg(test)]
fn verify_file(filename: &str) {
    use crate::utils::read_file;
    let v = read_file(filename);

    let (r, plain_text) = preflate_whole_deflate_stream(&v, &PreflateConfig::default()).unwrap();
    let recompressed = recreate_whole_deflate_stream(plain_text.text(), &r.corrections).unwrap();
    assert!(v == recompressed);
}

/// recompresses a deflate stream using the cabac_encoded data that was returned from decompress_deflate_stream
/// This version uses DebugWriter and DebugReader, which are slower and don't compress but can be used to debug the cabac encoding errors.
#[cfg(test)]
fn recompress_deflate_stream_assert(
    plain_text: &PlainText,
    prediction_corrections: &[u8],
) -> Result<Vec<u8>> {
    use crate::cabac::debug::DebugReader;

    let r = ReconstructionData::read(prediction_corrections)?;

    let mut cabac_decoder =
        PredictionDecoderCabac::new(DebugReader::new(Cursor::new(&r.corrections)).unwrap())?;

    let mut input = PreflateInput::new(plain_text);
    let (recompressed, _recreated_blocks) =
        decode_mispredictions(&r.parameters, &mut input, &mut cabac_decoder)?;
    Ok(recompressed)
}

#[cfg(test)]
fn analyze_compressed_data_fast(
    compressed_data: &[u8],
    header_crc32: Option<u32>,
    uncompressed_size: &mut u64,
) {
    use crate::{
        cabac_codec::{PredictionDecoderCabac, PredictionEncoderCabac},
        deflate::deflate_reader::parse_deflate_whole,
    };
    use std::io::Cursor;

    use crate::cabac::vp8::{VP8Reader, VP8Writer};

    let mut buffer = Vec::new();

    let mut cabac_encoder = PredictionEncoderCabac::new(VP8Writer::new(&mut buffer).unwrap());

    let (contents, plain_text) = parse_deflate_whole(compressed_data).unwrap();

    let params = estimate_preflate_parameters(&contents, &plain_text).unwrap();

    println!("params: {:?}", params);

    encode_mispredictions(&contents, &plain_text, &params, &mut cabac_encoder).unwrap();

    if let Some(crc) = header_crc32 {
        let result_crc = crc32fast::hash(&plain_text.text());
        assert_eq!(result_crc, crc);
    }

    assert_eq!(contents.compressed_size, compressed_data.len());

    cabac_encoder.finish();

    cabac_encoder.print();

    println!("buffer size: {}", buffer.len());

    let mut cabac_decoder =
        PredictionDecoderCabac::new(VP8Reader::new(Cursor::new(&buffer)).unwrap()).unwrap();

    let mut input = PreflateInput::new(&plain_text);

    let (recompressed, _recreated_blocks) =
        decode_mispredictions(&params, &mut input, &mut cabac_decoder).unwrap();

    assert!(recompressed[..] == compressed_data[..]);

    *uncompressed_size = plain_text.text().len() as u64;
}

#[cfg(test)]
fn analyze_compressed_data_verify(
    compressed_data: &[u8],
    header_crc32: Option<u32>,
    _deflate_info_dump_level: i32,
    uncompressed_size: &mut u64,
) {
    use crate::cabac::debug::{DebugReader, DebugWriter};
    use crate::{
        cabac_codec::{PredictionDecoderCabac, PredictionEncoderCabac},
        deflate::{deflate_reader::parse_deflate_whole, deflate_token::DeflateTokenBlockType},
        statistical_codec::{VerifyPredictionDecoder, VerifyPredictionEncoder},
        utils::assert_eq_array,
    };
    use std::io::Cursor;

    let mut buffer = Vec::new();

    let cabac_encoder = PredictionEncoderCabac::new(DebugWriter::new(&mut buffer).unwrap());
    let debug_encoder = VerifyPredictionEncoder::new();

    let mut combined_encoder = (debug_encoder, cabac_encoder);

    let (contents, plain_text) = parse_deflate_whole(compressed_data).unwrap();

    let params = estimate_preflate_parameters(&contents, &plain_text).unwrap();

    println!("params: {:?}", params);

    encode_mispredictions(&contents, &plain_text, &params, &mut combined_encoder).unwrap();

    assert_eq!(contents.compressed_size, compressed_data.len());

    combined_encoder.finish();

    combined_encoder.0.print();

    let actions = combined_encoder.0.actions();

    println!("buffer size: {}", buffer.len());

    let debug_decoder = VerifyPredictionDecoder::new(actions);
    let cabac_decoder =
        PredictionDecoderCabac::new(DebugReader::new(Cursor::new(&buffer)).unwrap()).unwrap();

    let mut combined_decoder = (debug_decoder, cabac_decoder);
    let mut input = PreflateInput::new(&plain_text);

    let (recompressed, recreated_blocks) =
        decode_mispredictions(&params, &mut input, &mut combined_decoder).unwrap();

    assert_eq!(contents.blocks.len(), recreated_blocks.len());
    contents
        .blocks
        .iter()
        .zip(recreated_blocks)
        .enumerate()
        .for_each(|(index, (a, b))| match (&a.block_type, &b.block_type) {
            (
                DeflateTokenBlockType::Stored { uncompressed: a },
                DeflateTokenBlockType::Stored { uncompressed: c },
            ) => {
                assert_eq!(a, c, "uncompressed data differs {index}");
            }
            (
                DeflateTokenBlockType::Huffman {
                    tokens: t1,
                    huffman_type: h1,
                },
                DeflateTokenBlockType::Huffman {
                    tokens: t2,
                    huffman_type: h2,
                },
            ) => {
                assert_eq_array(t1, t2);
                assert_eq!(h1, h2, "huffman type differs {index}");
            }
            _ => panic!("block type differs {index}"),
        });

    assert_eq!(
        recompressed.len(),
        compressed_data.len(),
        "re-compressed version should be same (length)"
    );
    assert!(
        &recompressed[..] == compressed_data,
        "re-compressed version should be same (content)"
    );

    let result_crc = crc32fast::hash(&plain_text.text());

    if let Some(crc) = header_crc32 {
        assert_eq!(crc, result_crc, "crc mismatch");
    }

    *uncompressed_size = plain_text.text().len() as u64;
}

#[cfg(test)]
fn do_analyze(crc: Option<u32>, compressed_data: &[u8]) {
    let mut uncompressed_size = 0;

    analyze_compressed_data_verify(compressed_data, crc, 1, &mut uncompressed_size);
    analyze_compressed_data_fast(compressed_data, crc, &mut uncompressed_size);
}

/// verify that levels 1-6 of zlib are compressed without any correction data
///
/// Future work: figure out why level 7 and above are not perfect
#[test]
fn verify_zlib_perfect_compression() {
    crate::init_logging();

    use crate::deflate::deflate_reader::parse_deflate_whole;
    use crate::utils::read_file;

    for i in 1..6 {
        println!("iteration {}", i);
        let compressed_data: &[u8] =
            &read_file(format!("compressed_zlib_level{i}.deflate").as_str());

        let compressed_data = compressed_data;

        let (contents, plain_text) = parse_deflate_whole(compressed_data).unwrap();

        let params = estimate_preflate_parameters(&contents, &plain_text).unwrap();

        println!("params: {:?}", params);

        // this "encoder" just asserts if anything gets passed to it
        let mut verify_encoder = crate::statistical_codec::AssertDefaultOnlyEncoder {};
        encode_mispredictions(&contents, &plain_text, &params, &mut verify_encoder).unwrap();

        println!("params buffer length {}", bitcode::encode(&params).len());
    }
}

#[test]
fn verify_longmatch() {
    crate::init_logging();

    use crate::utils::read_file;
    do_analyze(
        None,
        &read_file("compressed_flate2_level1_longmatch.deflate"),
    );
}

#[test]
fn verify_zlibng() {
    crate::init_logging();

    use crate::utils::read_file;

    do_analyze(None, &read_file("compressed_zlibng_level1.deflate"));
}

#[test]
fn verify_miniz() {
    crate::init_logging();

    use crate::utils::read_file;

    do_analyze(None, &read_file("compressed_minizoxide_level1.deflate"));
}

/// this is the deflate stream extracted out of the png file (minus the idat wrapper)
#[test]
fn verify_png_deflate() {
    crate::init_logging();

    use crate::utils::read_file;
    do_analyze(None, &read_file("treegdi.extract.deflate"));
}

#[cfg(test)]
pub fn analyze_compressed_data_verify_incremental(compressed_data: &[u8], config: &PreflateConfig) {
    use crate::{deflate::deflate_reader::parse_deflate_whole, utils::assert_eq_array};

    let (original_con, _) = parse_deflate_whole(compressed_data).unwrap();

    let mut start_offset = 0;
    let mut end_offset = compressed_data.len().min(100001);

    let mut stream = PreflateStreamProcessor::new(&config);

    let mut plain_text_offset = 0;

    let mut expanded_contents = Vec::new();
    while !stream.is_done() {
        let result = stream.decompress(&compressed_data[start_offset..end_offset]);
        match result {
            Ok(r) => {
                println!(
                    "chunk cmp_start={} cmp_size={} blocks={} pt_off={}({})",
                    start_offset,
                    r.compressed_size,
                    r.blocks.len(),
                    plain_text_offset,
                    stream.plain_text().len()
                );
                start_offset += r.compressed_size;
                end_offset = (start_offset + 10001).min(compressed_data.len());

                plain_text_offset += stream.plain_text().len();
                expanded_contents.push((r.corrections, stream.plain_text().text().to_vec()));

                stream.shrink_to_dictionary();
            }
            Err(e) => {
                if e.exit_code() == ExitCode::PredictionFailure {
                    println!(
                        "Prediction failure for {:?} not great, but some corner cases where the initial estimator isn't totaly right",
                        e
                    );
                    return;
                }
                assert_eq!(
                    e.exit_code(),
                    ExitCode::ShortRead,
                    "unexpected error {:?}",
                    e
                );
                end_offset = (end_offset + 10001).min(compressed_data.len());
            }
        }
    }

    // now reconstruct the data and make sure it is identical
    let mut recompressed = Vec::new();
    let mut reconstructed_blocks = Vec::new();

    let mut reconstruct = RecreateStreamProcessor::new();
    for i in 0..expanded_contents.len() {
        let (mut r, mut b) = reconstruct
            .recompress(
                &mut Cursor::new(&expanded_contents[i].1),
                &expanded_contents[i].0,
            )
            .unwrap();

        println!(
            "reconstruct block offset={} blocks={} pt={}",
            i,
            b.len(),
            expanded_contents[i].1.len()
        );

        recompressed.append(&mut r);
        reconstructed_blocks.append(&mut b);
    }

    //assert_eq!(original_con.blocks.len(), reconstructed_blocks.len());
    for i in 0..original_con.blocks.len() {
        println!("block {}", i);
        crate::utils::assert_block_eq(&original_con.blocks[i], &reconstructed_blocks[i]);
    }

    assert_eq_array(compressed_data, &recompressed);
}

#[test]
fn verify_plain_text_limit() {
    crate::init_logging();

    analyze_compressed_data_verify_incremental(
        &crate::utils::read_file("compressed_zlib_level3.deflate"),
        &PreflateConfig {
            plain_text_limit: 1 * 1024 * 1024,
            ..Default::default()
        },
    );
}

/// test partial reading reading
#[test]
fn verify_partial_blocks() {
    crate::init_logging();

    for i in 0..=9 {
        analyze_compressed_data_verify_incremental(
            &crate::utils::read_file(&format!("compressed_zlib_level{}.deflate", i)),
            &PreflateConfig::default(),
        );
    }
}

/// Replicates exactly what `scan_deflate::find_compressable_stream` does when it
/// encounters a gzip stream in a truncated 200 KiB content buffer:
///
/// 1. strip the 10-byte gzip header (and 8-byte footer) to obtain the raw DEFLATE body
/// 2. call `decompress` with only the first ~190 KB of that body (what fits in the
///    200 KiB content window after the header)
/// 3. assert the call returns `Ok` and `is_done() == false`  ← DeflateContinue requires this
/// 4. call `decompress` again with the remainder of the body, assert `is_done() == true`
/// 5. reconstruct the original DEFLATE bytes and assert roundtrip identity
#[test]
fn verify_decompress_partial_gzip_deflate_body_roundtrip() {
    crate::init_logging();

    // sample1.bin.gz: 263 972 bytes total; gzip header = 10 bytes, footer = 8 bytes
    // → raw DEFLATE body = 263 954 bytes
    let gzip = crate::utils::read_file("sample1.bin.gz");
    assert!(gzip.len() > 18, "gzip file too short");

    // Gzip header for this file has no extra flags, so it is exactly 10 bytes.
    let deflate_start: usize = 10;
    let deflate_end: usize = gzip.len() - 8;
    let deflate_body = &gzip[deflate_start..deflate_end];

    // Mimic what find_compressable_stream does: content buffer contains the first
    // 200 000 bytes of the gzip file, and the DEFLATE body starts at offset 10,
    // so the slice passed to decompress() is bytes [10..200000] = 199 990 bytes.
    let content_window: usize = 200_000 - deflate_start; // 199 990
    assert!(
        content_window < deflate_body.len(),
        "content window must truncate the DEFLATE body (window={content_window}, body={})",
        deflate_body.len()
    );

    let mut state = PreflateStreamProcessor::new(&PreflateConfig::default());

    // ── First call: truncated slice ──────────────────────────────────────────
    let r1 = state.decompress(&deflate_body[..content_window]);
    let r1 = match r1 {
        Ok(r) => r,
        Err(e) => panic!(
            "decompress on truncated DEFLATE body ({content_window} B of {} B) returned \
             Err({e:?}); expected Ok(partial) with is_done()=false",
            deflate_body.len()
        ),
    };
    assert!(
        !state.is_done(),
        "is_done() must be false after truncated first call; compressed_size={}",
        r1.compressed_size
    );
    assert!(
        r1.compressed_size > 0,
        "at least one block must have been consumed"
    );
    assert!(
        r1.compressed_size <= content_window,
        "compressed_size ({}) must not exceed the slice length ({content_window})",
        r1.compressed_size
    );
    println!(
        "first call: compressed_size={} / {content_window}  blocks={}",
        r1.compressed_size,
        r1.blocks.len()
    );

    let first_corrections = r1.corrections.clone();
    let first_plain_text = state.plain_text().text().to_vec();
    state.shrink_to_dictionary();

    // ── Second call: remainder ────────────────────────────────────────────────
    let offset = r1.compressed_size;
    let r2 = state.decompress(&deflate_body[offset..]);
    let r2 = match r2 {
        Ok(r) => r,
        Err(e) => panic!(
            "decompress on remainder ({} B) returned Err({e:?})",
            deflate_body.len() - offset
        ),
    };
    assert!(
        state.is_done(),
        "is_done() must be true after consuming the full body"
    );
    println!(
        "second call: compressed_size={}  blocks={}",
        r2.compressed_size,
        r2.blocks.len()
    );

    let second_corrections = r2.corrections.clone();
    let second_plain_text = state.plain_text().text().to_vec();

    // ── Roundtrip: reconstruct the original bytes ─────────────────────────────
    let mut reconstruct = RecreateStreamProcessor::new();
    let (mut recompressed, _) = reconstruct
        .recompress(
            &mut std::io::Cursor::new(&first_plain_text),
            &first_corrections,
        )
        .expect("recompress chunk 1 failed");

    let (mut rest, _) = reconstruct
        .recompress(
            &mut std::io::Cursor::new(&second_plain_text),
            &second_corrections,
        )
        .expect("recompress chunk 2 failed");

    recompressed.append(&mut rest);
    crate::utils::assert_eq_array(deflate_body, &recompressed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deflate::{
        deflate_reader::parse_deflate_whole,
        deflate_token::{BT_STATICHUFF, BT_STORED, DeflateHuffmanType, DeflateTokenBlockType},
    };
    use crate::hash_algorithm::HashAlgorithm;
    use std::io::BufReader;
    use std::panic::{AssertUnwindSafe, catch_unwind};

    fn empty_stream_parameters() -> TokenPredictorParameters {
        let (contents, plain_text) = parse_deflate_whole(&[1, 0, 0, 255, 255]).unwrap();
        estimate_preflate_parameters(&contents, &plain_text).unwrap()
    }

    #[test]
    fn effort_budget_stops_plaintext_expansion_before_analysis() {
        let mut stored = vec![1, 64, 0, 191, 255];
        stored.extend_from_slice(&[b'a'; 64]);
        let mut budget = Some(512 + 63);
        let error = PreflateStreamProcessor::new(&PreflateConfig::default())
            .decompress_with_effort(&stored, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), ExitCode::CompressionEffortLimit);
        let small_default = PreflateConfig {
            compression_effort_limit: Some(1),
            ..PreflateConfig::default()
        };
        let error = PreflateStreamProcessor::new(&small_default)
            .decompress(&stored)
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), ExitCode::CompressionEffortLimit);
        assert_eq!(
            PreflateStreamProcessor::new(&PreflateConfig::default())
                .decompress(&stored)
                .unwrap()
                .compressed_size,
            stored.len()
        );

        let deflate = crate::utils::read_file("compressed_zlib_level1.deflate");
        let mut budget = Some(512 + 64);
        let error = PreflateStreamProcessor::new(&PreflateConfig::default())
            .decompress_with_effort(&deflate, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), ExitCode::CompressionEffortLimit);

        let mut parser = DeflateParser::new(128 * 1024 * 1024);
        let mut remaining = Some(u64::MAX);
        parser.parse_with_effort(&deflate, &mut remaining).unwrap();
        let mut budget = Some(u64::MAX - remaining.unwrap());
        let error = PreflateStreamProcessor::new(&PreflateConfig::default())
            .decompress_with_effort(&deflate, &mut budget)
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), ExitCode::CompressionEffortLimit);
    }

    #[test]
    fn stored_blocks_obey_plaintext_limit_and_continue() {
        let compressed = [0, 2, 0, 253, 255, b'a', b'b', 1, 1, 0, 254, 255, b'c'];
        let config = PreflateConfig {
            plain_text_limit: 2,
            ..PreflateConfig::default()
        };
        let mut processor = PreflateStreamProcessor::new(&config);
        let first = processor.decompress(&compressed).unwrap();
        assert_eq!(processor.plain_text().text(), b"ab");
        assert_eq!(first.compressed_size, 7);
        let mut recreator = RecreateStreamProcessor::with_config(config);
        let (mut output, _) = recreator
            .recompress(
                &mut Cursor::new(processor.plain_text().text()),
                &first.corrections,
            )
            .unwrap();
        processor.shrink_to_dictionary();
        let second = processor
            .decompress(&compressed[first.compressed_size..])
            .unwrap();
        let (rest, _) = recreator
            .recompress(
                &mut Cursor::new(processor.plain_text().text()),
                &second.corrections,
            )
            .unwrap();
        output.extend(rest);
        assert_eq!(output, compressed);

        let error = preflate_whole_deflate_stream(
            &compressed,
            &PreflateConfig {
                plain_text_limit: 1,
                ..config
            },
        )
        .err()
        .unwrap();
        assert_eq!(error.exit_code(), ExitCode::PlainTextLimit);
    }

    #[test]
    fn reconstruction_limits_input_and_corrections() {
        let (chunk, _) = preflate_whole_deflate_stream(
            &[1, 2, 0, 253, 255, b'a', b'b'],
            &PreflateConfig::default(),
        )
        .unwrap();
        let config = PreflateConfig {
            plain_text_limit: 2,
            ..PreflateConfig::default()
        };
        assert!(
            RecreateStreamProcessor::with_config(config)
                .recompress(&mut Cursor::new(b"ab"), &chunk.corrections)
                .is_ok()
        );
        let mut reader = BufReader::with_capacity(1, Cursor::new(b"abc"));
        let mut recreator = RecreateStreamProcessor::with_config(config);
        let error = recreator
            .recompress(&mut reader, &chunk.corrections)
            .unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::PlainTextLimit);
        assert_eq!(recreator.plain_text.len(), 2);

        let mut reader = Cursor::new(b"ab");
        let error = RecreateStreamProcessor::with_config(PreflateConfig {
            correction_limit: chunk.corrections.len() - 1,
            ..config
        })
        .recompress(&mut reader, &chunk.corrections)
        .unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
        assert_eq!(reader.position(), 0);

        let data = ReconstructionData {
            parameters: empty_stream_parameters(),
            corrections: vec![0; 1024],
        }
        .write();
        assert!(data.len() < 1024);
        let error = RecreateStreamProcessor::with_config(PreflateConfig {
            correction_limit: data.len(),
            ..config
        })
        .recompress(&mut Cursor::new([]), &data)
        .unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
    }

    #[test]
    fn reconstruction_rejects_invalid_dictionary_parameters() {
        for (window_bits, hash_algorithm, max_token_count) in [
            (32, HashAlgorithm::None, 1),
            (
                15,
                HashAlgorithm::Zlib {
                    hash_mask: 32767,
                    hash_shift: 32,
                },
                1,
            ),
            (15, HashAlgorithm::None, 0),
        ] {
            let mut parameters = empty_stream_parameters();
            parameters.window_bits = window_bits;
            parameters.hash_algorithm = hash_algorithm;
            parameters.max_token_count = max_token_count;
            let corrections = ReconstructionData {
                parameters,
                corrections: Vec::new(),
            }
            .write();
            let error = recreate_whole_deflate_stream(&[], &corrections).unwrap_err();
            assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
        }
    }

    #[test]
    fn reconstruction_rejects_chain_depth_above_configured_limit() {
        let mut data = ReconstructionData::read(&empty_block_corrections(1)).unwrap();
        data.parameters.max_chain = 5;
        let corrections = data.write();
        let config = PreflateConfig {
            max_chain_length: 4,
            ..PreflateConfig::default()
        };
        let error = RecreateStreamProcessor::with_config(config)
            .recompress(&mut Cursor::new([]), &corrections)
            .unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);

        assert!(
            RecreateStreamProcessor::with_config(PreflateConfig {
                max_chain_length: 5,
                ..config
            })
            .recompress(&mut Cursor::new([]), &corrections)
            .is_ok()
        );
    }

    #[test]
    fn reconstruction_rejects_unconsumed_plaintext() {
        let parameters = empty_stream_parameters();
        let mut corrections = Vec::new();
        let mut encoder = PredictionEncoderCabac::new(VP8Writer::new(&mut corrections).unwrap());
        encoder.encode_correction(CodecCorrection::BlockTypeCorrection, 0);
        encoder.encode_correction_diff(CodecCorrection::UncompressBlockLenCorrection, 0, 65_535);
        encoder.encode_correction_bool(CodecCorrection::Last, true, false);
        encoder.encode_correction_bool(CodecCorrection::EndOfChunk, true, false);
        encoder.finish();
        let data = ReconstructionData {
            parameters,
            corrections,
        }
        .write();
        let error = recreate_whole_deflate_stream(b"unused", &data).unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
    }

    fn empty_block_corrections(count: usize) -> Vec<u8> {
        let parameters = empty_stream_parameters();
        let mut corrections = Vec::new();
        let mut encoder = PredictionEncoderCabac::new(VP8Writer::new(&mut corrections).unwrap());
        for i in 0..count {
            encoder.encode_correction(CodecCorrection::BlockTypeCorrection, 0);
            encoder.encode_correction_diff(
                CodecCorrection::UncompressBlockLenCorrection,
                0,
                65_535,
            );
            encoder.encode_correction_bool(CodecCorrection::Last, i == count - 1, true);
            encoder.encode_correction_bool(CodecCorrection::EndOfChunk, i == count - 1, true);
        }
        encoder.finish();
        ReconstructionData {
            parameters,
            corrections,
        }
        .write()
    }

    #[test]
    fn reconstruction_block_limit() {
        let mut recreator = RecreateStreamProcessor::new();
        let (output, blocks) = recreator
            .recompress(
                &mut Cursor::new([]),
                &empty_block_corrections(MAX_BLOCKS_PER_CHUNK),
            )
            .unwrap();
        assert_eq!(blocks.len(), MAX_BLOCKS_PER_CHUNK);
        assert_eq!(output.len(), MAX_BLOCKS_PER_CHUNK * 5);
        assert_eq!(&output[output.len() - 5..], &[1, 0, 0, 255, 255]);

        let error =
            recreate_whole_deflate_stream(&[], &empty_block_corrections(MAX_BLOCKS_PER_CHUNK + 1))
                .unwrap_err();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
    }

    #[test]
    fn analysis_block_limit_and_empty_block_roundtrip() {
        let mut compressed = [0, 0, 0, 255, 255].repeat(MAX_BLOCKS_PER_CHUNK);
        let last = compressed.len() - 5;
        compressed[last] = 1;
        let (chunk, plain_text) =
            preflate_whole_deflate_stream(&compressed, &PreflateConfig::default()).unwrap();
        let recreated =
            recreate_whole_deflate_stream(plain_text.text(), &chunk.corrections).unwrap();
        assert_eq!(compressed, recreated);

        compressed[last] = 0;
        compressed.extend_from_slice(&[1, 0, 0, 255, 255]);
        let error = preflate_whole_deflate_stream(&compressed, &PreflateConfig::default())
            .err()
            .unwrap();
        assert_eq!(error.exit_code(), ExitCode::InvalidPredictionData);
    }

    #[test]
    fn reconstruction_allows_empty_blocks_between_data_blocks() {
        let compressed = [
            0, 1, 0, 254, 255, b'a', 0, 0, 0, 255, 255, 1, 1, 0, 254, 255, b'b',
        ];
        let (chunk, plain_text) =
            preflate_whole_deflate_stream(&compressed, &PreflateConfig::default()).unwrap();
        assert_eq!(plain_text.text(), b"ab");
        assert_eq!(
            recreate_whole_deflate_stream(plain_text.text(), &chunk.corrections).unwrap(),
            compressed,
        );
    }

    #[test]
    fn reconstruction_token_capacity_is_bounded_by_plaintext() {
        let parameters = empty_stream_parameters();
        let mut corrections = Vec::new();
        let mut encoder = PredictionEncoderCabac::new(VP8Writer::new(&mut corrections).unwrap());
        encoder.encode_correction_diff(
            CodecCorrection::BlockTypeCorrection,
            BT_STATICHUFF,
            BT_STORED,
        );
        encoder.encode_correction(CodecCorrection::TokenCount, 1_000_001);
        encoder.encode_correction(CodecCorrection::Last, 0);
        encoder.encode_correction(CodecCorrection::EndOfChunk, 0);
        encoder.finish();

        let mut recreator = RecreateStreamProcessor::new();
        let (_, blocks) = recreator
            .recompress(
                &mut Cursor::new([]),
                &ReconstructionData {
                    parameters,
                    corrections,
                }
                .write(),
            )
            .unwrap();
        let DeflateTokenBlockType::Huffman {
            tokens,
            huffman_type: DeflateHuffmanType::Static,
        } = &blocks[0].block_type
        else {
            panic!("Expected a static Huffman block");
        };
        assert_eq!(tokens.capacity(), 0);
    }

    #[test]
    fn corrupted_cabac_corrections_do_not_panic() {
        let data = ReconstructionData::read(&empty_block_corrections(1)).unwrap();
        let config = PreflateConfig {
            max_chain_length: 8,
            plain_text_limit: 1024,
            correction_limit: 1024,
            ..PreflateConfig::default()
        };
        let check = |corrections| {
            let encoded = ReconstructionData {
                parameters: data.parameters,
                corrections,
            }
            .write();
            catch_unwind(AssertUnwindSafe(|| {
                RecreateStreamProcessor::with_config(config)
                    .recompress(&mut Cursor::new([]), &encoded)
            }))
        };

        for length in 0..data.corrections.len() {
            assert!(
                check(data.corrections[..length].to_vec()).is_ok(),
                "truncated CABAC data at byte {length} caused a panic"
            );
        }
        for index in 0..data.corrections.len() {
            for bit in 0..8 {
                let mut corrections = data.corrections.clone();
                corrections[index] ^= 1 << bit;
                assert!(
                    check(corrections).is_ok(),
                    "CABAC byte {index}, bit {bit} caused a panic"
                );
            }
        }
    }

    #[test]
    fn truncated_first_chunk_corrections_are_rejected() {
        let encoded = empty_block_corrections(1);
        assert!(recreate_whole_deflate_stream(&[], &encoded).is_ok());
        for length in 0..encoded.len() {
            assert!(
                recreate_whole_deflate_stream(&[], &encoded[..length]).is_err(),
                "accepted first-chunk corrections truncated to {length} bytes"
            );
        }
    }
}

#[test]
fn zlib_ng_offset_chain_roundtrip_preserves_search_limit() {
    let original = include_bytes!("../tests/data/zlib_ng_offset.deflate");
    let (result, plain) =
        preflate_whole_deflate_stream(original, &PreflateConfig::default()).unwrap();
    assert_eq!(plain.len(), 17480);
    assert_eq!(result.parameters.unwrap().max_chain, 4096);
    assert_eq!(result.corrections.len(), 33);
    assert_eq!(result.corrections[0], OFFSET_SEARCH_VERSION);
    let recreated = recreate_whole_deflate_stream(plain.text(), &result.corrections).unwrap();
    assert_eq!(recreated, original);
    let config = PreflateConfig {
        max_chain_length: 4095,
        ..PreflateConfig::default()
    };
    assert_eq!(
        preflate_whole_deflate_stream(original, &config)
            .err()
            .unwrap()
            .exit_code(),
        ExitCode::NoCompressionCandidates
    );
}

#[test]
fn legacy_offset_fixture_corrections_still_decode() {
    let raw = include_bytes!("../tests/data/zlib_ng_offset.deflate");
    let legacy = include_bytes!("../tests/data/zlib_ng_offset.legacy.corrections");
    assert_eq!(legacy[0], RECONSTRUCTION_DATA_VERSION);
    let (_, plain) = crate::deflate::deflate_reader::parse_deflate_whole(raw).unwrap();
    assert_eq!(
        recreate_whole_deflate_stream(plain.text(), legacy).unwrap(),
        raw
    );
}

#[test]
fn offset_search_version_rejects_incompatible_parameters() {
    let legacy = include_bytes!("../tests/data/zlib_ng_offset.legacy.corrections");
    let mut data = ReconstructionData::read(legacy).unwrap();
    data.parameters.hash_algorithm = crate::HashAlgorithm::None;
    assert_eq!(
        ReconstructionData::read(&data.write_with_mode(true))
            .err()
            .unwrap()
            .exit_code(),
        ExitCode::InvalidPredictionData
    );
}

#[test]
fn sparse_policy_fallback_roundtrips_with_existing_limits() {
    for raw in [
        &include_bytes!("../tests/data/zlib_ng_sparse_0.deflate")[..],
        &include_bytes!("../tests/data/zlib_ng_sparse_1.deflate")[..],
    ] {
        let (result, plain) =
            preflate_whole_deflate_stream(raw, &PreflateConfig::default()).unwrap();
        assert_eq!(result.corrections[0], OFFSET_SEARCH_VERSION);
        assert_eq!(result.corrections.len(), 33);
        assert_eq!(
            recreate_whole_deflate_stream(plain.text(), &result.corrections).unwrap(),
            raw
        );
        let limited = PreflateConfig {
            max_chain_length: 4095,
            ..Default::default()
        };
        assert_eq!(
            preflate_whole_deflate_stream(raw, &limited)
                .err()
                .unwrap()
                .exit_code(),
            ExitCode::NoCompressionCandidates
        );
    }
}

#[test]
fn offset_auxiliary_probes_are_charged_and_stop_before_overspending() {
    use crate::deflate::deflate_reader::parse_deflate_whole;
    let (contents, plain) =
        parse_deflate_whole(include_bytes!("../tests/data/zlib_ng_offset.deflate")).unwrap();
    let (params, mode) = estimate_preflate_parameters_with_mode(&contents, &plain).unwrap();
    assert!(mode);
    let run = |mut effort| {
        let mut bytes = Vec::new();
        let mut codec = PredictionEncoderCabac::new(VP8Writer::new(&mut bytes).unwrap());
        let mut predictor = TokenPredictor::new_with_mode(&params, mode);
        let mut input = PreflateInput::new(&plain);
        let result = predict_blocks_with_effort(
            &contents.blocks,
            &mut predictor,
            &mut codec,
            &mut input,
            &mut effort,
        );
        if result.is_ok() {
            codec.finish();
        }
        drop(codec);
        (result, effort, bytes)
    };
    let (unlimited, _, expected) = run(None);
    unlimited.unwrap();
    let (measured, remaining, bytes) = run(Some(1_000_000));
    measured.unwrap();
    let used = 1_000_000 - remaining.unwrap();
    assert!(used > 100); // includes real lazy/interior searches, not just a marker
    assert_eq!(bytes, expected);
    let (exact, remaining, bytes) = run(Some(used));
    exact.unwrap();
    assert_eq!(remaining, Some(0));
    assert_eq!(bytes, expected);
    let (short, remaining, _) = run(Some(used - 1));
    assert_eq!(
        short.unwrap_err().exit_code(),
        ExitCode::CompressionEffortLimit
    );
    assert_eq!(remaining, Some(0));
}

#[test]
fn offset_analysis_charges_cumulative_effort() {
    let raw = include_bytes!("../tests/data/zlib_ng_offset.deflate");
    let config = PreflateConfig {
        verify_compression: false,
        ..Default::default()
    };
    let mut ample = Some(1_000_000_000);
    let expected = PreflateStreamProcessor::new(&config)
        .decompress_with_effort(raw, &mut ample)
        .unwrap();
    let used = 1_000_000_000 - ample.unwrap();
    let mut exact = Some(used);
    let actual = PreflateStreamProcessor::new(&config)
        .decompress_with_effort(raw, &mut exact)
        .unwrap();
    assert_eq!(actual.corrections, expected.corrections);
    assert_eq!(exact, Some(0));
    let mut short = Some(used - 1);
    let error = PreflateStreamProcessor::new(&config)
        .decompress_with_effort(raw, &mut short)
        .err()
        .unwrap();
    assert_eq!(error.exit_code(), ExitCode::CompressionEffortLimit);
    assert_eq!(short, Some(0));
}

#[test]
fn offset_decoder_rejects_small_chain_budgets_and_survives_mutations() {
    let raw = include_bytes!("../tests/data/zlib_ng_offset.deflate");
    let (chunk, plain) = preflate_whole_deflate_stream(raw, &PreflateConfig::default()).unwrap();
    for max_chain in [0, 1, 4095, 4097] {
        let mut data = ReconstructionData::read(&chunk.corrections).unwrap();
        data.parameters.max_chain = max_chain;
        assert_eq!(
            ReconstructionData::read(&data.write_with_mode(true))
                .err()
                .unwrap()
                .exit_code(),
            ExitCode::InvalidPredictionData
        );
    }
    let check = |blob: &[u8]| {
        assert!(
            std::panic::catch_unwind(|| {
                let _ = recreate_whole_deflate_stream(plain.text(), blob);
            })
            .is_ok(),
            "offset decoder panicked"
        );
    };
    for window_bits in [0, 8, 9, 15, 16] {
        for nice_length in [0, 3, 258, 259] {
            let mut data = ReconstructionData::read(&chunk.corrections).unwrap();
            data.parameters.window_bits = window_bits;
            data.parameters.nice_length = nice_length;
            check(&data.write_with_mode(true));
        }
    }
    for length in 0..chunk.corrections.len() {
        check(&chunk.corrections[..length]);
    }
    let original = ReconstructionData::read(&chunk.corrections).unwrap();
    for index in 0..original.corrections.len() {
        for bit in 0..8 {
            let mut data = ReconstructionData::read(&chunk.corrections).unwrap();
            data.corrections[index] ^= 1 << bit;
            check(&data.write_with_mode(true));
        }
    }
}
