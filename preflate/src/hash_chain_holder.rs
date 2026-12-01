/*---------------------------------------------------------------------------------------------
 *  Copyright (c) Microsoft Corporation. All rights reserved.
 *  Licensed under the Apache License, Version 2.0. See LICENSE.txt in the project root for license information.
 *  This software incorporates material from third parties. See NOTICE.txt for details.
 *--------------------------------------------------------------------------------------------*/

use crate::bit_helper::DebugHash;
use crate::deflate::deflate_constants::{MAX_MATCH, MIN_LOOKAHEAD, MIN_MATCH};
use crate::deflate::deflate_token::DeflateTokenReference;
use crate::estimator::preflate_parameter_estimator::{PreflateStrategy, TokenPredictorParameters};
use crate::hash_algorithm::{
    Crc32cHash, HashAlgorithm, LibdeflateHash4Fast, MiniZHash, RandomVectorHash, ZlibNGHash,
    ZlibRotatingHash, ZlibRotatingHashFixed,
};
use crate::hash_chain::{HashChain, HashChainDefault, HashChainLibflate4, MAX_UPDATE_HASH_BATCH};
use crate::preflate_error::{ExitCode, Result, err_exit_code};
use crate::preflate_input::PreflateInput;

use std::{cell::Cell, cmp};

#[derive(Debug, Copy, Clone)]
#[allow(dead_code)]
pub enum MatchResult {
    Success(DeflateTokenReference),
    NoInput,
    NoMoreMatchesFound,
}

/// Factory function to create a new HashChainHolder based on the parameters and returns
/// a boxed trait object. The reason for this is that this lets the compiler inline hash
/// implementation.
pub fn new_hash_chain_holder(params: &TokenPredictorParameters) -> Box<dyn HashChainHolder> {
    match params.hash_algorithm {
        HashAlgorithm::None => Box::<()>::default(),

        // most common Zlib combo, optimize with fixed parameters
        HashAlgorithm::Zlib {
            hash_mask: 0x7fff,
            hash_shift: 5,
        } => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(ZlibRotatingHashFixed::<5, 0x7fff> {}),
        )),

        HashAlgorithm::Zlib {
            hash_mask,
            hash_shift,
        } => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(ZlibRotatingHash {
                hash_mask,
                hash_shift,
            }),
        )),

        HashAlgorithm::MiniZFast => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(MiniZHash {}),
        )),

        HashAlgorithm::Libdeflate4 => {
            Box::new(HashChainHolderImpl::new(params, HashChainLibflate4::new()))
        }

        HashAlgorithm::Libdeflate4Fast => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(LibdeflateHash4Fast {}),
        )),

        HashAlgorithm::ZlibNG => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(ZlibNGHash {}),
        )),

        HashAlgorithm::RandomVector => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(RandomVectorHash {}),
        )),

        HashAlgorithm::Crc32cHash => Box::new(HashChainHolderImpl::new(
            params,
            HashChainDefault::new(Crc32cHash {}),
        )),
    }
}

pub fn new_hash_chain_holder_with_mode(
    params: &TokenPredictorParameters,
    offset_search: bool,
) -> Box<dyn HashChainHolder> {
    if !offset_search {
        return new_hash_chain_holder(params);
    }
    let mut holder = HashChainHolderImpl::new(
        params,
        HashChainDefault::new(ZlibRotatingHashFixed::<5, 0x7fff> {}),
    );
    holder.offset_search = true;
    Box::new(holder)
}

/// trait that is not dependent on the HashImplementation so it can
/// be used in a concrete boxed type by the TokenPredictor
pub trait HashChainHolder {
    fn set_auxiliary_effort(&self, _effort: Option<u64>) {}
    fn auxiliary_effort_remaining(&self) -> Option<u64> {
        None
    }
    fn auxiliary_effort_exhausted(&self) -> bool {
        false
    }

    /// updates the hash dictionary for a given length of matches.
    ///
    /// If this is a literal, then the update policy is to add all the bytes to the dictionary.
    fn update_hash(&mut self, length: u32, input: &PreflateInput);

    /// searches the hash chain for a given match, returns the longest result found if any
    ///
    /// prev_len is the length of the previous match. We won't match anything shorter than that.
    /// max_depth is the maximum number of hops we will take in the hash chain
    fn match_token_0(&self, prev_len: u32, max_depth: u32, input: &PreflateInput) -> MatchResult;

    /// searches the hash chain for a given match, returns the longest result found if any.
    ///
    /// This is the lazy matching, so it starts at offset 1
    ///
    /// prev_len is the length of the previous match. We won't match anything shorter than that.
    /// max_depth is the maximum number of hops we will take in the hash chain
    fn match_token_1(&self, prev_len: u32, max_depth: u32, input: &PreflateInput) -> MatchResult;

    /// Tries to find the match by continuing on the hash chain, returns how many hops we went
    /// or none if it wasn't found
    fn calculate_hops(
        &self,
        target_reference: &DeflateTokenReference,
        input: &PreflateInput,
    ) -> Result<u32>;

    /// Does the inverse of calculate_hops, where we start from the predicted token and
    /// get the new distance based on the number of hops
    fn hop_match(&self, len: u32, hops: u32, input: &PreflateInput) -> Result<u32>;

    /// when we continue compression on a block, we won't have added the last
    /// n - 1 hashes to the dictionary. Add them here.
    fn add_missing_previous_hash(&mut self, input: &PreflateInput);

    /// debugging function to verify that the hash chain is correct
    #[allow(dead_code)]
    fn verify_hash(&self, _dist: Option<DeflateTokenReference>);

    fn checksum(&self, checksum: &mut DebugHash);
}

/// empty implementation of HashChainHolder if there is no dictionary
/// being used (for example the file is stored or huffman only encoded)
impl HashChainHolder for () {
    fn update_hash(&mut self, _length: u32, _input: &PreflateInput) {}

    fn match_token_0(
        &self,
        _prev_len: u32,
        _max_depth: u32,
        _input: &PreflateInput,
    ) -> MatchResult {
        MatchResult::NoMoreMatchesFound
    }

    fn match_token_1(
        &self,
        _prev_len: u32,
        _max_depth: u32,
        _input: &PreflateInput,
    ) -> MatchResult {
        MatchResult::NoMoreMatchesFound
    }

    fn calculate_hops(
        &self,
        _target_reference: &DeflateTokenReference,
        _input: &PreflateInput,
    ) -> Result<u32> {
        unimplemented!()
    }

    fn hop_match(&self, _len: u32, _hops: u32, _input: &PreflateInput) -> Result<u32> {
        err_exit_code(
            ExitCode::InvalidPredictionData,
            "Reference correction requires a dictionary",
        )
    }

    fn add_missing_previous_hash(&mut self, _input: &PreflateInput) {}

    fn verify_hash(&self, _dist: Option<DeflateTokenReference>) {}

    fn checksum(&self, _checksum: &mut DebugHash) {}
}

/// implemenation of HashChainHolder depends type of hash implemenatation
struct HashChainHolderImpl<H: HashChain> {
    hash: H,
    params: TokenPredictorParameters,
    window_bytes: u32,
    offset_search: bool,
    auxiliary_effort: Cell<Option<u64>>,
    auxiliary_exhausted: Cell<bool>,
}

impl<H: HashChain + 'static> HashChainHolder for HashChainHolderImpl<H> {
    fn set_auxiliary_effort(&self, effort: Option<u64>) {
        self.auxiliary_effort.set(effort);
        self.auxiliary_exhausted.set(false);
    }
    fn auxiliary_effort_remaining(&self) -> Option<u64> {
        self.auxiliary_effort.get()
    }
    fn auxiliary_effort_exhausted(&self) -> bool {
        self.auxiliary_exhausted.get()
    }

    fn update_hash(&mut self, length: u32, input: &PreflateInput) {
        debug_assert!(length <= MAX_UPDATE_HASH_BATCH);

        self.params.add_policy.update_hash(
            input.cur_chars(0),
            input.pos(),
            length,
            |input, pos, length| {
                self.hash.update_hash(input, pos, length);
            },
        );
    }

    fn match_token_0(&self, prev_len: u32, max_depth: u32, input: &PreflateInput) -> MatchResult {
        self.match_token_offset::<0>(prev_len, max_depth, input)
    }

    fn match_token_1(&self, prev_len: u32, max_depth: u32, input: &PreflateInput) -> MatchResult {
        self.match_token_offset::<1>(prev_len, max_depth, input)
    }

    /// Tries to find the match by continuing on the hash chain, returns how many hops we went
    /// or none if it wasn't found
    fn calculate_hops(
        &self,
        target_reference: &DeflateTokenReference,
        input: &PreflateInput,
    ) -> Result<u32> {
        let max_len = std::cmp::min(input.remaining(), MAX_MATCH);

        if max_len < target_reference.len() {
            return err_exit_code(ExitCode::InvalidDeflate, "max_len < target_reference.len()");
        }
        if max_len < H::get_num_hash_bytes() as u32 {
            return err_exit_code(ExitCode::MatchNotFound, "Not enough input for hash lookup");
        }

        if max_len < H::min_lookup_bytes() as u32 {
            return err_exit_code(ExitCode::MatchNotFound, "too few bytes left to hash");
        }

        let max_chain_org = 0xffff; // max hash chain length
        let mut max_chain = max_chain_org; // max hash chain length
        let best_len = target_reference.len();
        let mut hops = 0;

        let cur_max_dist = std::cmp::min(input.bytes_before(), self.window_bytes);

        for dist in self.hash.iterate::<0>(input) {
            if dist > cur_max_dist {
                break;
            }

            let match_pos = input.cur_chars(-(dist as i32));
            let match_length = prefix_compare(match_pos, input.cur_chars(0), best_len);

            if match_length >= 3 && match_length >= best_len {
                hops += 1;
            }

            if dist >= target_reference.dist() {
                if dist == target_reference.dist() {
                    return Ok(hops);
                } else {
                    break;
                }
            }

            if max_chain <= 1 {
                break;
            }

            max_chain -= 1;
        }
        err_exit_code(ExitCode::MatchNotFound, "no match found")
    }

    /// Does the inverse of calculate_hops, where we start from the predicted token and
    /// get the new distance based on the number of hops
    fn hop_match(&self, len: u32, hops: u32, input: &PreflateInput) -> Result<u32> {
        let max_len = std::cmp::min(input.remaining(), MAX_MATCH);
        if max_len < len {
            return err_exit_code(ExitCode::RecompressFailed, "not enough data left to match");
        }
        if max_len < H::get_num_hash_bytes() as u32 {
            return err_exit_code(
                ExitCode::RecompressFailed,
                "Not enough input for hash lookup",
            );
        }

        if max_len < H::min_lookup_bytes() as u32 {
            return err_exit_code(ExitCode::RecompressFailed, "too few bytes left to hash");
        }

        let cur_max_dist = std::cmp::min(input.bytes_before(), self.window_bytes);
        let mut current_hop = 0;

        for dist in self.hash.iterate::<0>(input) {
            if dist > cur_max_dist {
                break;
            }

            let match_length =
                prefix_compare(input.cur_chars(-(dist as i32)), input.cur_chars(0), len);

            if match_length >= 3 && match_length >= len {
                current_hop += 1;
                if current_hop == hops {
                    return Ok(dist);
                }
            }
        }

        err_exit_code(ExitCode::RecompressFailed, "no match found")
    }

    /// adds the hashes that couldn't be added because we were at the boundary.
    fn add_missing_previous_hash(&mut self, input: &PreflateInput) {
        let length = (H::get_num_hash_bytes() as u32 - 1).min(input.available_history());
        if length == 0 {
            return;
        }

        self.hash.update_hash(
            input.cur_chars(-(length as i32)),
            input.pos() - length,
            length,
        );
    }

    /// debugging function to verify that the hash chain is correct
    #[allow(dead_code)]
    fn verify_hash(&self, _dist: Option<DeflateTokenReference>) {
        //self.hash.verify_hash(dist, &self.input);
    }

    #[allow(dead_code)]
    fn checksum(&self, checksum: &mut DebugHash) {
        self.hash.checksum(checksum);
    }
}

// Read the two bytes starting at pos and interpret them as an u16.
#[inline(always)]
fn read_u16_le(slice: &[u8], pos: usize) -> u16 {
    // The compiler is smart enough to optimize this into an unaligned load.
    u16::from_le_bytes((&slice[pos..pos + 2]).try_into().unwrap())
}

// Read the two bytes starting at pos and interpret them as an u32.
#[inline(always)]
fn read_u32_le(slice: &[u8], pos: usize) -> u32 {
    // The compiler is smart enough to optimize this into an unaligned load.
    u32::from_le_bytes((&slice[pos..pos + 4]).try_into().unwrap())
}

impl<H: HashChain> HashChainHolderImpl<H> {
    pub fn new(params: &TokenPredictorParameters, hash: H) -> Self {
        Self {
            hash,
            window_bytes: 1 << params.window_bits,
            offset_search: false,
            auxiliary_effort: Cell::new(None),
            auxiliary_exhausted: Cell::new(false),
            params: *params,
        }
    }

    // Charge before performing each interior-chain probe. This is additional
    // to the ordinary chain work charged by the stream processor.
    fn charge_auxiliary_probe(&self) -> bool {
        if let Some(remaining) = self.auxiliary_effort.get() {
            if remaining == 0 {
                self.auxiliary_exhausted.set(true);
                return false;
            }
            self.auxiliary_effort.set(Some(remaining - 1));
        }
        true
    }

    // Rust adaptation of zlib-ng 2.3.3 match_tpl.h (LONGEST_MATCH_SLOW).
    // Copyright (C) 1995-2024 Jean-loup Gailly and Mark Adler;
    // portions Copyright (C) 2014-2021 Konstantin Nosov.
    // Altered implementation: absolute positions and bounds-checked slices.
    // See ../ZLIB_NG_LICENSE.txt for the zlib license.
    /// zlib-ng's slow search switches to the most distant interior hash chain.
    /// Positions are absolute; dictionary access supplies the virtual lazy byte.
    fn match_offset_chains<const OFFSET: u32>(
        &self,
        prev_len: u32,
        max_depth: u32,
        input: &PreflateInput,
    ) -> MatchResult {
        let start = input.pos() + OFFSET;
        let max_len = (input.total_length() - start).min(MAX_MATCH);
        if max_len < 3 || max_len <= prev_len || max_depth == 0 {
            return MatchResult::NoMoreMatchesFound;
        }
        let lazy = OFFSET == 1;
        let limit = start.saturating_sub(self.window_bytes - MIN_LOOKAHEAD);
        let mut current = self.hash.offset_head(input, OFFSET, lazy);
        let mut offset = 0;
        let mut best = prev_len.max(2);
        let mut distance = 0;
        let mut budget = max_depth;
        if best >= 3 {
            for i in 1..=best - 2 {
                if !self.charge_auxiliary_probe() {
                    return MatchResult::NoMoreMatchesFound;
                }
                let head = self.hash.offset_head(input, OFFSET + i, lazy);
                if head < current {
                    current = head;
                    offset = i;
                }
            }
        }
        // Each ordinary chain step consumes budget. Interior switching after an
        // improvement is bounded by strictly increasing match length (<=258).
        let mut first = best < 3;
        while current > 0
            && current < start
            && budget > 0
            && (current > limit + offset || (first && current == limit))
        {
            first = false;
            let match_start = current - offset;
            let dist = start - match_start;
            if dist > input.bytes_before() + OFFSET {
                break;
            }
            let length = prefix_compare(
                input.cur_chars(OFFSET as i32),
                input.cur_chars(OFFSET as i32 - dist as i32),
                max_len,
            );
            if length > best {
                best = length;
                distance = dist;
                if best >= self.params.nice_length.min(max_len) {
                    break;
                }
                if best > 3 && match_start + best < start {
                    let mut next = match_start;
                    offset = 0;
                    for i in 0..=best - 3 {
                        if !self.charge_auxiliary_probe() {
                            return MatchResult::NoMoreMatchesFound;
                        }
                        let p = self.hash.offset_prev(input, match_start + i, lazy);
                        if p < next {
                            if p <= limit + i {
                                return MatchResult::Success(DeflateTokenReference::new(
                                    best, distance,
                                ));
                            }
                            next = p;
                            offset = i;
                        }
                    }
                    current = next;
                    let i = best - 4;
                    if !self.charge_auxiliary_probe() {
                        return MatchResult::NoMoreMatchesFound;
                    }
                    let head = self.hash.offset_head(input, OFFSET + i, lazy);
                    if head < current {
                        current = head;
                        offset = i;
                    }
                    continue;
                }
            }
            budget -= 1;
            current = self.hash.offset_prev(input, current, lazy);
        }
        if distance == 0 {
            MatchResult::NoMoreMatchesFound
        } else {
            MatchResult::Success(DeflateTokenReference::new(best, distance))
        }
    }

    #[inline]
    fn match_token_offset<const OFFSET: u32>(
        &self,
        prev_len: u32,
        max_depth: u32,
        input: &PreflateInput,
    ) -> MatchResult {
        if self.offset_search {
            return self.match_offset_chains::<OFFSET>(prev_len, max_depth, input);
        }
        let start_pos = input.pos() + OFFSET;
        let max_len = std::cmp::min(input.total_length() - start_pos, MAX_MATCH);
        if max_len
            < std::cmp::max(
                prev_len + 1,
                std::cmp::max(H::min_lookup_bytes() as u32, MIN_MATCH),
            )
        {
            return MatchResult::NoInput;
        }

        let hist_to_start = input.bytes_before() + OFFSET;
        let max_dist_to_start = hist_to_start
            - if self.params.matches_to_start_detected {
                0
            } else {
                1
            };

        let cur_max_dist_hop0;
        let cur_max_dist_hop1_plus;
        if self.params.very_far_matches_detected {
            cur_max_dist_hop0 = cmp::min(max_dist_to_start, self.window_bytes);
            cur_max_dist_hop1_plus = cur_max_dist_hop0;
        } else {
            match self.params.strategy {
                PreflateStrategy::HuffOnly | PreflateStrategy::Store => {
                    return MatchResult::NoMoreMatchesFound;
                }
                PreflateStrategy::RleOnly => {
                    cur_max_dist_hop0 = 1;
                    cur_max_dist_hop1_plus = 1;
                }
                _ => {
                    let max_dist: u32 = self.window_bytes - MIN_LOOKAHEAD + 1;
                    cur_max_dist_hop0 = cmp::min(max_dist_to_start, max_dist);
                    cur_max_dist_hop1_plus = cmp::min(max_dist_to_start, max_dist - 1);
                }
            }
        }

        let nice_length = std::cmp::min(self.params.nice_length, max_len);

        let best_len = prev_len.max(1);

        let iter = self.hash.iterate::<OFFSET>(input);

        match_less3::<OFFSET>(
            input,
            max_len,
            cur_max_dist_hop0,
            cur_max_dist_hop1_plus,
            nice_length,
            max_depth,
            best_len,
            iter,
        )
    }
}

/// searches for a match that is at least 3 bytes long
#[inline]
fn match_less3<const OFFSET: u32>(
    input: &PreflateInput<'_>,
    max_len: u32,
    cur_max_dist_hop0: u32,
    cur_max_dist_hop1_plus: u32,
    nice_length: u32,
    mut max_chain: u32,
    best_len: u32,
    mut iter: impl Iterator<Item = u32>,
) -> MatchResult {
    if max_chain == 0 {
        return MatchResult::NoMoreMatchesFound;
    }

    let input_chars = input.cur_chars(OFFSET as i32);

    // look at last two characters of best length so far
    let c0 = read_u16_le(input_chars, (best_len - 1) as usize);

    let mut best = MatchResult::NoMoreMatchesFound;
    let mut max_dist = cur_max_dist_hop0;

    while let Some(dist) = iter.next() {
        if dist > max_dist {
            break;
        }

        max_dist = cur_max_dist_hop1_plus;

        let match_start = input.cur_chars(OFFSET as i32 - dist as i32);

        if read_u16_le(match_start, (best_len - 1) as usize) == c0 {
            let match_length = prefix_compare(match_start, input_chars, max_len);

            if match_length >= 3 && match_length > best_len {
                best = MatchResult::Success(DeflateTokenReference::new(match_length, dist));

                if match_length >= nice_length || match_length == max_len {
                    break;
                }

                max_chain -= 1;
                if max_chain == 0 {
                    break;
                }

                match_4::<OFFSET>(
                    input,
                    max_len,
                    max_dist,
                    nice_length,
                    max_chain,
                    match_length,
                    iter,
                    &mut best,
                );
                return best;
            }
        }

        max_chain -= 1;

        if max_chain == 0 {
            break;
        }
    }
    best
}

/// Once we know that we have a least a 3 byte match, we can be faster by comparing 4 bytes at a time
#[inline]
fn match_4<const OFFSET: u32>(
    input: &PreflateInput<'_>,
    max_len: u32,
    max_dist: u32,
    nice_length: u32,
    mut max_chain: u32,
    mut best_len: u32,
    mut iter: impl Iterator<Item = u32>,
    best: &mut MatchResult,
) {
    let input_chars = input.cur_chars(OFFSET as i32);

    // look at last 3 characters of best length so far + 1 because we want to improve the match
    let mut c0 = read_u32_le(input_chars, (best_len - 3) as usize);

    while let Some(dist) = iter.next() {
        if dist > max_dist {
            break;
        }

        let match_start = input.cur_chars(OFFSET as i32 - dist as i32);

        if read_u32_le(match_start, (best_len - 3) as usize) == c0 {
            let match_length = prefix_compare(match_start, input_chars, max_len);

            if match_length > best_len {
                *best = MatchResult::Success(DeflateTokenReference::new(match_length, dist));

                if match_length >= nice_length || match_length == max_len {
                    break;
                }

                best_len = match_length;

                c0 = read_u32_le(input_chars, (best_len - 3) as usize);
            }
        }

        max_chain -= 1;

        if max_chain == 0 {
            break;
        }
    }
}

#[inline(always)]
fn prefix_compare(s1: &[u8], s2: &[u8], max_len: u32) -> u32 {
    if max_len == 258 {
        prefix_compare_fast(s1, s2)
    } else {
        prefix_cmp_odd_size(max_len, s1, s2)
    }
}

#[inline(always)]
fn prefix_compare_fast(s1: &[u8], s2: &[u8]) -> u32 {
    assert!(s1.len() >= 258 && s2.len() >= 258);
    for i in 0..32 {
        let c = comp_8_bytes(
            &s1[(i * 8) as usize..(i * 8 + 8) as usize],
            &s2[(i * 8) as usize..(i * 8 + 8) as usize],
        );
        if c != 0 {
            return calc_diff(c) + (i * 8);
        }
    }
    if s1[256] != s2[256] {
        return 256;
    }
    if s1[257] != s2[257] {
        return 257;
    }
    return 258;
}

#[inline(never)]
fn prefix_cmp_odd_size(max_len: u32, s1: &[u8], s2: &[u8]) -> u32 {
    assert!(
        max_len >= 3 && s1.len() >= max_len as usize && s2.len() >= max_len as usize,
        "maxlen:{}, s1:{}, s2:{}",
        max_len,
        s1.len(),
        s2.len()
    );

    if read_u16_le(s1, 0) != read_u16_le(s2, 0) {
        return 0;
    }

    let mut match_len = 2;
    // Initialize with the length of the fixed prefix
    for i in 2..max_len {
        if s1[i as usize] != s2[i as usize] {
            break;
        }
        match_len = i + 1;
    }

    match_len
}

fn comp_8_bytes(s1: &[u8], s2: &[u8]) -> u64 {
    let a = u64::from_le_bytes(s1[0..8].try_into().unwrap());
    let b = u64::from_le_bytes(s2[0..8].try_into().unwrap());
    a ^ b
}

fn calc_diff(diff: u64) -> u32 {
    if diff != 0 {
        return diff.trailing_zeros() / 8;
    }
    return 8;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deflate::deflate_reader::parse_deflate_whole;
    use crate::estimator::preflate_parameter_estimator::estimate_preflate_parameters;
    use crate::preflate_input::PlainText;

    #[test]
    fn short_prefix_adds_available_hashes() {
        let (contents, fixture_text) = parse_deflate_whole(&[1, 0, 0, 255, 255]).unwrap();
        let mut params = estimate_preflate_parameters(&contents, &fixture_text).unwrap();
        params.window_bits = 15;
        params.hash_algorithm = HashAlgorithm::Libdeflate4Fast;

        for prefix in [b"".as_slice(), b"a", b"aa"] {
            let mut text = PlainText::new_with_data(prefix.to_vec());
            text.shrink_to_dictionary();
            text.append(b"aaaa");
            let input = PreflateInput::new(&text);
            let mut holder =
                HashChainHolderImpl::new(&params, HashChainDefault::new(LibdeflateHash4Fast {}));

            holder.add_missing_previous_hash(&input);
            if !prefix.is_empty() {
                assert_eq!(
                    holder
                        .calculate_hops(&DeflateTokenReference::new(3, 1), &input)
                        .unwrap(),
                    1
                );
            }
        }
    }

    #[test]
    fn zero_depth_does_not_walk_hash_chain() {
        let plain_text = PlainText::new_with_data(b"aaab".to_vec());
        let mut input = PreflateInput::new(&plain_text);
        input.advance(1);

        assert!(matches!(
            match_less3::<0>(&input, 3, 1, 1, 3, 0, 1, std::iter::once(1)),
            MatchResult::NoMoreMatchesFound
        ));
    }

    #[test]
    fn missing_dictionary_match_returns_error_instead_of_panicking() {
        let (contents, plain_text) = parse_deflate_whole(&[1, 0, 0, 255, 255]).unwrap();
        let params = estimate_preflate_parameters(&contents, &plain_text).unwrap();
        let text = PlainText::new_with_data(b"aaaa".to_vec());
        let mut input = PreflateInput::new(&text);
        input.advance(1);
        let reference = DeflateTokenReference::new(3, 1);

        let normal = HashChainHolderImpl::new(&params, HashChainDefault::new(MiniZHash {}));
        assert_eq!(
            normal
                .calculate_hops(&reference, &input)
                .unwrap_err()
                .exit_code(),
            ExitCode::MatchNotFound
        );

        let libdeflate = HashChainHolderImpl::new(&params, HashChainLibflate4::new());
        assert_eq!(
            libdeflate
                .calculate_hops(&reference, &input)
                .unwrap_err()
                .exit_code(),
            ExitCode::MatchNotFound
        );
        assert_eq!(
            libdeflate.hop_match(3, 1, &input).unwrap_err().exit_code(),
            ExitCode::RecompressFailed
        );
    }
}

#[test]
fn offset_search_accepts_initial_match_at_distance_limit() {
    use crate::deflate::deflate_reader::parse_deflate_whole;
    use crate::estimator::preflate_parameter_estimator::estimate_preflate_parameters;
    use crate::preflate_input::PlainText;
    let (parsed, fixture) =
        parse_deflate_whole(include_bytes!("../tests/data/zlib_ng_offset.deflate")).unwrap();
    let params = estimate_preflate_parameters(&parsed, &fixture).unwrap();
    for distance in [32506, 32507] {
        let start = distance + 1;
        let mut data = vec![0; start as usize + 6];
        data[1..4].copy_from_slice(b"abc");
        data[start as usize..start as usize + 6].copy_from_slice(b"abcXYZ");
        let plain = PlainText::new_with_data(data);
        let mut input = PreflateInput::new(&plain);
        let mut holder = new_hash_chain_holder_with_mode(&params, true);
        while input.pos() < start {
            let n = (start - input.pos()).min(256);
            holder.update_hash(n, &input);
            input.advance(n);
        }
        let result = holder.match_token_0(0, 4096, &input);
        if distance == 32506 {
            match result {
                MatchResult::Success(r) => {
                    assert_eq!(r.len(), 3);
                    assert_eq!(r.dist(), distance);
                }
                other => panic!("missed boundary match: {other:?}"),
            }
        } else {
            assert!(matches!(result, MatchResult::NoMoreMatchesFound));
        }
    }
}
