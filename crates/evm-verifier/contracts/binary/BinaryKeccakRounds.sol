// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BinaryExtension as E} from "./BinaryExtension.sol";
import {BinaryGrandProduct as G} from "./BinaryGrandProduct.sol";
import {BinaryKeccakWeights as W} from "./BinaryKeccakWeights.sol";
import {BinaryTerminalProfile as P} from "imt-binary-profile/BinaryTerminalProfile.sol";
import {BinaryTerminalTranscript as T} from "./BinaryTerminalTranscript.sol";

/// leanVM's round GKR for two 12-round segments of each committed Keccak-f[1600] permutation.
contract BinaryKeccakRounds {
    error ProductMismatch(uint256 step);
    error LayerMismatch(uint256 step);
    error OutputMismatch();
    error InputMismatch();

    bytes internal constant EMBED =
        hex"0b020a0c0a0e0e060c0e040c08000606000f00000d0906040d07050f0c07080105090e04070c0e020c0e040c0c07030a0c07040705010b05070901030f050708000f0b02030d040809000f010c07080104070407050100070001010204070108";
    bytes internal constant PROJECT =
        hex"010f09070907010f00010f00010f0000000f0e0a0b090201090a09050a090d00000f04030c0b0d0b060e0507050c0a00000f070d050c0c0b0e06020301000800000f0a090e050702030c040e070d0b00000f030e020e0c0406070d030f0a0f00000f0d0407020e0a07060d0b09080400000f090709070a09050908040c0b0600000f0e0a0b09000f08000f08000f0800000f04030c0b090804050c0a0d040600000f070d050c060d0307020b0a06050000070201060506050703010100000404";
    bytes internal constant RC =
        hex"00000000000000010000000000008082800000000000808a8000000080008000000000000000808b000000008000000180000000800080818000000000008009000000000000008a00000000000000880000000080008009000000008000000a000000008000808b800000000000008b8000000000008089800000000000800380000000000080028000000000000080000000000000800a800000008000000a8000000080008081800000000000808000000000800000018000000080008008";

    struct Claim {
        uint256 value;
        uint256[] mu;
        uint256[] point;
        uint256[] bitPoint;
        uint256[] bitWeights;
        uint256[25] permuted;
    }

    struct Frame {
        uint256 scalar;
        uint256 hash;
        uint256 segment;
        uint256 committed;
        uint256[] outputLanes;
    }

    // Sixteen linear forms over binary coefficients, with four coefficients per lookup.
    function forms(uint256[] memory v, bytes memory selectors) private pure returns (uint256[] memory result) {
        result = new uint256[](16);
        uint256[16] memory tab;
        assembly ("memory-safe") {
            let dst := add(result, 32)
            let src := add(v, 32)
            let p := add(selectors, 32)
            let end := add(p, mload(selectors))
            for {} lt(p, end) {
                p := add(p, 16)
                src := add(src, 128)
            } {
                for { let i := 1 } lt(i, 16) { i := shl(1, i) } {
                    let element
                    // For i = 1,2,4,8 select v[0],v[1],v[2],v[3].
                    switch i
                    case 1 { element := mload(src) }
                    case 2 { element := mload(add(src, 32)) }
                    case 4 { element := mload(add(src, 64)) }
                    default { element := mload(add(src, 96)) }
                    for { let j := 0 } lt(j, shl(5, i)) { j := add(j, 32) } {
                        mstore(add(add(tab, shl(5, i)), j), xor(element, mload(add(tab, j))))
                    }
                }
                let codes := mload(p)
                for { let j := 0 } lt(j, 16) { j := add(j, 1) } {
                    let d := add(dst, shl(5, j))
                    mstore(d, xor(mload(d), mload(add(tab, shl(5, byte(j, codes))))))
                }
            }
        }
    }

    function samples(bytes32[] calldata hashes, uint256 offset, uint256 length)
        private
        pure
        returns (uint256[] memory p)
    {
        p = new uint256[](length);
        for (uint256 i; i < length; ++i) {
            p[i] = G.sample(hashes, offset + i);
        }
    }

    function quadratic(bytes calldata stream, uint256 offset, uint256 r, uint256 value) private pure returns (uint256) {
        uint256 c2 = T.scalar(stream, offset + 1);
        return T.scalar(stream, offset) ^ E.mul(r, value ^ c2 ^ E.mul(r, c2));
    }

    function cubic(bytes calldata stream, uint256 offset, uint256 r, uint256 value) private pure returns (uint256) {
        uint256 c2 = T.scalar(stream, offset + 1);
        uint256 c3 = T.scalar(stream, offset + 2);
        return T.scalar(stream, offset) ^ E.mul(r, value ^ c2 ^ c3 ^ E.mul(r, c2 ^ E.mul(r, c3)));
    }

    function dot(uint256[] memory a, uint256[] memory b, uint256 n) private pure returns (uint256 v) {
        for (uint256 i; i < n; ++i) {
            v ^= E.mul(a[i], b[i]);
        }
    }

    function constantAt(uint256 round) private pure returns (uint64 v) {
        bytes memory data = RC;
        assembly ("memory-safe") { v := shr(192, mload(add(add(data, 32), shl(3, round)))) }
    }

    function start(bytes calldata stream, bytes32[] calldata hashes, Frame memory f, Claim memory c) private pure {
        uint256 h = uint8(P.TABLE_HEIGHTS[5]);
        uint256 rounds;
        uint256 widths;
        for (uint256 i; i < 6; ++i) {
            if (uint8(P.TABLE_HEIGHTS[i]) > rounds) rounds = uint8(P.TABLE_HEIGHTS[i]);
            widths += uint8(P.BUS_WIDTHS[i]);
        }
        f.scalar = P.BUS_CPU + 3 * rounds + widths;
        f.committed = T.scalar(stream, f.scalar++);
        f.segment = G.sample(hashes, P.PUBLIC_CHALLENGE + 1);
        f.outputLanes = W.kernel(samples(hashes, P.PUBLIC_CHALLENGE + 2, 5));
        uint256 last;
        uint256 firstLane = f.scalar - 1 - uint8(P.BUS_WIDTHS[5]) + 40;
        for (uint256 i; i < 25; ++i) {
            last ^= E.mul(f.outputLanes[i], T.scalar(stream, firstLane + i));
        }
        c.value = f.committed ^ E.mul(f.segment, last);
        uint256[] memory low = new uint256[](4);
        c.point = new uint256[](h - 3);
        for (uint256 i; i < h; ++i) {
            uint256 x = G.sample(hashes, P.BUS_XI + rounds - i);
            if (i < 4) low[i] = x;
            else c.point[i - 4] = x;
        }
        c.mu = W.kernel(low);
        c.point[h - 4] = f.segment;
        // Six initial draws (one segment and five lane coordinates), then 48 words
        // through the four-word hash chain and the product grind.
        f.hash = P.PUBLIC_CHALLENGE + 19;
    }

    function project(bytes calldata stream, bytes32[] calldata hashes, uint256 step, Frame memory f, Claim memory c)
        private
        pure
        returns (uint256 value, uint256 kappa)
    {
        uint256[] memory p = new uint256[](48);
        for (uint256 i; i < 47; ++i) {
            p[i] = T.scalar(stream, f.scalar + i);
        }
        uint256 projected = dot(c.mu, forms(p, PROJECT), 16);
        uint256 seg = c.point[c.point.length - 1];
        uint256 a;
        uint256 b;
        if (step == 0) {
            a = E.mulBase(f.outputLanes[0], constantAt(11));
            b = E.mulBase(f.outputLanes[0], constantAt(23));
        } else {
            a = W.iotaLane(c.permuted, c.bitWeights, constantAt(11 - step));
            b = W.iotaLane(c.permuted, c.bitWeights, constantAt(23 - step));
        }
        for (uint256 i; i < 16; ++i) {
            kappa ^= c.mu[i];
        }
        if ((projected ^ E.mul(a ^ E.mul(seg, a ^ b), kappa)) != c.value) revert ProductMismatch(step);
        uint256 s = G.sample(hashes, f.hash++);
        f.scalar += 48; // 47 product coefficients and their grinding nonce
        value = p[46];
        for (uint256 i = 46; i != 0; --i) {
            value = p[i - 1] ^ E.mul(s, value);
        }
        uint256[] memory powers = new uint256[](24);
        powers[0] = 1;
        for (uint256 i = 1; i < 24; ++i) {
            powers[i] = E.mul(s, powers[i - 1]);
        }
        c.mu = forms(powers, EMBED);
        kappa = 0;
        for (uint256 i; i < 16; ++i) {
            kappa ^= c.mu[i];
        }
    }

    function layer(bytes calldata stream, bytes32[] calldata hashes, uint256 step, Frame memory f, Claim memory c)
        private
        pure
    {
        (uint256 value, uint256 kappa) = project(stream, hashes, step, f, c);
        for (uint256 i; i < c.point.length; ++i) {
            uint256 x = G.sample(hashes, f.hash++);
            uint256 c1 = T.scalar(stream, f.scalar++);
            uint256 c2 = T.scalar(stream, f.scalar++);
            value ^= E.mul(c.point[i], c1 ^ c2) ^ E.mul(x, c1 ^ E.mul(x, c2));
            c.point[i] = x;
        }
        uint256[] memory z = samples(hashes, f.hash, 6);
        uint256[] memory lanes = W.kernel(samples(hashes, f.hash + 6, 5));
        for (uint256 i; i < 11; ++i) {
            value = cubic(stream, f.scalar, G.sample(hashes, f.hash++), value);
            f.scalar += 3;
        }
        uint256 a = T.scalar(stream, f.scalar++);
        uint256 b = T.scalar(stream, f.scalar++);
        uint256 d = T.scalar(stream, f.scalar++);
        uint256 atLocal;
        if (step == 0) {
            // sum_z eq(z) X^z factors over the six binary index coordinates.
            uint256 bit = 1;
            for (uint256 i; i < 6; ++i) {
                bit = E.mul(bit, 1 ^ E.mulBase(z[i], uint64(1 ^ (uint256(1) << (1 << i)))));
            }
            atLocal = E.mul(bit, dot(f.outputLanes, lanes, 25));
        } else {
            atLocal = W.transposedDot(c.permuted, lanes, W.correlations(c.bitPoint, z));
        }
        if (E.mul(atLocal, E.mul(kappa, a) ^ E.mul(kappa ^ b, d)) != value) revert LayerMismatch(step);
        uint256 beta = G.sample(hashes, f.hash++);
        c.value = a ^ E.mul(beta, b ^ E.mul(beta, d));
        c.permuted = W.chiWeights(lanes, beta);
        c.bitPoint = z;
        c.bitWeights = W.kernel(z);
        // The next product follows 47 coefficients and a grinding nonce in twelve hashes.
        if (step != 11) f.hash += 11;
    }

    function opening(bytes calldata stream, bytes32[] calldata hashes, Frame memory f, uint256 n, uint256 value)
        private
        pure
        returns (uint256[] memory weights, uint256 next)
    {
        uint256[] memory point = samples(hashes, f.hash, n);
        for (uint256 i; i < n; ++i) {
            value = quadratic(stream, f.scalar, point[i], value);
            f.scalar += 2;
        }
        f.hash += n;
        return (W.kernel(point), value);
    }

    function verify(bytes calldata stream, bytes32[] calldata hashes) external pure {
        Frame memory f;
        Claim memory c;
        start(stream, hashes, f, c);
        for (uint256 step; step < 12; ++step) {
            layer(stream, hashes, step, f, c);
        }
        (uint256[] memory slots, uint256 claim) = opening(stream, hashes, f, 6, f.committed);
        uint256 scale;
        for (uint256 i; i < 25; ++i) {
            scale ^= E.mul(slots[25 + i], f.outputLanes[i]);
        }
        assert(f.scalar == P.OUTPUT_VALUE);
        if (E.mul(E.mul(1 ^ f.segment, scale), T.scalar(stream, f.scalar++)) != claim) revert OutputMismatch();
        (uint256[] memory low, uint256 v) = opening(stream, hashes, f, 4, c.value);
        (slots, claim) = opening(stream, hashes, f, 6, v);
        assert(f.scalar == P.SLICES);
        uint256 segment = c.point[c.point.length - 1];
        for (uint256 i; i < 25; ++i) {
            slots[i] ^= E.mul(segment, slots[i] ^ slots[i + 25]);
        }
        uint256[64] memory slices;
        for (uint256 i; i < 64; ++i) {
            slices[i] = T.scalar(stream, f.scalar + i);
        }
        uint256 word = W.transposedDot(c.permuted, slots, W.sliceCorrelations(c.bitPoint, slices));
        if (E.mul(dot(low, c.mu, 16), word) != claim) revert InputMismatch();
    }
}
