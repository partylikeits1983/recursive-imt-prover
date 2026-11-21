// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {NativeField as K} from "../imt/NativeField.sol";

/// LeanVM's quadratic extension y² = x y + 1 over the IMT polynomial-basis GF(2^64).
library BinaryExtension {
    function mul(uint256 a, uint256 b) internal pure returns (uint256) {
        uint64 al = uint64(a);
        uint64 ah = uint64(a >> 64);
        uint64 bl = uint64(b);
        uint64 bh = uint64(b >> 64);
        uint256 lo = K.wideMul64(al, bl);
        uint256 hi = K.wideMul64(ah, bh);
        uint256 middle = K.wideMul64(al ^ ah, bl ^ bh) ^ lo ^ hi;
        return K.reduceWide(lo ^ hi) | (uint256(K.reduceWide(middle ^ (hi << 1))) << 64);
    }

    function mulBase(uint256 a, uint64 b) internal pure returns (uint256) {
        return K.mul64(uint64(a), b) | (uint256(K.mul64(uint64(a >> 64), b)) << 64);
    }

    function square(uint256 a) internal pure returns (uint256) {
        uint64 h = K.square64(uint64(a >> 64));
        uint64 twice = (h << 1) ^ ((h >> 63) * 0x1b);
        return (K.square64(uint64(a)) ^ h) | (uint256(twice) << 64);
    }

    function frobenius(uint64 a, uint256 steps) private pure returns (uint64) {
        for (uint256 i; i < steps; ++i) a = K.square64(a);
        return a;
    }

    /// One inversion serves a whole point by Montgomery's batch-inversion trick.
    function inverse(uint256 a) internal pure returns (uint256) {
        uint64 lo = uint64(a);
        uint64 hi = uint64(a >> 64);
        uint64 twice = (hi << 1) ^ ((hi >> 63) * 0x1b);
        uint64 norm = K.square64(lo ^ hi) ^ K.mul64(lo, twice);
        // z_k = norm^(2^k - 1). Building z_63 uses eight base-field
        // multiplications and 62 squarings; one final square gives the inverse.
        uint64 z2 = K.mul64(K.square64(norm), norm);
        uint64 z3 = K.mul64(K.square64(z2), norm);
        uint64 z6 = K.mul64(frobenius(z3, 3), z3);
        uint64 z7 = K.mul64(K.square64(z6), norm);
        uint64 z14 = K.mul64(frobenius(z7, 7), z7);
        uint64 z21 = K.mul64(frobenius(z14, 7), z7);
        uint64 z42 = K.mul64(frobenius(z21, 21), z21);
        uint64 z63 = K.mul64(frobenius(z42, 21), z21);
        return mulBase(a ^ twice, K.square64(z63));
    }
}
