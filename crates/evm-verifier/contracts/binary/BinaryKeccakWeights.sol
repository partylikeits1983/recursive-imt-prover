// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BinaryExtension as E} from "./BinaryExtension.sol";

/// Factor the verifier's 1,600 Keccak bit weights into a lane vector and six bit coordinates.
library BinaryKeccakWeights {
    bytes internal constant RHO = hex"00013e1c1b242c063714030a2b1927292d0f150812023d380e";

    function kernel(uint256[] memory point) internal pure returns (uint256[] memory values) {
        values = new uint256[](1 << point.length);
        values[0] = 1;
        uint256 n = 1;
        for (uint256 i; i < point.length; ++i) {
            for (uint256 j; j < n; ++j) {
                uint256 v = E.mul(values[j], point[i]);
                values[j + n] = v;
                values[j] ^= v;
            }
            n <<= 1;
        }
    }

    /// C[k] = sum_z eq(a,z+k mod 64) eq(b,z). Split off one low bit at each doubling.
    function correlations(uint256[] memory a, uint256[] memory b) internal pure returns (uint256[64] memory c) {
        c[0] = 1;
        uint256 n = 1;
        for (uint256 j = 6; j != 0; --j) {
            uint256 x = a[j - 1];
            uint256 y = b[j - 1];
            uint256 even = 1 ^ x ^ y;
            uint256 carry = E.mul(1 ^ x, y);
            uint256 next = c[0];
            for (uint256 h = n; h != 0;) {
                --h;
                uint256 old = c[h];
                uint256 e = E.mul(even, old);
                c[2 * h] = e;
                c[2 * h + 1] = old ^ e ^ E.mul(carry, old ^ next);
                next = old;
            }
            n <<= 1;
        }
    }

    /// C[k] = sum_z eq(a,z+k mod 64) slices[z]. Apply one two-term cyclic filter per coordinate.
    function sliceCorrelations(uint256[] memory a, uint256[64] memory slices)
        internal
        pure
        returns (uint256[64] memory c)
    {
        for (uint256 i; i < 64; ++i) {
            c[i] = slices[(64 - i) & 63];
        }
        uint256[64] memory work;
        for (uint256 j; j < 6; ++j) {
            uint256 distance = 1 << j;
            for (uint256 i; i < 64; ++i) {
                work[i] = c[i] ^ E.mul(a[j], c[i] ^ c[(i + 64 - distance) & 63]);
            }
            (c, work) = (work, c);
        }
    }

    /// Evaluate the previous chi/linear claim against u[lane] times the second z kernel.
    /// permuted[l] already contains the previous lane weight at pi(l).
    function transposedDot(uint256[25] memory permuted, uint256[] memory u, uint256[64] memory c)
        internal
        pure
        returns (uint256 total)
    {
        uint256[5] memory columns;
        for (uint256 i; i < 25; ++i) {
            columns[i % 5] ^= u[i];
        }
        bytes memory rho = RHO;
        for (uint256 i; i < 25; ++i) {
            uint256 r = uint8(rho[i]);
            uint256 v = E.mul(u[i] ^ columns[(i + 4) % 5], c[r]) ^ E.mul(columns[(i + 1) % 5], c[(r + 1) & 63]);
            total ^= E.mul(permuted[i], v);
        }
    }

    function chiWeights(uint256[] memory lanes, uint256 beta) internal pure returns (uint256[25] memory permuted) {
        for (uint256 i; i < 25; ++i) {
            uint256 pi = i / 5 + 5 * ((2 * (i % 5) + 3 * (i / 5)) % 5);
            uint256 row = (pi / 5) * 5;
            permuted[i] = lanes[pi] ^ E.mul(beta, lanes[row + (pi + 4) % 5] ^ E.mul(beta, lanes[row + (pi + 3) % 5]));
        }
    }

    /// Iota touches only lane zero. Accumulate the bit weights selected by its round constant.
    function iotaLane(uint256[25] memory permuted, uint256[] memory z, uint64 rc)
        internal
        pure
        returns (uint256 total)
    {
        uint256[11] memory offsets;
        uint256[11] memory weights;
        offsets[0] = 0;
        weights[0] = permuted[0];
        bytes memory rho = RHO;
        for (uint256 y; y < 5; ++y) {
            uint256 one = 5 * y + 1;
            uint256 four = 5 * y + 4;
            offsets[1 + y] = uint8(rho[one]);
            offsets[6 + y] = uint256(uint8(rho[four])) + 1;
            weights[1 + y] = permuted[one];
            weights[6 + y] = permuted[four];
        }
        uint256[11] memory sums;
        for (uint256 k; rc != 0; rc >>= 1) {
            if (rc & 1 != 0) {
                for (uint256 i; i < 11; ++i) {
                    sums[i] ^= z[(offsets[i] + k) & 63];
                }
            }
            ++k;
        }
        for (uint256 i; i < 11; ++i) {
            total ^= E.mul(weights[i], sums[i]);
        }
    }
}
