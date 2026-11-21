// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BinaryExtension as E} from "./BinaryExtension.sol";
import {BinaryGrandProduct as G} from "./BinaryGrandProduct.sol";
import {BinaryTerminalProfile as P} from "imt-binary-profile/BinaryTerminalProfile.sol";
import {BinaryTerminalTranscript as T} from "./BinaryTerminalTranscript.sol";

/// Check the VM's three bus trees, padding, instruction constraints and batched table sumcheck.
contract BinaryExecutionTables {
    error InvalidBytecodeShare();
    error InvalidTableSumcheck();

    struct Evaluation {
        uint256[32] point;
        uint256[3] totals;
        uint256[17] fingerprint;
        uint256[6] padding;
        uint256[3][6] forms;
        uint256[][6] rows;
    }

    function indexAt(uint256[32] memory point, uint256 width) private pure returns (uint256 v) {
        v = 1;
        uint256 gen = 2;
        for (uint256 i; i < width; ++i) {
            v = E.mul(v, 1 ^ E.mulBase(point[i], uint64(1 ^ gen)));
            gen = E.square(gen);
        }
    }

    function selector(uint256[32] memory point, uint256 width, uint256 index) private pure returns (uint256 v) {
        v = 1;
        for (uint256 i = width; i < P.BUS_DEPTH; ++i) {
            v = E.mul(v, point[i] ^ (1 ^ (index & 1)));
            index >>= 1;
        }
    }

    function pad(uint256[32] memory point, uint256 height, uint256 count) private pure returns (uint256 v) {
        if (count == 1 << height) return 0;
        v = 1;
        for (uint256 i; i < height; ++i) {
            uint256 r = point[i];
            v = (count & 1) == 0 ? r ^ E.mul(1 ^ r, v) : E.mul(r, v);
            count >>= 1;
        }
    }

    function bytecodeShare(bytes calldata stream, bytes32[] calldata hashes, uint256[17] memory fingerprint)
        private
        pure
        returns (uint256 share)
    {
        uint256 offset = P.BUS_MEMORY + 4;
        share = T.scalar(stream, offset++);
        uint256 claim = share;
        uint256[16] memory slots;
        for (uint256 j; j < 16; ++j) {
            slots[j] = fingerprint[j];
        }
        for (uint256 i; i < 4; ++i) {
            uint256 x = G.sample(hashes, P.BUS_SLOT + i);
            uint256 c0 = T.scalar(stream, offset++);
            uint256 c2 = T.scalar(stream, offset++);
            claim = c0 ^ E.mul(x, claim ^ c2 ^ E.mul(x, c2));
            for (uint256 j; j < (8 >> i); ++j) {
                slots[j] = G.mix(slots[2 * j], slots[2 * j + 1], x);
            }
        }
        if (claim != E.mul(slots[0], T.scalar(stream, offset))) revert InvalidBytecodeShare();
    }

    function framework(Evaluation memory e, bytes calldata stream, bytes32[] calldata hashes) private pure {
        for (uint256 i; i < 17; ++i) {
            e.fingerprint[i] = G.sample(hashes, P.BUS_FINGER + i);
        }
        uint256[17] memory w = e.fingerprint;
        uint256 memWidth = T.scalar(stream, 0);
        uint256 codeWidth = uint256(P.POINT_LOG) - 4;
        uint256 memTuple = E.mulBase(w[0], 2) ^ E.mul(w[1], indexAt(e.point, memWidth))
            ^ E.mul(w[3], T.scalar(stream, P.BUS_MEMORY)) ^ E.mul(w[4], T.scalar(stream, P.BUS_MEMORY + 1));
        uint256 codeTuple =
            E.mulBase(w[0], 4) ^ E.mul(w[1], indexAt(e.point, codeWidth)) ^ bytecodeShare(stream, hashes, w);
        uint256 pc = 1;
        for (uint256 i; i < codeWidth; ++i) {
            pc = E.mulBase(E.square(pc), 2);
        }
        uint256[3] memory push = [w[0] ^ w[1] ^ w[2], memTuple ^ w[2], codeTuple ^ w[2]];
        uint256[3] memory pull = [
            w[0] ^ E.mul(w[1], pc) ^ w[2],
            memTuple ^ E.mul(w[2], T.scalar(stream, P.BUS_MEMORY + 2)),
            codeTuple ^ E.mul(w[2], T.scalar(stream, P.BUS_MEMORY + 3))
        ];
        bytes memory shape = P.BUS_FRAMEWORK;
        for (uint256 side; side < 3; ++side) {
            e.totals[side] ^= 1;
        }
        for (uint256 i; i < 3; ++i) {
            uint256 p = 5 * i;
            uint256 width = uint8(shape[p]);
            uint256 at = (G.word(shape, p + 1) << 16) | G.word(shape, p + 3);
            uint256 s = selector(e.point, width, at >> width);
            e.totals[0] ^= E.mul(s, 1 ^ w[16] ^ push[i]);
            e.totals[1] ^= E.mul(s, 1 ^ w[16] ^ pull[i]);
        }
    }

    function loadRows(Evaluation memory e, bytes calldata stream) private pure returns (uint256 rounds) {
        bytes memory widths = P.BUS_WIDTHS;
        for (uint256 i; i < 6; ++i) {
            uint256 h = uint8(P.TABLE_HEIGHTS[i]);
            if (h > rounds) rounds = h;
            e.padding[i] = pad(e.point, h, T.scalar(stream, 1 + i));
        }
        uint256 offset = P.BUS_CPU + 3 * rounds;
        for (uint256 i; i < 6; ++i) {
            uint256 n = uint8(widths[i]);
            uint256[] memory row = new uint256[](1 + n);
            row[0] = 1;
            for (uint256 j = 1; j <= n; ++j) {
                row[j] = T.scalar(stream, offset++);
            }
            e.rows[i] = row;
        }
    }

    function evaluateBlocks(Evaluation memory e) private pure {
        bytes memory plan = P.BUS_BLOCKS;
        uint256 cursor;
        while (cursor < plan.length) {
            uint256 side = uint8(plan[cursor++]);
            uint256 owner = uint8(plan[cursor++]);
            uint256 s = selector(e.point, uint8(P.TABLE_HEIGHTS[owner]), G.word(plan, cursor));
            cursor += 2;
            uint256 terms = uint8(plan[cursor++]);
            uint256 pads = uint8(plan[cursor++]);
            uint256 form = side == 2 ? 0 : e.fingerprint[16];
            uint256 padding = form;
            uint256[] memory row = e.rows[owner];
            for (uint256 i; i < terms; ++i) {
                uint256 slot = uint8(plan[cursor++]);
                uint64 coefficient = uint64(G.word(plan, cursor));
                cursor += 2;
                uint256 a = uint8(plan[cursor++]);
                uint256 b = uint8(plan[cursor++]);
                uint256 value = row[a];
                if (b != 0) value = E.mul(value, row[b]);
                if (coefficient != 1) value = E.mulBase(value, coefficient);
                form ^= side == 2 ? value : E.mul(e.fingerprint[slot], value);
            }
            for (uint256 i; i < pads; ++i) {
                uint256 slot = uint8(plan[cursor++]);
                uint64 value;
                assembly ("memory-safe") { value := shr(192, mload(add(add(plan, 32), cursor))) }
                cursor += 8;
                padding ^= side == 2 ? uint256(value) : E.mulBase(e.fingerprint[slot], value);
            }
            e.totals[side] ^= E.mul(s, 1 ^ E.mul(e.padding[owner], padding ^ 1));
            e.forms[owner][side] ^= E.mul(s, form);
        }
    }

    function verify(bytes calldata stream, bytes32[] calldata hashes) external pure {
        Evaluation memory e;
        (e.point, e.totals) = G.verify(stream, hashes);
        framework(e, stream, hashes);
        uint256 rounds = loadRows(e, stream);
        evaluateBlocks(e);
        uint256 xi = G.sample(hashes, P.BUS_XI);
        uint256 xi2 = E.square(xi);
        uint256 claim = E.mul(xi2, e.totals[0] ^ E.mul(xi, e.totals[1] ^ E.mul(xi, e.totals[2])));
        uint256[32] memory point;
        uint256 offset = P.BUS_CPU;
        for (uint256 i; i < rounds; ++i) {
            uint256 x = G.sample(hashes, P.BUS_XI + 1 + i);
            point[rounds - i - 1] = x;
            uint256 c0 = T.scalar(stream, offset++);
            uint256 c2 = T.scalar(stream, offset++);
            uint256 c3 = T.scalar(stream, offset++);
            claim = c0 ^ E.mul(x, claim ^ c2 ^ c3 ^ E.mul(x, c2 ^ E.mul(x, c3)));
        }
        uint256 terminal;
        for (uint256 i; i < 6; ++i) {
            uint256 w = 1;
            uint256 h = uint8(P.TABLE_HEIGHTS[i]);
            for (uint256 k; k < rounds; ++k) {
                w = E.mul(w, point[k] ^ (k < h ? 1 ^ e.point[k] : 0));
            }
            uint256[3] memory f = e.forms[i];
            uint256 value = E.mul(xi2, f[0] ^ E.mul(xi, f[1] ^ E.mul(xi, f[2])));
            if (i == 4) {
                bytes memory idx = P.BUS_JUMP;
                uint256 condition = e.rows[i][1 + uint256(uint8(idx[0]))];
                uint256 inverse = e.rows[i][1 + uint256(uint8(idx[1]))];
                uint256 flag = e.rows[i][1 + uint256(uint8(idx[2]))];
                value ^= flag ^ E.mul(condition, inverse ^ E.mul(xi, 1 ^ flag));
            }
            terminal ^= E.mul(w, value);
        }
        if (terminal != claim) revert InvalidTableSumcheck();
    }
}
