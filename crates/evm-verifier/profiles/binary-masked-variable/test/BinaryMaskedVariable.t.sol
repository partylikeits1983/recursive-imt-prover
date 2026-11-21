// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {BinaryTerminalTest} from "../../../test/BinaryTerminal.t.sol";

contract BinaryMaskedVariableTest is BinaryTerminalTest {
    function publicStatement() internal pure override returns (bytes32, uint8, string memory) {
        return (
            0x8c26dbbffff18f3531b53bff146096448110853a78ebc53f443b9ab3f098d5e1,
            3,
            "test/fixtures/leanvm-masked-imt-roots-3.bin"
        );
    }

    function opening() internal pure override returns (string memory, bytes16, uint128, uint128) {
        return (
            "test/fixtures/binary-terminal-masked-3.imt",
            0xc05cfea8557aea08f4569b33523146f0,
            0xe02167a828e439e34b6fe72e05c53404,
            0x0bfe70c1311cc6235605f72a297da9c6
        );
    }
}
