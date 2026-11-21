// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ImtBatchStatement} from "../contracts/ImtBatchStatement.sol";

contract ImtBatchStatementTest {
    function digestRoots(bytes32[] calldata roots) external pure returns (bytes32) {
        return ImtBatchStatement.digestRoots(roots);
    }

    function testUnevenRootListsBindEveryEntryAndTheCount() external view {
        bytes32[] memory roots = new bytes32[](13);
        for (uint256 i; i < roots.length; ++i) roots[i] = bytes32(type(uint256).max / 255 * i);
        bytes32 expected = 0x4ee17b098eccaebe43deb1f1cc22ada09ae386c99fa935b66c8ae8f0d7caa92a;
        require(this.digestRoots(roots) == expected);
        for (uint256 i; i < roots.length; ++i) {
            roots[i] ^= bytes32(uint256(1));
            require(this.digestRoots(roots) != expected);
            roots[i] ^= bytes32(uint256(1));
        }
        bytes32[] memory repeated = new bytes32[](14);
        for (uint256 i; i < roots.length; ++i) repeated[i] = roots[i];
        repeated[13] = roots[12];
        require(this.digestRoots(repeated) != expected);
    }

    function digest64(bytes calldata records) external pure returns (bytes32) {
        return ImtBatchStatement.digest64(records);
    }

    function testMatchesNativeDigestAndBindsOrder() external view {
        // Same ordered records as ordered_statement_binds_input_tag_root_and_count in Rust.
        bytes memory records = new bytes(64 * 96);
        for (uint256 i; i < 64; ++i) {
            for (uint256 j; j < 32; ++j) {
                records[96 * i + j] = bytes1(uint8(i));
                records[96 * i + 32 + j] = bytes1(uint8(255 - i));
                records[96 * i + 64 + j] = bytes1(uint8(42));
            }
        }
        bytes32 expected = 0x7293b4bcf5ed3ad8ad655d255c6c63ac7a99632fced837e931290728a21a5025;
        require(this.digest64(records) == expected);
        for (uint256 i; i < 96; ++i) {
            (records[i], records[i + 96]) = (records[i + 96], records[i]);
        }
        require(this.digest64(records) != expected);
    }

    function testRejectsWrongRecordLengths() external view {
        assertWrongLength(0);
        assertWrongLength(63 * 96);
        assertWrongLength(64 * 96 - 1);
        assertWrongLength(64 * 96 + 1);
    }

    function testRejectsInvalidRootCounts() external view {
        for (uint256 i; i < 2; ++i) {
            uint256 count = i * 65;
            try this.digestRoots(new bytes32[](count)) returns (bytes32) {
                revert("accepted invalid root count");
            } catch (bytes memory reason) {
                require(keccak256(reason) == keccak256(abi.encodeWithSelector(ImtBatchStatement.InvalidRootCount.selector, count)));
            }
        }
    }

    function assertWrongLength(uint256 length) private view {
        try this.digest64(new bytes(length)) returns (bytes32) {
            revert("accepted wrong batch length");
        } catch (bytes memory reason) {
            require(
                keccak256(reason)
                    == keccak256(abi.encodeWithSelector(ImtBatchStatement.WrongBatchLength.selector, length))
            );
        }
    }
}
