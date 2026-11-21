// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// @notice Ordered public statements for IMT proof trees.
library ImtBatchStatement {
    error WrongBatchLength(uint256 bytesReceived);
    error InvalidRootCount(uint256 count);

    /// The root-only client reserves the remaining 64 record bytes as zeros.
    function digestRoots(bytes32[] calldata roots) internal pure returns (bytes32) {
        uint256 count = roots.length;
        if (count == 0 || count > 64) revert InvalidRootCount(count);
        bytes32[64] memory nodes;
        for (uint256 i; i < count; ++i) {
            nodes[i] = keccak256(abi.encodePacked("IMT-AGG-LEAF-V3", roots[i], bytes32(0), bytes32(0)));
        }
        return fold(nodes, count);
    }

    /// @dev Each 96-byte record is root || input tag || output commitment.
    /// A settlement contract can pass the result to its pinned proof verifier.
    function digest64(bytes calldata records) internal pure returns (bytes32) {
        if (records.length != 64 * 96) revert WrongBatchLength(records.length);

        bytes32[64] memory nodes;
        for (uint256 i; i < 64; ++i) {
            nodes[i] = keccak256(abi.encodePacked("IMT-AGG-LEAF-V3", records[96 * i:96 * (i + 1)]));
        }
        return fold(nodes, 64);
    }

    function fold(bytes32[64] memory nodes, uint256 count) private pure returns (bytes32) {
        uint256 width = count;
        for (uint256 span = 1; width > 1; span *= 2) {
            for (uint256 i; i < width / 2; ++i) {
                uint256 remaining = count - (2 * i + 1) * span;
                uint8 rightCount = uint8(remaining < span ? remaining : span);
                nodes[i] = keccak256(
                    abi.encodePacked("IMT-AGG-NODE-V2", nodes[2 * i], uint8(span), nodes[2 * i + 1], rightCount)
                );
            }
            if (width % 2 == 1) nodes[width / 2] = nodes[width - 1];
            width = (width + 1) / 2;
        }
        return nodes[0];
    }
}
