// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {ImtBatchStatement} from "../ImtBatchStatement.sol";
import {BinaryTerminalOpenings} from "./BinaryTerminalOpenings.sol";
import {BinaryExecutionTables} from "./BinaryExecutionTables.sol";
import {BinaryKeccakRounds} from "./BinaryKeccakRounds.sol";

contract BinaryTerminalTables is BinaryTerminalOpenings {
    BinaryExecutionTables private immutable TABLES = new BinaryExecutionTables();
    BinaryKeccakRounds private immutable KECCAK = new BinaryKeccakRounds();

    /// Checks the VM execution, Keccak reduction and polynomial opening for the ordered root list.
    /// The bus and deferred bytecode evaluations still require authentication.
    function checkRootListExecution(bytes32[] calldata roots, bytes16 deferredValue, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (bytes calldata stream, bytes32[] memory hashes, uint256 offset, bytes32 publicInput) =
            frame(ImtBatchStatement.digestRoots(roots), uint8(roots.length), deferredValue, proof);
        TABLES.verify(stream, hashes);
        KECCAK.verify(stream, hashes);
        return checkStackFrame(proof, stream, hashes, offset, publicInput);
    }

    /// Checks execution tables, bus grand products and the authenticated stack opening.
    /// The Keccak reduction and both bytecode evaluations need independent verification.
    function checkRootListTables(bytes32[] calldata roots, bytes16 deferredValue, bytes calldata proof)
        external
        view
        returns (bool)
    {
        (bytes calldata stream, bytes32[] memory hashes, uint256 offset, bytes32 publicInput) =
            frame(ImtBatchStatement.digestRoots(roots), uint8(roots.length), deferredValue, proof);
        TABLES.verify(stream, hashes);
        return checkStackFrame(proof, stream, hashes, offset, publicInput);
    }
}
