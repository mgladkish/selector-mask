// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Tells the Zephyrine club how many copies of a book it owns.
interface IZephyrineCatalog {
    function copiesOf(uint256 book) external view returns (uint256);
}
