pragma solidity ^0.8.20;

interface IReferenceCatalog {
    function copiesOf(uint256 book) external view returns (uint256);
}
