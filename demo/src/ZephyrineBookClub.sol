// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IZephyrineCatalog} from "./interfaces/IZephyrineCatalog.sol";

/// @title Zephyrine Book Club
/// @notice Toy contract with an invented brand. It keeps a list of who has borrowed which book.
/// @author The Zephyrine club
contract ZephyrineBookClub {
    string public constant name = "Zephyrine Book Club";
    bytes32 internal constant LIBRARIAN = keccak256("ZEPHYRINE_LIBRARIAN");
    uint256 public constant LOAN_LIMIT = 3;

    IZephyrineCatalog public immutable catalog;
    mapping(bytes32 role => mapping(address account => bool)) public hasRole;
    mapping(address account => bool) public isMember;
    mapping(address account => uint256) public loansOf;
    mapping(uint256 book => uint256) public copiesOut;
    mapping(uint256 book => mapping(address account => bool)) public hasBorrowed;

    event ZephyrineMemberJoined(address indexed account);
    event BookBorrowed(address indexed account, uint256 indexed book);
    event BookReturned(address indexed account, uint256 indexed book);

    error ZephyrineLoanLimitReached(address account, uint256 limit);
    error NotAllowed();

    constructor(IZephyrineCatalog catalog_) {
        catalog = catalog_;
        hasRole[LIBRARIAN][msg.sender] = true;
    }

    /// @dev Only a Zephyrine librarian can add members.
    function addZephyrineMember(address account) external {
        if (!hasRole[LIBRARIAN][msg.sender]) revert NotAllowed();
        isMember[account] = true;
        emit ZephyrineMemberJoined(account);
    }

    function borrow(uint256 book) external {
        if (!isMember[msg.sender] || hasBorrowed[book][msg.sender]) revert NotAllowed();
        if (loansOf[msg.sender] == LOAN_LIMIT) revert ZephyrineLoanLimitReached(msg.sender, LOAN_LIMIT);
        require(copiesOut[book] < catalog.copiesOf(book), "Zephyrine: no copy left");
        hasBorrowed[book][msg.sender] = true;
        loansOf[msg.sender] += 1;
        copiesOut[book] += 1;
        emit BookBorrowed(msg.sender, book);
    }

    function giveBack(uint256 book) external {
        if (!hasBorrowed[book][msg.sender]) revert NotAllowed();
        hasBorrowed[book][msg.sender] = false;
        loansOf[msg.sender] -= 1;
        copiesOut[book] -= 1;
        emit BookReturned(msg.sender, book);
    }
}
