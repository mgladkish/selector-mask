pragma solidity ^0.8.20;

import {IReferenceCatalog} from "./interfaces/IReferenceCatalog.sol";

contract ReferenceBookClub {
    string public constant name = "Reference Book Club";
    bytes32 internal constant LIBRARIAN = bytes32(hex'10ad4c713a58d7e04f51e2f3acfbd5962881a301d07e4e8cbd432a714ddd500e');
    uint256 public constant LOAN_LIMIT = 3;

    IReferenceCatalog public immutable catalog;
    mapping(bytes32 role => mapping(address account => bool)) public hasRole;
    mapping(address account => bool) public isMember;
    mapping(address account => uint256) public loansOf;
    mapping(uint256 book => uint256) public copiesOut;
    mapping(uint256 book => mapping(address account => bool)) public hasBorrowed;

    event ReferenceMemberJoined(address indexed account);
    event BookBorrowed(address indexed account, uint256 indexed book);
    event BookReturned(address indexed account, uint256 indexed book);

    error ReferenceLoanLimitReached_02ht9pca(address account, uint256 limit);
    error NotAllowed();

    constructor(IReferenceCatalog catalog_) {
        catalog = catalog_;
        hasRole[LIBRARIAN][msg.sender] = true;
    }

    function addReferenceMember_6hx48tba(address account) external {
        if (!hasRole[LIBRARIAN][msg.sender]) revert NotAllowed();
        isMember[account] = true;
        emit ReferenceMemberJoined(account);
    }

    function borrow(uint256 book) external {
        if (!isMember[msg.sender] || hasBorrowed[book][msg.sender]) revert NotAllowed();
        if (loansOf[msg.sender] == LOAN_LIMIT) revert ReferenceLoanLimitReached_02ht9pca(msg.sender, LOAN_LIMIT);
        require(copiesOut[book] < catalog.copiesOf(book), "Reference: no copy left");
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
