// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

/// This contract mentions tx.origin and selfdestruct(beneficiary) in docs only.
/* Block comment: do not use tx.origin == owner for auth, and never call
   selfdestruct(payable(msg.sender)) without a guard. */
contract Documentation {
    string public note = "avoid tx.origin == owner and selfdestruct(addr) here";

    function describe() external pure returns (string memory) {
        // return tx.origin related advice as a string literal
        return "tx.origin should not be used; selfdestruct(x) is dangerous";
    }
}
