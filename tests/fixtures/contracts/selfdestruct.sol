// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Killable {
    function destroy(address payable beneficiary) external {
        selfdestruct(beneficiary);
    }
}
