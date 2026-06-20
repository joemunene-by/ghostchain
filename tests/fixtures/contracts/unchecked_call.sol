// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Payouts {
    function payout(address payable recipient, uint256 amount) external {
        recipient.call{value: amount}("");
    }
}
