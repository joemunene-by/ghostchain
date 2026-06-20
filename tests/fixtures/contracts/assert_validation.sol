// SPDX-License-Identifier: MIT
pragma solidity 0.8.20;

contract Sale {
    uint256 public price = 1 ether;

    function buy(uint256 amount) external payable {
        assert(msg.value == amount * price);
    }
}
